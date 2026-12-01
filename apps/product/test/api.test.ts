import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Grants } from "@effect-oidc/provider/grant/Grants"
import {
  AccountId,
  ClientId,
  GrantId,
  Scope,
  SecretHash,
  type SessionId,
} from "@effect-oidc/provider/identifier/Ids"
import { Sessions } from "@effect-oidc/provider/session/Sessions"
import { RedirectUri, WebUrl } from "@effect-oidc/provider/identifier/Uris"
import { CredentialId } from "@effect-oidc/webauthn/Ids"
import { Passkeys, type Passkey } from "@effect-oidc/passkeys/Passkeys"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Effect, Option, Redacted } from "effect"
import { Headers } from "effect/http"
import { RpcTest } from "effect/rpc"
import { AccountRpcs, AdminRpcs } from "../src/api/Contract.ts"
import { Clients, type ClientSettings } from "../src/clients/Clients.ts"
import { HeldSecret } from "../src/clients/HeldSecret.ts"
import { GroupName } from "../src/groups/Groups.ts"
import { GroupId } from "../src/users/User.ts"
import { Users } from "../src/users/Users.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

const { person } = Product

const tagOf = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.map(Effect.flip(effect), (error) => error._tag)

const settings = (changes: Partial<ClientSettings> = {}): ClientSettings => ({
  name: "Sprocket",
  redirectUris: [RedirectUri.make("https://app.example/cb")],
  postLogoutRedirectUris: [],
  isPublic: false,
  pkce: "Required",
  consent: "Implicit",
  access: { _tag: "Everyone" },
  ...changes,
})

const passkeyOf = (account: AccountId, id: string): Passkey => ({
  id: CredentialId.make(id),
  account,
  name: id,
  key: {
    algorithm: "EdDSA",
    jwk: { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
  },
  signCount: 0,
  backedUp: false,
  createdAt: DateTime.makeUnsafe(0),
})

const grantTo = Effect.fnUntraced(function* (
  account: AccountId,
  client: ClientId,
  session?: SessionId,
) {
  const grants = yield* Grants
  const at = yield* DateTime.now

  return yield* grants.open({
    client,
    signIn: { account, at },
    scopes: [Scope.make("openid")],
    ...(session === undefined ? {} : { session }),
  })
})

layer(Product.layer)("the API", (it) => {
  const account = RpcTest.makeClient(AccountRpcs)

  const admin = RpcTest.makeClient(AdminRpcs)

  describe("lets in", () => {
    it.effect("only people signed in, from its own pages, and only admins to the rest", () =>
      Effect.gen(function* () {
        const me = yield* account
        const rest = yield* admin
        const ada = yield* person("guard-ada")
        const root = yield* person("guard-root", { admin: true })
        const gone = yield* person("guard-gone", { disabled: true })
        const elsewhere = yield* Product.headersFor(root.user, "https://evil.example")
        const nobody = { headers: Headers.fromInput({ origin: Product.origin }) }
        const tags = yield* Effect.all([
          tagOf(me["me.get"](undefined, nobody)),
          tagOf(me["me.get"](undefined, gone.as)),
          tagOf(me["me.get"](undefined, elsewhere)),
          tagOf(me["me.get"]()),
          tagOf(rest["users.list"](undefined, ada.as)),
          tagOf(rest["users.list"](undefined, elsewhere)),
        ])
        const allowed = yield* me["me.get"](undefined, ada.as)
        const everyone = yield* rest["users.list"](undefined, root.as)

        assert.deepStrictEqual(tags, [
          "NotSignedIn",
          "NotSignedIn",
          "NotAllowed",
          "NotAllowed",
          "NotAllowed",
          "NotAllowed",
        ])
        assert.strictEqual(allowed.id, ada.user.id)
        assert.isAtLeast(everyone.length, 2)
      }),
    )
  })

  describe("a person", () => {
    it.effect("changes their own name and nothing else", () =>
      Effect.gen(function* () {
        const me = yield* account
        const ada = yield* person("self-ada")
        const renamed = yield* me["me.rename"]({ firstName: "Augusta", lastName: "King" }, ada.as)

        assert.deepInclude(renamed, { ...ada.user, firstName: "Augusta", lastName: "King" })
      }),
    )

    it.effect("renames passkeys, and removes all but the last", () =>
      Effect.gen(function* () {
        const me = yield* account
        const passkeys = yield* Passkeys
        const ada = yield* person("keys-ada")
        const other = yield* person("keys-other")
        yield* passkeys.restore(passkeyOf(ada.user.id, "key-one"))
        yield* passkeys.restore(passkeyOf(ada.user.id, "key-two"))
        yield* passkeys.restore(passkeyOf(other.user.id, "key-other"))
        const one = CredentialId.make("key-one")
        yield* me["me.renamePasskey"]({ id: one, name: "Laptop" }, ada.as)
        const listed = yield* me["me.passkeys"](undefined, ada.as)
        const theirs = yield* Effect.flip(
          me["me.renamePasskey"]({ id: CredentialId.make("key-other"), name: "x" }, ada.as),
        )
        yield* me["me.removePasskey"]({ id: one }, ada.as)
        const last = yield* Effect.flip(
          me["me.removePasskey"]({ id: CredentialId.make("key-two") }, ada.as),
        )
        const audit = yield* me["me.audit"](undefined, ada.as)

        assert.sameMembers(
          listed.map(({ name }) => name),
          ["Laptop", "key-two"],
        )
        assert.notProperty(listed[0], "key")
        assert.include(theirs, { _tag: "Refused", reason: "this passkey is not yours" })
        assert.include(last, { _tag: "Refused" })
        assert.deepStrictEqual(
          audit.map(({ event }) => event._tag),
          ["PasskeyRemoved"],
        )
      }),
    )

    it.effect("sees their sessions, and ends one", () =>
      Effect.gen(function* () {
        const me = yield* account
        const ada = yield* person("sessions-ada")
        yield* Product.headersFor(ada.user)
        const before = yield* me["me.sessions"](undefined, ada.as)
        const other = before.find(({ isThisOne }) => !isThisOne)
        if (other === undefined) return assert.fail("there should be another session")
        yield* me["me.endSession"]({ id: other.id }, ada.as)
        const after = yield* me["me.sessions"](undefined, ada.as)

        assert.strictEqual(before.filter(({ isThisOne }) => isThisOne).length, 1)
        assert.deepStrictEqual(
          after.map(({ isThisOne }) => isThisOne),
          [true],
        )
      }),
    )

    it.effect("sees the apps they use, and revokes one of their own", () =>
      Effect.gen(function* () {
        const me = yield* account
        const clients = yield* Clients
        const ada = yield* person("apps-ada")
        const other = yield* person("apps-other")
        const { view } = yield* clients.create(settings())
        const grant = yield* grantTo(ada.user.id, view.id)
        yield* grantTo(ada.user.id, ClientId.make("removed-app"))
        const theirs = yield* grantTo(other.user.id, view.id)
        const apps = yield* me["me.apps"](undefined, ada.as)
        const refused = yield* Effect.flip(me["me.revokeApp"]({ grant: theirs.id }, ada.as))
        yield* me["me.revokeApp"]({ grant: grant.id }, ada.as)
        const left = yield* me["me.apps"](undefined, ada.as)

        assert.sameMembers(
          apps.map(({ name }) => name),
          ["Sprocket", "removed-app"],
        )
        assert.strictEqual(refused._tag, "Refused")
        assert.strictEqual(left.length, 1)
      }),
    )
  })

  describe("an admin", () => {
    it.effect("creates, changes, invites, previews and removes people", () =>
      Effect.gen(function* () {
        const rest = yield* admin
        const passkeys = yield* Passkeys
        const root = yield* person("people-root", { admin: true })
        const made = yield* rest["users.create"]({ profile: profile("people-new") }, root.as)
        yield* passkeys.restore(passkeyOf(made.id, "people-key"))
        const taken = yield* Effect.flip(
          rest["users.create"]({ profile: profile("people-new") }, root.as),
        )
        const changed = yield* rest["users.update"](
          { id: made.id, profile: profile("people-new", { claims: { team: "x" } }) },
          root.as,
        )
        const link = yield* rest["users.link"]({ id: made.id }, root.as)
        const claims = yield* rest["users.previewClaims"]({ id: made.id }, root.as)
        yield* rest["users.signOut"]({ id: made.id }, root.as)
        yield* rest["users.remove"]({ id: made.id }, root.as)
        const left = yield* passkeys.ofAccount(made.id)
        const missing = yield* Effect.flip(rest["users.link"]({ id: made.id }, root.as))
        const audit = yield* rest["audit.list"](undefined, root.as)

        assert.include(taken, { _tag: "Refused" })
        assert.deepStrictEqual(changed.claims, { team: "x" })
        assert.match(Redacted.value(link), /^https:\/\/id\.example\/link\/[A-Za-z0-9_-]{43}$/)
        assert.deepInclude(claims, { team: "x", preferred_username: "people-new" })
        assert.deepStrictEqual(left, [])
        assert.include(missing, { _tag: "Refused", reason: "this person is gone" })
        assert.includeMembers(
          audit.map(({ event }) => event._tag),
          ["AccountChanged", "LinkMade", "SignedOutEverywhere"],
        )
      }),
    )

    it.effect("who disables someone signs them out of everything", () =>
      Effect.gen(function* () {
        const rest = yield* admin
        const me = yield* account
        const sessions = yield* Sessions
        const root = yield* person("disable-root", { admin: true })
        const ada = yield* person("disable-ada")
        yield* grantTo(ada.user.id, ClientId.make("app"))
        yield* rest["users.update"](
          { id: ada.user.id, profile: profile("disable-ada", { disabled: true }) },
          root.as,
        )
        const open = yield* sessions.ofAccount(ada.user.id)
        const refused = yield* tagOf(me["me.get"](undefined, ada.as))
        const grants = yield* Effect.flatMap(Grants, (all) => all.ofAccount(ada.user.id))

        assert.deepStrictEqual(open, [])
        assert.strictEqual(refused, "NotSignedIn")
        assert.deepStrictEqual(
          grants.map(({ status }) => status),
          ["Revoked"],
        )
      }),
    )

    it.effect("cannot leave the place without an admin", () =>
      Effect.gen(function* () {
        const rest = yield* admin
        const users = yield* Users
        const everyone = yield* users.list
        const root = yield* person("last-root", { admin: true })
        yield* Effect.forEach(
          everyone.filter((user) => user.admin),
          (user) => users.update(user.id, { ...user, admin: false }),
        )
        const refusals = yield* Effect.all([
          Effect.flip(rest["users.remove"]({ id: root.user.id }, root.as)),
          Effect.flip(
            rest["users.update"](
              { id: root.user.id, profile: profile("last-root", { admin: false }) },
              root.as,
            ),
          ),
          Effect.flip(
            rest["users.update"](
              { id: root.user.id, profile: profile("last-root", { admin: true, disabled: true }) },
              root.as,
            ),
          ),
        ])

        refusals.map((refusal) =>
          assert.include(refusal, { reason: "somebody has to stay an admin" }),
        )
      }),
    )

    it.effect("manages groups", () =>
      Effect.gen(function* () {
        const rest = yield* admin
        const root = yield* person("groups-root", { admin: true })
        const name = GroupName.make("Crew")
        const group = yield* rest["groups.create"]({ name, claims: {} }, root.as)
        const taken = yield* Effect.flip(rest["groups.create"]({ name, claims: {} }, root.as))
        yield* rest["groups.update"]({ group: { ...group, claims: { a: 1 } } }, root.as)
        const listed = yield* rest["groups.list"](undefined, root.as)
        yield* rest["groups.remove"]({ id: group.id }, root.as)
        const none = yield* rest["groups.list"](undefined, root.as)

        assert.include(taken, { reason: "another group has that name" })
        assert.deepStrictEqual(listed, [{ ...group, claims: { a: 1 } }])
        assert.deepStrictEqual(none, [])
      }),
    )

    it.effect("registers apps, changes them, rotates their secrets, and removes them", () =>
      Effect.gen(function* () {
        const rest = yield* admin
        const registry = yield* ClientRegistry
        const root = yield* person("clients-root", { admin: true })
        const made = yield* rest["clients.create"]({ settings: settings() }, root.as)
        const id = made.client.id
        const changed = yield* rest["clients.update"](
          {
            id,
            settings: settings({
              name: "Renamed",
              backchannelLogoutUri: WebUrl.make("https://app.example/out"),
              logoUri: WebUrl.make("https://app.example/logo.png"),
              launchUri: WebUrl.make("https://app.example/"),
              access: {
                _tag: "Groups",
                groups: [GroupId.make("01a22baa-1952-74b8-b6da-b73d7bbfada1")],
              },
            }),
          },
          root.as,
        )
        const second = yield* rest["clients.newSecret"]({ id }, root.as)
        const third = yield* rest["clients.newSecret"]({ id }, root.as)
        const trimmed = yield* rest["clients.dropOldSecrets"]({ id }, root.as)
        const stored = yield* registry.find(id)
        yield* rest["clients.remove"]({ id }, root.as)
        const gone = yield* Effect.flip(rest["clients.newSecret"]({ id }, root.as))
        const left = yield* rest["clients.list"](undefined, root.as)

        assert.isTrue(Option.isSome(made.secret) && Option.isSome(second.secret))
        assert.strictEqual(changed.settings.name, "Renamed")
        assert.deepStrictEqual([second.client.secrets, third.client.secrets], [2, 2])
        assert.strictEqual(trimmed.secrets, 1)
        assert.deepInclude(Option.getOrThrow(stored).metadata, {
          backchannel_logout_uri: "https://app.example/out",
          logo_uri: "https://app.example/logo.png",
        })
        assert.include(gone, { reason: "this app is gone" })
        assert.notInclude(
          left.map((view) => view.id),
          id,
        )
      }),
    )

    it.effect("gives a public app no secret, and cannot waive its PKCE", () =>
      Effect.gen(function* () {
        const rest = yield* admin
        const registry = yield* ClientRegistry
        const root = yield* person("public-root", { admin: true })
        const made = yield* rest["clients.create"](
          { settings: settings({ isPublic: true, pkce: "Optional" }) },
          root.as,
        )
        const renewed = yield* rest["clients.newSecret"]({ id: made.client.id }, root.as)
        const stored = yield* registry.find(made.client.id)

        assert.isTrue(Option.isNone(made.secret) && Option.isNone(renewed.secret))
        assert.include(Option.getOrThrow(stored), { pkce: "Required" })
      }),
    )
  })

  describe("clients moved from elsewhere", () => {
    it.effect("keep their id and secret hash, once", () =>
      Effect.gen(function* () {
        const clients = yield* Clients
        const known = {
          id: ClientId.make("moved"),
          secrets: [HeldSecret.cases.Sha256.make({ hash: SecretHash.make("a".repeat(43)) })],
        }
        const made = yield* clients.create(settings(), known)
        const again = yield* Effect.flip(clients.create(settings(), known))

        assert.strictEqual(made.view.id, "moved")
        assert.isTrue(Option.isNone(made.secret))
        assert.include(again, { _tag: "ClientRefused" })
      }),
    )
  })

  it.effect("ignores a revocation of nothing", () =>
    Effect.gen(function* () {
      const me = yield* account
      const ada = yield* person("nothing-ada")
      const refused = yield* tagOf(
        me["me.revokeApp"]({ grant: GrantId.make("01a22baa-1952-74b8-b6da-b73d7bbfada1") }, ada.as),
      )

      assert.strictEqual(refused, "Refused")
    }),
  )
})
