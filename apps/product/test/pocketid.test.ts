import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { ClientAuthentication } from "@effect-oidc/provider/client/ClientAuthentication"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { AccountId, ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Parameters } from "@effect-oidc/provider/endpoint/Parameters"
import { Passkeys } from "@effect-oidc/passkeys/Passkeys"
import { BunCrypto, BunServices } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { mayUse } from "../src/access/ClientAccess.ts"
import { ApiKeys } from "../src/account/ApiKeys.ts"
import { AuditEvent, AuditLog, fromInside } from "../src/audit/AuditLog.ts"
import { Clients } from "../src/clients/Clients.ts"
import { importPocketId } from "../src/pocketid/PocketIdImport.ts"
import { Username } from "../src/users/User.ts"
import { Users } from "../src/users/Users.ts"
import * as Pocket from "./PocketIdFixture.ts"
import * as Product from "./Product.ts"

const Moved = Pocket.layer.pipe(
  Layer.provide(BunServices.layer),
  Layer.provide(BunCrypto.layer),
  Layer.provideMerge(Product.layer),
)

const isLetIn = Effect.fnUntraced(function* (
  client: string,
  secret: string,
  how: "basic" | "post",
) {
  const authentication = yield* ClientAuthentication
  const basic = Option.some(`Basic ${btoa(`${client}:${secret}`)}`)
  const posted = Parameters.make({ client_id: client, client_secret: secret })
  const presented =
    how === "basic"
      ? { authorization: basic, parameters: Parameters.make({}) }
      : { authorization: Option.none(), parameters: posted }

  return yield* Effect.isSuccess(authentication.authenticate({ ...presented, proofs: {} }))
})

const onto = (adminName: string) =>
  Pocket.layer.pipe(
    Layer.provide(BunServices.layer),
    Layer.provide(BunCrypto.layer),
    Layer.provideMerge(Product.layerWith({ OIDC_ADMIN: adminName })),
  )

const adaByName = Effect.gen(function* () {
  const users = yield* Users
  const found = yield* users.named(Username.make("ada"))

  return Option.getOrThrow(found)
})

layer(onto("ada"))("an admin from the first start, with a moved admin's name,", (it) => {
  it.effect("makes room while nobody has used it, and its token stops", () =>
    Effect.gen(function* () {
      const keys = yield* ApiKeys
      const before = yield* adaByName
      const imported = yield* importPocketId()
      const after = yield* adaByName
      const left = yield* keys.ofAccount(before.id)

      assert.notStrictEqual(before.id, Pocket.ids.ada)
      assert.strictEqual(after.id, Pocket.ids.ada)
      assert.deepInclude(imported, { users: 2, passkeys: 2 })
      assert.deepStrictEqual(left, [])
    }),
  )
})

layer(onto("ada"))("an admin from the first start that was used", (it) => {
  it.effect("stays", () =>
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const before = yield* adaByName
      yield* audit.append(
        AuditEvent.cases.LinkUsed.make({ purpose: "setup" }),
        before.id,
        fromInside,
      )
      const imported = yield* importPocketId()
      const after = yield* adaByName

      assert.strictEqual(after.id, before.id)
      assert.strictEqual(imported.users, 1)
      assert.include(
        imported.notes,
        "person Ada was not moved: this username belongs to someone else",
      )
    }),
  )
})

layer(onto("grace"))("an admin from the first start, with another person's name,", (it) => {
  it.effect("stays, so someone who is no admin cannot take it over", () =>
    Effect.gen(function* () {
      const imported = yield* importPocketId()

      assert.include(
        imported.notes,
        "person grace was not moved: this username belongs to someone else",
      )
    }),
  )
})

layer(Moved)("moving from Pocket ID", (it) => {
  it.effect("brings everything that fits, says what does not, and can run again", () =>
    Effect.gen(function* () {
      const first = yield* importPocketId()
      const again = yield* importPocketId()

      assert.deepInclude(first, { users: 2, groups: 1, passkeys: 2, clients: 6 })
      assert.deepInclude(again, { users: 0, groups: 0, passkeys: 0, clients: 0 })
      assert.includeMembers(
        [...first.notes],
        [
          "group -odd- was not moved: its name cannot be used here",
          "person Ada is now ada",
          "person not a name was not moved: their details cannot be used here",
          "passkey Broken was not moved: its key is not supported",
          "passkey Orphan has no owner here",
          "app mixed lost the address https://mixed.example/*: it must be exact and secure",
          "app mixed lost the address http://lan/cb: it must be exact and secure",
          "app mixed had a logo; set its address again",
          "app federated lost an issuer it trusted: its keys or address cannot be used here",
          "app expired has no usable secret; make it a new one",
          "app expired had a logo; set its address again",
          "app expired lost an address to return to after signing out",
          "app expired lost its address to tell about sign-outs",
          "app expired lost the address to open it at",
          "app disabled was not moved: it is disabled",
          "app document was not moved: it describes itself in a document",
          "app nowhere was not moved: its settings cannot be used here",
        ],
      )
      assert.isTrue(again.notes.includes("person Ada was already here"))
    }),
  )

  it.effect("keeps each person's id, groups, claims and passkeys", () =>
    Effect.gen(function* () {
      yield* importPocketId()
      const accounts = yield* AccountProvider
      const passkeys = yield* Passkeys
      const ada = AccountId.make(Pocket.ids.ada)
      const account = Option.getOrThrow(yield* accounts.find(ada))
      const own = yield* passkeys.ofAccount(ada)
      const nameless = yield* passkeys.ofAccount(AccountId.make(Pocket.ids.grace))

      assert.deepInclude(account.claims, {
        preferred_username: "ada",
        email: "ada@example.com",
        email_verified: true,
        groups: ["crew"],
        team: "engines",
        level: 7,
        roles: ["a"],
      })
      assert.sameMembers([...(account.scopes?.["profile"] ?? [])], ["team", "level", "roles"])
      assert.deepStrictEqual(
        own.map(({ id, name }) => [atob(id.replaceAll("-", "+").replaceAll("_", "/")), name]),
        [["credential Laptop", "Laptop"]],
      )
      assert.deepStrictEqual(
        nameless.map(({ name }) => name),
        ["Passkey"],
      )
    }),
  )

  it.effect("keeps every app's secrets, presented either way", () =>
    Effect.gen(function* () {
      yield* importPocketId()
      const answers = yield* Effect.all([
        isLetIn("mixed", Pocket.bcryptSecret, "basic"),
        isLetIn("mixed", Pocket.bcryptSecret, "post"),
        isLetIn("mixed", "wrong", "basic"),
        isLetIn("hashed", Pocket.shaSecret, "basic"),
        isLetIn("hashed", Pocket.shaSecret, "post"),
        isLetIn("hashed", Pocket.bcryptSecret, "basic"),
        isLetIn("expired", Pocket.shaSecret, "basic"),
        isLetIn("members", "anything", "basic"),
      ])

      assert.deepStrictEqual(answers, [true, true, false, true, true, false, false, false])
    }),
  )

  it.effect("keeps an app as strict as it was", () =>
    Effect.gen(function* () {
      yield* importPocketId()
      const clients = yield* Clients
      const strict = yield* clients.find(ClientId.make("federated"))
      const usual = yield* clients.find(ClientId.make("mixed"))

      assert.deepInclude(strict.metadata, {
        default_max_age: 0,
        require_pushed_authorization_requests: true,
      })
      assert.notProperty(usual.metadata, "default_max_age")
      assert.notProperty(usual.metadata, "require_pushed_authorization_requests")
    }),
  )

  it.effect("keeps the issuers an app trusts, with what Pocket ID took for granted", () =>
    Effect.gen(function* () {
      yield* importPocketId()
      const clients = yield* Clients
      const views = yield* clients.list
      const trusted = views.find(({ id }) => id === "federated")?.settings.federated ?? []

      assert.deepStrictEqual(
        trusted.map(({ audience, issuer, jwks, jwks_uri, single_use, subject }) => [
          issuer,
          subject,
          audience,
          single_use,
          jwks_uri ?? jwks?.keys.length,
        ]),
        [
          [
            "https://platform.example/",
            "federated",
            undefined,
            true,
            "https://platform.example/.well-known/jwks.json",
          ],
          ["https://other.example", "job", "api://us", undefined, 1],
        ],
      )
    }),
  )

  it.effect("lets an old secret go once a new one takes over", () =>
    Effect.gen(function* () {
      yield* importPocketId()
      const clients = yield* Clients
      const mixed = ClientId.make("mixed")
      const rotated = yield* clients.newSecret(mixed)
      const during = yield* isLetIn("mixed", Pocket.bcryptSecret, "basic")
      const trimmed = yield* clients.dropOldSecrets(mixed)
      const after = yield* isLetIn("mixed", Pocket.bcryptSecret, "basic")

      assert.deepStrictEqual([rotated.view.secrets, trimmed.secrets], [2, 1])
      assert.deepStrictEqual([during, after], [true, false])
    }),
  )

  it.effect("keeps who may use each app, so one closed to everybody stays closed", () =>
    Effect.gen(function* () {
      yield* importPocketId()
      const registry = yield* ClientRegistry
      const users = yield* Users
      const people = yield* Effect.forEach([Pocket.ids.ada, Pocket.ids.grace], (id) =>
        users.find(AccountId.make(id)),
      )
      const [ada, grace] = people.map(Option.getOrThrow)
      const apps = yield* Effect.forEach(["hashed", "members", "nobody"], (id) =>
        registry.find(ClientId.make(id)),
      )
      if (ada === undefined || grace === undefined) return assert.fail("both were moved")

      assert.deepStrictEqual(
        apps.map(Option.getOrThrow).map((app) => [mayUse(app, ada), mayUse(app, grace)]),
        [
          [true, true],
          [true, false],
          [false, false],
        ],
      )
    }),
  )
})
