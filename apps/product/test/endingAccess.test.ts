import { Parameters } from "@effect-oidc/provider/endpoint/Parameters"
import * as Features from "@effect-oidc/provider/feature/Features"
import { SignInHolders } from "@effect-oidc/provider/interaction/SignInHolders"
import { TokenRules } from "@effect-oidc/provider/token/TokenRules"
import type { Grant } from "@effect-oidc/provider/grant/Grant"
import { Grants } from "@effect-oidc/provider/grant/Grants"
import { ClientId, Scope, type AccountId } from "@effect-oidc/provider/identifier/Ids"
import { RedirectUri, WebUrl } from "@effect-oidc/provider/identifier/Uris"
import { Logout } from "@effect-oidc/provider/logout/Logout"
import { Sessions, type Session } from "@effect-oidc/provider/session/Sessions"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Passkeys } from "@effect-oidc/passkeys/Passkeys"
import { CredentialId } from "@effect-oidc/webauthn/Ids"
import { BunServices } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Array, Context, DateTime, Effect, Layer, Option, Redacted } from "effect"
import { HttpRouter, HttpServer, type Headers } from "effect/http"
import { SignOut } from "../src/access/SignOut.ts"
import { Administration } from "../src/admin/Administration.ts"
import { SelfService } from "../src/account/SelfService.ts"
import { ClientAccess, Clients, type ClientSettings } from "../src/clients/Clients.ts"
import { GroupName, Groups } from "../src/groups/Groups.ts"
import { Users } from "../src/users/Users.ts"
import * as Server from "../src/app/Server.ts"
import { Settings } from "../src/app/Settings.ts"
import { NewPassword, Passwords } from "../src/passwords/Passwords.ts"
import { passkeyOf, profile } from "./Domain.ts"
import * as Product from "./Product.ts"

const settings: ClientSettings = {
  name: "App",
  redirectUris: [RedirectUri.make("https://app.example/cb")],
  postLogoutRedirectUris: [],
  backchannelLogoutUri: WebUrl.make("https://127.0.0.1/logout"),
  isPublic: false,
  pkce: "Required",
  consent: "Implicit",
  access: ClientAccess.cases.Everyone.make({}),
}

const scopes = [Scope.make("openid")]

const seen = { address: "192.0.2.1", agent: "Desk browser" }

const signedIn = Effect.fnUntraced(function* (account: AccountId) {
  const sessions = yield* Sessions
  const at = yield* DateTime.now
  const { session } = yield* sessions.start({ account, at })

  return session
})

const granted = Effect.fnUntraced(function* (session: Session, client: ClientId) {
  const grants = yield* Grants

  return yield* grants.open({ client, signIn: session.signIn, session: session.id, scopes })
})

const started = Effect.fnUntraced(function* (name: string, changes: Partial<ClientSettings> = {}) {
  const clients = yield* Clients
  const { view } = yield* clients.create({ ...settings, ...changes })
  const { user } = yield* Product.person(name)
  const session = yield* signedIn(user.id)
  const grant = yield* granted(session, view.id)

  return { user, session, grant, client: view.id }
})

const toldOf = Effect.fnUntraced(function* (client: ClientId) {
  const records = yield* Records
  const waiting = yield* records.tagged("logout-outbox", "pending")

  return waiting.filter(({ value }) => JSON.stringify(value).includes(`"${client}"`)).length
})

const isWorking = Effect.fnUntraced(function* ({ id }: Grant) {
  const grants = yield* Grants

  return yield* Effect.isSuccess(grants.active(id))
})

const mayHaveTokens = Effect.fnUntraced(function* (id: ClientId, grant: Grant) {
  const clients = yield* Clients
  const rules = yield* Features.view(TokenRules)
  const all = yield* rules.all
  const client = yield* clients.find(id)
  const presented = {
    authorization: Option.none(),
    parameters: Parameters.make({}),
    proofs: {},
  }

  return yield* Effect.isSuccess(
    Effect.forEach(all, (rule) => rule({ client, grant, scopes, presented })),
  )
})

class Site extends Context.Service<
  Site,
  { readonly send: (request: Request) => Effect.Effect<Response> }
>()("@effect-oidc/product/test/EndingSite") {
  static readonly layer = Layer.effect(
    Site,
    Effect.gen(function* () {
      const configured = yield* Settings
      const { handler } = HttpRouter.toWebHandler(
        Server.layer.pipe(
          Layer.provide(Layer.succeed(Settings, configured)),
          Layer.provide(BunServices.layer),
          Layer.provide(HttpServer.layerServices),
        ),
        { disableLogger: true },
      )

      return Site.of({ send: (request) => Effect.promise(() => handler(request)) })
    }),
  )
}

const posted = Effect.fnUntraced(function* (path: string, body: string, headers: Headers.Headers) {
  const site = yield* Site
  const type = { "content-type": "application/x-www-form-urlencoded" }
  const response = yield* site.send(
    new Request(`${Product.origin}${path}`, {
      method: "POST",
      headers: { ...headers, ...type },
      body,
      redirect: "manual",
    }),
  )

  return response.status
})

const root = Effect.map(Product.person("root", { admin: true }), ({ user }) => user)

layer(Product.layerWith({ OIDC_PASSWORDS: "true" }))("ending access", (it) => {
  it.effect("signing out of one session tells its apps", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const { client, grant, session } = yield* started("told-logout")
      yield* logout.end(session)

      assert.isFalse(yield* isWorking(grant))
      assert.strictEqual(yield* toldOf(client), 1)
    }),
  )

  it.effect("disabling someone tells the apps", () =>
    Effect.gen(function* () {
      const admin = yield* Administration
      const { id } = yield* root
      const { client, grant, user } = yield* started("told-disabled")
      yield* admin.updatePerson(id, user.id, profile("told-disabled", { disabled: true }))

      assert.isFalse(yield* isWorking(grant))
      assert.strictEqual(yield* toldOf(client), 1)
    }),
  )

  it.effect("an admin's sign-out tells the apps", () =>
    Effect.gen(function* () {
      const admin = yield* Administration
      const { client, user } = yield* started("told-signed-out")
      yield* admin.signOut(user.id)

      assert.strictEqual(yield* toldOf(client), 1)
    }),
  )

  it.effect("one's own sign-out everywhere tells the apps", () =>
    Effect.gen(function* () {
      const self = yield* SelfService
      const { client, user } = yield* started("told-own")
      yield* self.signOutEverywhere(user, seen)

      assert.strictEqual(yield* toldOf(client), 1)
    }),
  )

  it.effect("removing someone tells the apps", () =>
    Effect.gen(function* () {
      const admin = yield* Administration
      const { id } = yield* Effect.map(
        Product.person("root-2", { admin: true }),
        (made) => made.user,
      )
      const { client, user } = yield* started("told-removed")
      yield* admin.removePerson(id, user.id)

      assert.strictEqual(yield* toldOf(client), 1)
    }),
  )

  it.effect("ending one of one's sessions ends its grants and tells its apps", () =>
    Effect.gen(function* () {
      const self = yield* SelfService
      const { client, grant, session, user } = yield* started("one-session")
      yield* self.endSession(user, session.id)

      assert.isFalse(yield* isWorking(grant))
      assert.strictEqual(yield* toldOf(client), 1)
    }),
  )

  it.effect("losing the group that an app asks for ends its grants and tells it", () =>
    Effect.gen(function* () {
      const admin = yield* Administration
      const groups = yield* Groups
      const users = yield* Users
      const staff = yield* groups.create(GroupName.make("staff"), {})
      const { id } = yield* Effect.map(
        Product.person("root-3", { admin: true }),
        (made) => made.user,
      )
      const { client, grant, user } = yield* started("left-group", {
        access: ClientAccess.cases.Groups.make({ groups: [staff.id] }),
      })
      const member = profile("left-group", { groups: [staff.id] })
      yield* users.update(user.id, member)
      yield* admin.updatePerson(id, user.id, { ...member, groups: [] })

      assert.isFalse(yield* isWorking(grant))
      assert.strictEqual(yield* toldOf(client), 1)
    }),
  )

  it.effect("removing a group ends what its members had from it", () =>
    Effect.gen(function* () {
      const admin = yield* Administration
      const groups = yield* Groups
      const users = yield* Users
      const guests = yield* groups.create(GroupName.make("guests"), {})
      const { client, grant, user } = yield* started("group-removed", {
        access: ClientAccess.cases.Groups.make({ groups: [guests.id] }),
      })
      yield* users.update(user.id, profile("group-removed", { groups: [guests.id] }))
      yield* admin.removeGroup(user.id, guests.id)

      assert.isFalse(yield* isWorking(grant))
      assert.strictEqual(yield* toldOf(client), 1)
    }),
  )

  it.effect("narrowing an app to a group ends what others had, and not its members'", () =>
    Effect.gen(function* () {
      const admin = yield* Administration
      const groups = yield* Groups
      const users = yield* Users
      const few = yield* groups.create(GroupName.make("few"), {})
      const out = yield* started("narrowed-out")
      const { user } = yield* Product.person("narrowed-in")
      yield* users.update(user.id, profile("narrowed-in", { groups: [few.id] }))
      const session = yield* signedIn(user.id)
      const kept = yield* granted(session, out.client)
      yield* admin.updateClient(user.id, out.client, {
        ...settings,
        access: ClientAccess.cases.Groups.make({ groups: [few.id] }),
      })

      assert.deepStrictEqual([yield* isWorking(out.grant), yield* isWorking(kept)], [false, true])
      assert.strictEqual(yield* toldOf(out.client), 1)
    }),
  )

  it.effect("no token is given to someone who may no longer use the app", () =>
    Effect.gen(function* () {
      const groups = yield* Groups
      const users = yield* Users
      const club = yield* groups.create(GroupName.make("club"), {})
      const { client, grant, user } = yield* started("no-token", {
        access: ClientAccess.cases.Groups.make({ groups: [club.id] }),
      })
      const outside = yield* mayHaveTokens(client, grant)
      yield* users.update(user.id, profile("no-token", { groups: [club.id] }))
      const inside = yield* mayHaveTokens(client, grant)
      yield* users.update(user.id, profile("no-token", { groups: [club.id], disabled: true }))
      const off = yield* mayHaveTokens(client, grant)
      const { signIn: _, ...machine } = grant

      assert.deepStrictEqual([outside, inside, off], [false, true, false])
      assert.isTrue(yield* mayHaveTokens(client, machine))
    }),
  )

  it.effect("new credentials end every grant and every other session, and tell the apps", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const signOut = yield* SignOut
      const { client, grant, session, user } = yield* started("new-credentials")
      const here = yield* signedIn(user.id)
      yield* signOut.changedCredentials(user.id, Option.some(here.id))
      const open = yield* sessions.ofAccount(user.id)
      const next = yield* Effect.flatMap(Effect.fromOption(Array.head(open)), (each) =>
        granted(each, client),
      )

      assert.isFalse(yield* isWorking(grant))
      assert.strictEqual(yield* toldOf(client), 1)
      assert.notStrictEqual(session.id, here.id)
      assert.deepStrictEqual(
        open.map(({ id }) => id),
        [here.id],
      )
      assert.isTrue(yield* isWorking(next))
    }),
  )

  it.effect("a passkey removed is such a change", () =>
    Effect.gen(function* () {
      const passkeys = yield* Passkeys
      const self = yield* SelfService
      const sessions = yield* Sessions
      const { grant, user } = yield* started("passkey-removed")
      const here = yield* signedIn(user.id)
      yield* passkeys.restore(passkeyOf(user.id, "lost"))
      yield* passkeys.restore(passkeyOf(user.id, "kept"))
      const person = { user, session: Option.some(here.id) }
      yield* self.removePasskey(person, CredentialId.make("lost"), seen)
      const open = yield* sessions.ofAccount(user.id)

      assert.isFalse(yield* isWorking(grant))
      assert.deepStrictEqual(
        open.map(({ id }) => id),
        [here.id],
      )
    }),
  )

  it.effect("new credentials keep no session that was signed out meanwhile", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const sessions = yield* Sessions
      const { session, user } = yield* started("kept-nothing")
      yield* logout.endAccount(user.id)
      yield* logout.endAccount(user.id, { keep: session })

      assert.deepStrictEqual(yield* sessions.ofAccount(user.id), [])
    }),
  )

  it.effect("a sign-in or a grant that overlaps with signing out does not survive it", () =>
    Effect.gen(function* () {
      const admin = yield* Administration
      const { client, session, user } = yield* started("overlapping")
      yield* admin.signOut(user.id)
      const late = yield* granted(session, client)

      assert.isFalse(yield* isWorking(late))
    }),
  )

  it.effect("a grant that overlaps with one session's end does not survive it", () =>
    Effect.gen(function* () {
      const logout = yield* Logout
      const { client, session } = yield* started("overlapping-one")
      yield* logout.end(session)
      const late = yield* granted(session, client)

      assert.isFalse(yield* isWorking(late))
    }),
  )
})

const weaker = Product.layerWith({
  OIDC_SIGN_OUT_DISABLED: "false",
  OIDC_SIGN_OUT_NEW_CREDENTIALS: "false",
  OIDC_SIGN_OUT_LOST_ACCESS: "false",
})

layer(weaker)("ending access, where it is turned off", (it) => {
  it.effect("ends nothing when someone is disabled, loses access or has new credentials", () =>
    Effect.gen(function* () {
      const admin = yield* Administration
      const groups = yield* Groups
      const signOut = yield* SignOut
      const { id } = yield* root
      const team = yield* groups.create(GroupName.make("team"), {})
      const access = ClientAccess.cases.Groups.make({ groups: [team.id] })
      const { client, grant, session, user } = yield* started("left-on", { access })
      yield* admin.updatePerson(id, user.id, profile("left-on"))
      yield* admin.removeGroup(id, team.id)
      yield* signOut.changedCredentials(user.id, Option.none())
      const mayStill = yield* mayHaveTokens(client, grant)
      yield* admin.updatePerson(id, user.id, profile("left-on", { disabled: true }))
      const sessions = yield* Effect.flatMap(Sessions, (all) => all.ofAccount(user.id))
      const whileDisabled = yield* isWorking(grant)
      yield* admin.updatePerson(id, user.id, profile("left-on"))

      assert.deepStrictEqual([mayStill, whileDisabled], [true, false])
      assert.isTrue(yield* isWorking(grant))
      assert.strictEqual(yield* toldOf(client), 0)
      assert.isTrue(sessions.some((each) => each.id === session.id))
    }),
  )
})

const Anyone = Site.layer.pipe(Layer.provideMerge(Product.layer))

layer(Anyone, { excludeTestServices: true })("a page that nobody asked for", (it) => {
  it.effect("leads to one's apps, which can be opened from there", () =>
    Effect.gen(function* () {
      const clients = yield* Clients
      const groups = yield* Groups
      const site = yield* Site
      const few = yield* groups.create(GroupName.make("few-launch"), {})
      const launchUri = WebUrl.make("https://app.example/open")
      yield* clients.create({ ...settings, name: "Opened", launchUri })
      yield* clients.create({ ...settings, name: "No address" })
      yield* clients.create({
        ...settings,
        name: "Not mine",
        launchUri,
        access: ClientAccess.cases.Groups.make({ groups: [few.id] }),
      })
      const { user } = yield* Product.person("launcher")
      const { headers } = yield* Product.headersFor(user)
      const path = `/interaction/${"i".repeat(43)}`
      const lost = yield* site.send(new Request(`${Product.origin}${path}`))
      const lostPage = yield* Effect.promise(() => lost.text())
      const own = yield* site.send(new Request(`${Product.origin}/account`, { headers }))
      const ownPage = yield* Effect.promise(() => own.text())

      assert.strictEqual(lost.status, 410)
      assert.include(lostPage, 'href="/account"')
      assert.include(ownPage, '<a href="https://app.example/open">Opened</a>')
      assert.notInclude(ownPage, ">Not mine<")
      assert.notInclude(ownPage, ">No address<")
    }),
  )

  it.effect("and a late sign-in is held here", () =>
    Effect.gen(function* () {
      const holders = yield* Features.view(SignInHolders)

      assert.deepStrictEqual([...(yield* holders.names)], ["held"])
    }),
  )
})

const Served = Site.layer.pipe(Layer.provideMerge(Product.layerWith({ OIDC_PASSWORDS: "true" })))

layer(Served, { excludeTestServices: true })("new credentials from the account page", (it) => {
  it.effect.each([
    ["/account/password", "password=a-long-enough-password"],
    ["/account/password/remove", ""],
    ["/account/code/remove", ""],
  ] as const)(
    "%s ends every grant and other session",
    Effect.fnUntraced(function* ([path, body]) {
      const passkeys = yield* Passkeys
      const passwords = yield* Passwords
      const sessions = yield* Sessions
      const { grant, user } = yield* started(`at${path.replaceAll("/", "-")}`)
      yield* passwords.set(user.id, NewPassword.make(Redacted.make("a long enough password")))
      yield* passkeys.restore(passkeyOf(user.id, `key${path.replaceAll("/", "-")}`))
      const { headers } = yield* Product.headersFor(user)
      const status = yield* posted(path, body, headers)
      const open = yield* sessions.ofAccount(user.id)

      assert.strictEqual(status, 303)
      assert.isFalse(yield* isWorking(grant))
      assert.lengthOf(open, 1)
    }),
  )
})
