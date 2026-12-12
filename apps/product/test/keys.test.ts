import * as Features from "@effect-oidc/provider/feature/Features"
import { AuthorizationFields } from "@effect-oidc/provider/authorization/Authorization"
import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Sessions } from "@effect-oidc/provider/session/Sessions"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { BunServices } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Duration, Effect, FileSystem, Layer, Option, Redacted } from "effect"
import { Headers } from "effect/http"
import { RpcTest } from "effect/rpc"
import { TestClock } from "effect/testing"
import { ApiKeyName, ApiKeys } from "../src/account/ApiKeys.ts"
import { AccountRpcs, AdminRpcs } from "../src/api/Contract.ts"
import * as Bootstrap from "../src/app/Bootstrap.ts"
import { Settings } from "../src/app/Settings.ts"
import { AuditEvent, AuditLog } from "../src/audit/AuditLog.ts"
import { Users } from "../src/users/Users.ts"
import * as Product from "./Product.ts"

const { person } = Product

const name = ApiKeyName.make("script")

const bearing = (key: string) => ({
  headers: Headers.fromInput({ authorization: `Bearer ${key}` }),
})

const tagOf = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.map(Effect.flip(effect), (error) => error._tag)

const app = Client.make({
  id: ClientId.make("app"),
  name: "App",
  application: "Native",
  authentication: Authentication.cases.Public.make({}),
  redirectUris: [RedirectUri.make("com.example.app:/cb")],
  grantTypes: [],
  responseTypes: [],
  scopes: [],
  consent: "Implicit",
  pkce: "Required",
  idTokenAlgorithm: "ES256",
  metadata: {},
})

layer(Product.layer.pipe(Layer.provideMerge(BunServices.layer)))("API keys", (it) => {
  const account = RpcTest.makeClient(AccountRpcs)

  const admin = RpcTest.makeClient(AdminRpcs)

  it.effect("act as their holder, from anywhere, and make the next key", () =>
    Effect.gen(function* () {
      const me = yield* account
      const rest = yield* admin
      const keys = yield* ApiKeys
      const ada = yield* person("key-ada")
      const root = yield* person("key-root", { admin: true })
      const adas = Redacted.value(yield* keys.make(ada.user.id, name, Option.none()))
      const roots = Redacted.value(yield* keys.make(root.user.id, name, Option.none()))
      const found = yield* me["me.get"](undefined, bearing(adas))
      const everyone = yield* rest["users.list"](undefined, bearing(roots))
      const next = yield* me["me.createKey"]({ name, days: 30 }, bearing(adas))
      const listed = yield* me["me.keys"](undefined, bearing(Redacted.value(next)))
      const sessions = yield* me["me.sessions"](undefined, bearing(adas))
      const refused = yield* Effect.all([
        tagOf(rest["users.list"](undefined, bearing(adas))),
        tagOf(me["me.get"](undefined, bearing("oidc_wrong"))),
        tagOf(me["me.createKey"]({ name }, ada.as)),
      ])

      assert.strictEqual(found.id, ada.user.id)
      assert.isAbove(everyone.length, 1)
      assert.match(adas, /^oidc_[\w-]{43}$/)
      assert.sameMembers(
        listed.map(({ expiresAt }) => expiresAt !== undefined),
        [false, true],
      )
      assert.notProperty(listed[0], "hash")
      assert.isFalse(sessions.some(({ isThisOne }) => isThisOne))
      assert.deepStrictEqual(refused, ["NotAllowed", "NotSignedIn", "Refused"])
    }),
  )

  it.effect("stop when they end, are removed, or their holder is disabled or gone", () =>
    Effect.gen(function* () {
      const me = yield* account
      const rest = yield* admin
      const keys = yield* ApiKeys
      const users = yield* Users
      const root = yield* person("end-root", { admin: true })
      const bob = yield* person("end-bob")
      const cat = yield* person("end-cat")
      const other = yield* person("end-other")
      const short = yield* keys.make(bob.user.id, name, Option.some(Duration.days(1)))
      const long = yield* keys.make(bob.user.id, name, Option.none())
      const cats = yield* keys.make(cat.user.id, name, Option.none())
      const works = (key: Redacted.Redacted) =>
        Effect.isSuccess(me["me.get"](undefined, bearing(Redacted.value(key))))
      yield* TestClock.adjust("1 day")
      const afterEnd = yield* Effect.all([works(short), works(long)])
      const own = yield* keys.ofAccount(bob.user.id)
      const kept = own.find(({ expiresAt }) => expiresAt === undefined)
      if (kept === undefined) return assert.fail("the key should be listed")
      const notTheirs = yield* tagOf(me["me.removeKey"]({ id: kept.id }, other.as))
      yield* users.update(bob.user.id, { ...bob.user, disabled: true })
      const whileDisabled = yield* works(long)
      yield* users.update(bob.user.id, { ...bob.user, disabled: false })
      const enabled = yield* works(long)
      yield* me["me.removeKey"]({ id: kept.id }, bearing(Redacted.value(long)))
      const afterRemoval = yield* works(long)
      yield* rest["users.remove"]({ id: cat.user.id }, root.as)
      const left = yield* keys.ofAccount(cat.user.id)

      assert.deepStrictEqual(afterEnd, [false, true])
      assert.strictEqual(notTheirs, "Refused")
      assert.deepStrictEqual([whileDisabled, enabled], [false, true])
      assert.isFalse(afterRemoval)
      assert.deepStrictEqual(left, [])
      assert.isFalse(yield* works(cats))
    }),
  )

  it.effect("start with one for the admin, written once where only the owner can read it", () =>
    Effect.gen(function* () {
      const me = yield* account
      const files = yield* FileSystem.FileSystem
      const { dataDirectory } = yield* Settings
      const path = `${dataDirectory}/admin-token`
      const token = (yield* files.readFileString(path)).trim()
      const { mode } = yield* files.stat(path)
      const holder = yield* me["me.get"](undefined, bearing(token))
      yield* files.remove(path)
      yield* Effect.scoped(Layer.build(Bootstrap.layer))
      const isWrittenAgain = yield* files.exists(path)

      assert.deepStrictEqual<readonly [string, boolean]>(
        [holder.username, holder.admin],
        ["admin", true],
      )
      assert.strictEqual(mode & 0o777, 0o600)
      assert.isFalse(isWrittenAgain)
    }),
  )

  it.effect("signing in to an app is in the audit log", () =>
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const fields = yield* Features.view(AuthorizationFields)
      const sessions = yield* Sessions
      const dan = yield* person("audit-dan")
      const at = yield* DateTime.now
      const { session } = yield* sessions.start({ account: dan.user.id, at })
      const contributions = yield* fields.all
      const request = {
        client: app.id,
        responseType: "code",
        target: {
          client: app.id,
          redirectUri: RedirectUri.make("com.example.app:/cb"),
          mode: "query",
        },
        scopes: [],
        prompts: [],
      }
      yield* Effect.forEach(contributions, (field) => field({ client: app, request, session }))
      const entries = yield* audit.ofAccount(dan.user.id)

      assert.deepStrictEqual(
        entries.map(({ event }) => event),
        [AuditEvent.cases.AppAuthorized.make({ client: app.id })],
      )
    }),
  )
})
