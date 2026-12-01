import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { Grants } from "../grant/Grants.ts"
import { AccountId, ClientId } from "../identifier/Ids.ts"
import * as Failing from "../testing/Failing.ts"
import * as Issuing from "../testing/Issuing.ts"
import { clientWith, publicClient, scopesNamed } from "../testing/Samples.ts"
import { RefreshTokenGrant } from "./RefreshTokenGrant.ts"

const Live = RefreshTokenGrant.layer.pipe(
  Layer.provideMerge(Issuing.layer()),
  Layer.provide(BunCrypto.layer),
)

const refreshable = Effect.fnUntraced(function* (
  changes: Parameters<typeof Issuing.opened>[1] = {},
  bound: Readonly<Record<string, string>> = {},
) {
  const grants = yield* Grants
  const grant = yield* Issuing.opened("openid email offline_access", changes)
  const refresh_token = yield* grants.issueRefreshToken(grant, { bound })

  return { grant, parameters: { refresh_token } }
})

const web = clientWith()

const keeping = clientWith({ metadata: { refresh_token_rotation: false } })

const GRANT = "refresh_token"

layer(Live)("a refresh token", (it) => {
  it.effect("is exchanged for new tokens, and a new one of its kind", () =>
    Effect.gen(function* () {
      const { parameters } = yield* refreshable()
      const response = yield* Issuing.exchanged(GRANT, web, parameters, { key: "k" })
      const next = { refresh_token: response.refresh_token ?? "" }
      const again = yield* Effect.isSuccess(Issuing.exchanged(GRANT, web, next))

      assert.deepStrictEqual(response.scope, scopesNamed("openid email offline_access"))
      assert.deepInclude(response, { token_type: "DPoP", by: "k" })
      assert.notStrictEqual(next.refresh_token, parameters.refresh_token)
      assert.isTrue(again)
    }),
  )

  it.effect("that is used twice ends the grant", () =>
    Effect.gen(function* () {
      const { parameters } = yield* refreshable()
      const response = yield* Issuing.exchanged(GRANT, web, parameters)
      const reused = yield* Issuing.refused(GRANT, web, parameters)
      const next = yield* Issuing.refused(GRANT, web, {
        refresh_token: response.refresh_token ?? "",
      })

      assert.deepStrictEqual([reused, next], ["InvalidGrant", "InvalidGrant"])
    }),
  )

  it.effect("is kept by a client that says so and has a secret", () =>
    Effect.gen(function* () {
      const { parameters } = yield* refreshable()
      const first = yield* Issuing.exchanged(GRANT, keeping, parameters)
      const second = yield* Issuing.exchanged(GRANT, keeping, parameters)
      const open = yield* refreshable({ client: ClientId.make("native") })
      const native = publicClient({ metadata: keeping.metadata })
      const rotated = yield* Issuing.exchanged(GRANT, native, open.parameters)

      assert.notProperty(first, "refresh_token")
      assert.notStrictEqual(first.access_token, second.access_token)
      assert.property(rotated, "refresh_token")
    }),
  )

  it.effect("that is kept runs out all the same", () =>
    Effect.gen(function* () {
      const grants = yield* Grants
      const { grant, parameters } = yield* refreshable()
      yield* grants.revoke(grant.id)

      assert.strictEqual(yield* Issuing.refused(GRANT, keeping, parameters), "InvalidGrant")
    }),
  )

  it.effect("may be exchanged for less, and never for more", () =>
    Effect.gen(function* () {
      const { parameters } = yield* refreshable()
      const less = yield* Issuing.exchanged(GRANT, keeping, {
        ...parameters,
        scope: " email  openid ",
      })
      const all = yield* Issuing.exchanged(GRANT, keeping, parameters)
      const more = yield* Issuing.refused(GRANT, keeping, { ...parameters, scope: "email phone" })

      assert.deepStrictEqual(less.scope, scopesNamed("openid email"))
      assert.deepStrictEqual(all.scope, scopesNamed("openid email offline_access"))
      assert.strictEqual(more, "InvalidScope")
    }),
  )

  it.effect("that is bound needs the same key, and is not used up by another", () =>
    Effect.gen(function* () {
      const { parameters } = yield* refreshable({}, { key: "k" })
      const tags = yield* Effect.all([
        Issuing.refused(GRANT, web, parameters),
        Issuing.refused(GRANT, web, parameters, { key: "other" }),
        Issuing.refused(GRANT, web, parameters, { key: "refused" }),
      ])
      const isGood = yield* Effect.isSuccess(
        Issuing.exchanged(GRANT, web, parameters, { key: "k" }),
      )

      assert.deepStrictEqual(tags, ["InvalidGrant", "InvalidGrant", "InvalidGrant"])
      assert.isTrue(isGood)
    }),
  )

  it.effect("that is none, of another app or of somebody who is gone, is refused", () =>
    Effect.gen(function* () {
      const { parameters, grant } = yield* refreshable()
      const gone = yield* refreshable({
        signIn: { account: AccountId.make("gone"), at: grant.issuedAt },
      })
      const other = clientWith({ id: ClientId.make("other") })
      const tags = yield* Effect.all([
        Issuing.refused(GRANT, web, { refresh_token: "x" }),
        Issuing.refused(GRANT, web, { refresh_token: "x".repeat(43) }),
        Issuing.refused(GRANT, web, {}),
        Issuing.refused(GRANT, other, parameters),
        Issuing.refused(GRANT, web, gone.parameters),
      ])

      assert.deepStrictEqual(tags, [
        "InvalidGrant",
        "InvalidGrant",
        "InvalidRequest",
        "InvalidGrant",
        "InvalidGrant",
      ])
    }),
  )

  it.effect("of another app is refused before any rule sees it", () =>
    Effect.gen(function* () {
      const { parameters } = yield* refreshable()
      const other = clientWith({ id: ClientId.make("other") })
      const error = yield* Effect.flip(
        Issuing.exchanged(GRANT, other, parameters, { key: "refused" }),
      )

      assert.deepInclude(error, { description: "the refresh token is not valid" })
    }),
  )

  it.effect("cannot be exchanged while the grants are down", () =>
    Effect.gen(function* () {
      const { parameters } = yield* refreshable()
      const tag = yield* Failing.during(
        "find refresh-tokens",
        Issuing.refused(GRANT, web, parameters),
      )

      assert.strictEqual(tag, "ServerError")
    }),
  )
})
