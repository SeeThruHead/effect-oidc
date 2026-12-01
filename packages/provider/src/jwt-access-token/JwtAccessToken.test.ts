import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Option } from "effect"
import { Jwt } from "effect/jose"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import { ada, clientWith, grantWith, issuer, scopesNamed } from "../testing/Samples.ts"
import { AccessTokenFormats } from "../token/AccessTokenFormats.ts"
import { TokenSigner } from "../token/TokenSigner.ts"
import { JwtAccessToken, type Options } from "./JwtAccessToken.ts"

const live = (options?: Options) =>
  JwtAccessToken.layer(options).pipe(
    Layer.provide(TokenSigner.layer),
    Layer.provideMerge(Foundation.layer({ algorithms: ["RS256", "ES256"] })),
    Layer.provide(BunCrypto.layer),
  )

const jwt = clientWith({ metadata: { access_token_format: "jwt" } })

const made = Effect.fnUntraced(function* (
  grant = grantWith(),
  client = jwt,
  claims: Readonly<Record<string, string>> = {},
) {
  const format = yield* Installed.entry(AccessTokenFormats, "jwt")

  return yield* format({
    client,
    grant,
    scopes: scopesNamed("openid jobs"),
    claims,
    issuedAt: DateTime.makeUnsafe(5900),
    expiresAt: DateTime.makeUnsafe(65_900),
  })
})

const read = Effect.fnUntraced(function* (...asked: Parameters<typeof made>) {
  const token = yield* made(...asked)
  const { claims, protectedHeader } = yield* Jwt.decodeUnverified(Option.getOrThrow(token))
  const { jti, ...rest } = claims

  return { header: protectedHeader, jti, claims: rest }
})

const fine = {
  iss: issuer,
  aud: issuer,
  sub: "ada",
  auth_time: 0,
  client_id: "web",
  scope: "openid jobs",
  iat: 5,
  exp: 65,
}

layer(live())("an access token an API can read", (it) => {
  it.effect("says whose it is, for whom, and until when", () =>
    Effect.gen(function* () {
      const { claims, header, jti } = yield* read()
      const { jti: other } = yield* read()

      assert.deepStrictEqual(claims, fine)
      assert.deepInclude(header, { typ: "at+jwt", alg: "RS256" })
      assert.notStrictEqual(jti, other)
    }),
  )

  it.effect("says how the person signed in, when that is known", () =>
    Effect.gen(function* () {
      const signIn = { account: ada.id, at: DateTime.makeUnsafe(1900), acr: "2", amr: ["hwk"] }
      const { claims } = yield* read(grantWith({ signIn }))

      assert.deepStrictEqual(claims, { ...fine, auth_time: 1, acr: "2", amr: ["hwk"] })
    }),
  )

  it.effect("of nobody is about the app", () =>
    Effect.gen(function* () {
      const { signIn: _, ...machine } = grantWith()
      const { claims } = yield* read(machine)

      assert.deepInclude(claims, { sub: "web" })
      assert.notProperty(claims, "auth_time")
    }),
  )

  it.effect("has the claims it is given, but never in place of its own", () =>
    Effect.gen(function* () {
      const { claims } = yield* read(grantWith(), jwt, { aud: "api", extra: "x", sub: "eve" })

      assert.deepStrictEqual(claims, { ...fine, aud: "api", extra: "x" })
    }),
  )

  it.effect("is only for an app that asks for one", () =>
    Effect.gen(function* () {
      const other = clientWith({ metadata: { access_token_format: "opaque" } })

      assert.deepStrictEqual(yield* made(grantWith(), clientWith()), Option.none())
      assert.deepStrictEqual(yield* made(grantWith(), other), Option.none())
    }),
  )
})

layer(live({ algorithm: "ES256", audience: "https://api.example" }))("as it is set", (it) => {
  it.effect("it is for that audience, in that algorithm", () =>
    Effect.gen(function* () {
      const { claims, header } = yield* read()

      assert.deepInclude(claims, { aud: "https://api.example" })
      assert.deepInclude(header, { alg: "ES256" })
    }),
  )
})

layer(live({ algorithm: "EdDSA" }))("without a key", (it) => {
  it.effect("it is not made", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(made())

      assert.strictEqual(error._tag, "ServerError")
    }),
  )
})
