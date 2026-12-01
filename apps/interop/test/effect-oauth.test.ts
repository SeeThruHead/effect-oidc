import { Issuer } from "@effect-oidc/provider/identifier/Uris"
import { Authority } from "@effect-oidc/x509/testing/Authority"
import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { FetchHttpClient } from "effect/http"
import type { EffectOAuth } from "./EffectOAuth.ts"
import { personAt } from "./Person.ts"
import { callback, layerAt, secret } from "./Served.ts"

const source = Bun.env["EFFECT_OAUTH"]

const issuer = Issuer.make("https://localhost:18955")

const Trusting = Layer.unwrap(
  Effect.map(Authority, ({ cert }) =>
    Layer.succeed(
      FetchHttpClient.Fetch,
      Object.assign(
        (input: string | URL | Request, init?: BunFetchRequestInit) =>
          Bun.fetch(input, { ...init, tls: { ca: cert } }),
        { preconnect: Bun.fetch.preconnect },
      ),
    ),
  ),
)

const Secured = Layer.unwrap(Effect.map(Authority, (tls) => layerAt(issuer, tls)))

const Everything = Layer.mergeAll(Secured, BunCrypto.layer, FetchHttpClient.layer).pipe(
  Layer.provideMerge(Trusting),
  Layer.provideMerge(Authority.layerFor("localhost")),
)

const loaded = Effect.promise(async () => {
  const library: EffectOAuth = await import(source ?? "")

  return library
})

layer(Everything, { excludeTestServices: true })("the client in Effect-TS/effect#11247", (it) => {
  it.effect.skipIf(source === undefined)(
    "signs a person in, checks who it is, renews and gives its tokens up",
    () =>
      Effect.gen(function* () {
        const { ClientAuth, Oidc } = yield* loaded
        const client = yield* Oidc.make({
          issuer,
          clientId: "web",
          clientAuth: ClientAuth.secretBasic(secret),
        })
        const { transaction, url } = yield* client.authorize({
          redirectUri: callback,
          scopes: ["email", "offline_access"],
          parameters: { prompt: "consent" },
        })
        const { cert } = yield* Authority
        const ada = yield* personAt(issuer, { tls: { ca: cert } })
        const asked = yield* ada.signIn(url.href)
        const returned = yield* ada.submit(`${asked.pathname}/consent`, {
          scope: ["openid", "email", "offline_access"],
        })
        const tokens = yield* client.callback(transaction, returned)
        const { sub } = tokens.claims
        const profile = yield* client.userInfo(tokens.accessToken, { subject: sub })
        const renewed = yield* client.refresh(tokens.refreshToken ?? "")
        const renewedProfile = yield* client.userInfo(renewed.accessToken, { subject: sub })
        yield* client.revoke(renewed.refreshToken ?? "", { tokenTypeHint: "refresh_token" })
        const isOver = yield* Effect.isFailure(
          client.userInfo(renewed.accessToken, { subject: sub }),
        )

        assert.strictEqual(returned.searchParams.get("state"), transaction.state)
        assert.strictEqual(sub, "ada")
        assert.include(profile, { sub: "ada", email: "ada@example.com" })
        assert.deepStrictEqual(renewedProfile, profile)
        assert.isTrue(isOver)
      }),
  )
})
