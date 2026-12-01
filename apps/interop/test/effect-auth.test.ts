import { Issuer } from "@effect-oidc/provider/identifier/Uris"
import { Authority } from "@effect-oidc/end-to-end/support/Authority"
import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Redacted } from "effect"
import { FetchHttpClient } from "effect/http"
import type { EffectAuth } from "./EffectAuth.ts"
import { personAt } from "./Person.ts"
import { callback, layerAt, secret } from "./Served.ts"

const source = Bun.env["EFFECT_AUTH"]

const issuer = Issuer.make("https://localhost:18955")

const timeout = "5 seconds"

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
  const library: EffectAuth = await import(source ?? "")

  return library
})

layer(Everything, { excludeTestServices: true })(
  "the OAuth client in Effect-TS/effect#9884",
  (it) => {
    it.effect.skipIf(source === undefined)(
      "signs a person in, checks who it is, renews and gives its tokens up",
      () =>
        Effect.gen(function* () {
          const { OAuth, Oidc, Pkce } = yield* loaded
          const metadata = yield* Oidc.discover(issuer, { timeout })
          const client = yield* OAuth.make({
            metadata,
            clientId: "web",
            authentication: { method: "client_secret_basic", secret: Redacted.make(secret) },
            profile: { url: `${issuer}/userinfo` },
            timeout,
          })
          const verifier = yield* Oidc.makeVerifier({ metadata, clientId: "web", timeout })
          const state = yield* Pkce.random()
          const nonce = yield* Pkce.random()
          const pkce = yield* Pkce.make()
          const url = yield* client.authorizationUrl({
            redirectUri: callback,
            scopes: ["openid", "email", "offline_access"],
            state,
            nonce,
            codeChallenge: pkce.challenge,
            prompt: "consent",
          })
          const { cert } = yield* Authority
          const ada = yield* personAt(issuer, { tls: { ca: cert } })
          const asked = yield* ada.signIn(Redacted.value(url))
          const returned = yield* ada.submit(`${asked.pathname}/consent`, {
            scope: ["openid", "email", "offline_access"],
          })
          const startedAt = yield* DateTime.now
          const receipt = yield* client.codeGrant({
            code: Redacted.make(returned.searchParams.get("code") ?? ""),
            redirectUri: callback,
            pkceVerifier: pkce.verifier,
          })
          const tokens = yield* OAuth.tokens(receipt)
          const verified = yield* verifier.verify(tokens.idToken ?? Redacted.make(""), {
            verificationStartedAt: startedAt,
            nonce,
            accessToken: tokens.accessToken,
          })
          const profile = yield* client.fetchProfile(tokens.accessToken)
          const renewedReceipt = yield* client.refreshGrant({
            refreshToken: tokens.refreshToken ?? Redacted.make(""),
          })
          const renewed = yield* OAuth.tokens(renewedReceipt)
          yield* client.revoke({
            token: renewed.refreshToken ?? tokens.refreshToken ?? Redacted.make(""),
            tokenTypeHint: "refresh_token",
          })
          const isOver = yield* Effect.isFailure(client.fetchProfile(renewed.accessToken))

          assert.strictEqual(returned.searchParams.get("state"), Redacted.value(state))
          assert.strictEqual(verified.subject, "ada")
          assert.include(profile, { sub: "ada", email: "ada@example.com" })
          assert.notStrictEqual(
            Redacted.value(renewed.accessToken),
            Redacted.value(tokens.accessToken),
          )
          assert.isTrue(isOver)
        }),
    )
  },
)
