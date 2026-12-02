import { assert, layer } from "@effect/vitest"
import { Array, Effect, Layer, Schema } from "effect"
import { FetchHttpClient, HttpClient, HttpClientRequest } from "effect/http"
import { address, Collector } from "./Collector.ts"
import { newPage, withPassword } from "./People.ts"
import { CHALLENGE, signInWithPassword, VERIFIER } from "./Pages.ts"
import { act, callback, origin, Running } from "./Running.ts"

const PASSWORD = "the teller's own password"

const WRONG = "a password that is not hers"

const EMAIL = "teller@example.com"

const Tokens = Schema.Struct({ access_token: Schema.String, id_token: Schema.String })

const authorize = `${origin}/authorize?${new URLSearchParams({
  client_id: "app",
  response_type: "code",
  scope: "openid profile",
  redirect_uri: callback,
  state: "told",
  code_challenge: CHALLENGE,
  code_challenge_method: "S256",
})}`

const exchanged = Effect.fnUntraced(function* (code: string) {
  const reply = yield* HttpClientRequest.post(`${origin}/token`).pipe(
    HttpClientRequest.bodyUrlParams({
      grant_type: "authorization_code",
      client_id: "app",
      code,
      code_verifier: VERIFIER,
      redirect_uri: callback,
    }),
    HttpClient.execute,
  )

  return yield* Effect.flatMap(reply.json, Schema.decodeUnknownEffect(Tokens))
}, Effect.provide(FetchHttpClient.layer))

const asked = Effect.fnUntraced(function* (path: string, token: string) {
  const reply = yield* HttpClientRequest.get(`${origin}${path}`).pipe(
    HttpClientRequest.bearerToken(token),
    HttpClient.execute,
  )

  return reply.status
}, Effect.provide(FetchHttpClient.layer))

const Telling = Running.layerWith({ OTEL_EXPORTER_OTLP_ENDPOINT: address }).pipe(
  Layer.provideMerge(Collector.layer),
)

layer(Telling, { timeout: "60 seconds", excludeTestServices: true })(
  "what the server tells its collector",
  (it) => {
    it.effect("has no password, code, token, secret, cookie or email in it", () =>
      Effect.gen(function* () {
        const { adminToken, flush, setupLink } = yield* Running
        const { received } = yield* Collector
        yield* withPassword("teller", PASSWORD, { email: EMAIL })
        const page = yield* newPage
        yield* act(() => page.goto(authorize))
        yield* signInWithPassword(page, "teller", WRONG)
        yield* act(() => page.getByText("did not match").first().waitFor())
        yield* signInWithPassword(page, "teller", PASSWORD)
        yield* act(() => page.waitForURL(`${callback}?**`))
        const code = new URL(page.url()).searchParams.get("code") ?? ""
        const { access_token, id_token } = yield* exchanged(code)
        const userinfo = yield* asked("/userinfo", access_token)
        const refused = yield* asked("/userinfo", `${access_token}x`)
        const cookies = yield* act(() => page.context().cookies())
        const link = new URL(yield* setupLink).pathname.split("/").at(-1) ?? ""
        yield* flush
        const told = (yield* received).join("\n")
        const secrets = [
          PASSWORD,
          WRONG,
          EMAIL,
          code,
          access_token,
          id_token,
          yield* adminToken,
          link,
          ...cookies.map(({ value }) => value),
        ].filter((secret) => secret.length >= 8)
        const found = Array.filter(secrets, (secret) => told.includes(secret))

        assert.deepStrictEqual([userinfo, refused], [200, 401])
        assert.include(told, "/v1/traces")
        assert.include(told, "/v1/logs")
        assert.include(told, "/v1/metrics")
        assert.include(told, "/userinfo")
        assert.isAbove(secrets.length, 8)
        assert.deepStrictEqual(found, [])
      }),
    )
  },
)
