import { BunHttpServer } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Context, Effect, Fiber, Layer, Queue, Schema } from "effect"
import { FetchHttpClient, HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import * as oidc from "openid-client"
import { personAt } from "./Person.ts"
import * as Served from "./Served.ts"

const { Questions, callback, issuer, secret } = Served

const Told = Schema.Struct({
  auth_req_id: Schema.String,
  access_token: Schema.optionalKey(Schema.String),
})

class Notices extends Context.Service<
  Notices,
  Queue.Queue<{ readonly authorization: string; readonly body: typeof Told.Type }>
>()("@effect-oidc/interop/Notices") {
  static readonly layer = Layer.effect(Notices, Queue.unbounded())
}

const Listening = HttpRouter.serve(
  Layer.effectDiscard(
    Effect.gen(function* () {
      const router = yield* HttpRouter.HttpRouter
      const notices = yield* Notices

      yield* router.add(
        "POST",
        "/notify",
        Effect.gen(function* () {
          const { headers } = yield* HttpServerRequest.HttpServerRequest
          const body = yield* HttpServerRequest.schemaBodyJson(Told)
          yield* Queue.offer(notices, { authorization: headers["authorization"] ?? "", body })

          return HttpServerResponse.empty()
        }),
      )
    }),
  ),
  { disableLogger: true, disableListenLog: true },
).pipe(
  Layer.provide(BunHttpServer.layer({ port: Served.NOTIFIED, hostname: "127.0.0.1" })),
  Layer.provideMerge(Notices.layer),
)

const configured = (client: string) =>
  Effect.promise(() =>
    oidc.discovery(new URL(issuer), client, secret, oidc.ClientSecretBasic(secret), {
      execute: [oidc.allowInsecureRequests],
    }),
  )

const asked = (config: oidc.Configuration, more: Readonly<Record<string, string>> = {}) =>
  Effect.promise(() =>
    oidc.initiateBackchannelAuthentication(config, {
      scope: "openid email",
      login_hint: "ada",
      binding_message: "Order 7",
      ...more,
    }),
  )

const answered = Effect.fnUntraced(function* (choice: "consent" | "deny") {
  const questions = yield* Questions
  const ada = yield* personAt(issuer)
  const url = yield* Queue.take(questions)
  const { pathname } = yield* ada.signIn(url)

  return yield* ada.submit(`${pathname}/${choice}`, { scope: "openid" })
})

const infoFor = (config: oidc.Configuration, tokens: oidc.TokenEndpointResponse) =>
  Effect.promise(() => oidc.fetchUserInfo(config, tokens.access_token, "ada"))

const told = { client_notification_token: "tell-me" }

layer(Layer.mergeAll(Served.layer, Listening).pipe(Layer.provideMerge(FetchHttpClient.layer)), {
  excludeTestServices: true,
})("openid-client", (it) => {
  it.effect("asks a person and polls until they allow it", () =>
    Effect.gen(function* () {
      const config = yield* configured("till")
      const started = yield* asked(config)
      const polling = yield* Effect.forkChild(
        Effect.promise(() => oidc.pollBackchannelAuthenticationGrant(config, started)),
      )
      const done = yield* answered("consent")
      const tokens = yield* Fiber.join(polling)
      const info = yield* infoFor(config, tokens)

      assert.strictEqual(done.pathname, "/approve/done/allowed")
      assert.strictEqual(tokens.claims()?.sub, "ada")
      assert.strictEqual(info.sub, "ada")
    }),
  )

  it.effect("is told that they said no", () =>
    Effect.gen(function* () {
      const config = yield* configured("till")
      const started = yield* asked(config)
      yield* answered("deny")
      const error = yield* Effect.flip(
        Effect.tryPromise({
          try: () => oidc.pollBackchannelAuthenticationGrant(config, started),
          catch: String,
        }),
      )
      const unknown = yield* Effect.flip(
        Effect.tryPromise({
          try: () =>
            oidc.initiateBackchannelAuthentication(config, {
              scope: "openid",
              login_hint: "nobody",
            }),
          catch: (cause) => (cause instanceof oidc.ResponseBodyError ? cause.error : String(cause)),
        }),
      )

      assert.include(error, "ResponseBodyError")
      assert.strictEqual(unknown, "unknown_user_id")
    }),
  )

  it.effect("is pinged, and then polls", () =>
    Effect.gen(function* () {
      const notices = yield* Notices
      const config = yield* configured("pinged")
      const started = yield* asked(config, told)
      yield* answered("consent")
      const notice = yield* Queue.take(notices)
      const tokens = yield* Effect.promise(() =>
        oidc.pollBackchannelAuthenticationGrant(config, started),
      )

      assert.deepStrictEqual(notice, {
        authorization: "Bearer tell-me",
        body: { auth_req_id: started.auth_req_id },
      })
      assert.strictEqual(tokens.claims()?.sub, "ada")
    }),
  )

  it.effect("has tokens pushed that work", () =>
    Effect.gen(function* () {
      const notices = yield* Notices
      const config = yield* configured("pushed")
      const started = yield* asked(config, told)
      yield* answered("consent")
      const { authorization, body } = yield* Queue.take(notices)
      const info = yield* Effect.promise(() =>
        oidc.fetchUserInfo(config, body.access_token ?? "", "ada"),
      )

      assert.strictEqual(authorization, "Bearer tell-me")
      assert.strictEqual(body.auth_req_id, started.auth_req_id)
      assert.strictEqual(info.sub, "ada")
    }),
  )

  it.effect("binds tokens to its key with the provider's nonces", () =>
    Effect.gen(function* () {
      const config = yield* configured("bound")
      const keys = yield* Effect.promise(() => oidc.randomDPoPKeyPair())
      const DPoP = oidc.getDPoPHandle(config, keys)
      const pkceCodeVerifier = oidc.randomPKCECodeVerifier()
      const challenge = yield* Effect.promise(() =>
        oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
      )
      const url = oidc.buildAuthorizationUrl(config, {
        redirect_uri: callback,
        scope: "openid email",
        code_challenge: challenge,
        code_challenge_method: "S256",
      })
      const ada = yield* personAt(issuer)
      const returned = yield* ada.signIn(url.href)
      const tokens = yield* Effect.promise(() =>
        oidc.authorizationCodeGrant(config, returned, { pkceCodeVerifier }, undefined, { DPoP }),
      )
      const info = yield* Effect.promise(() =>
        oidc.fetchUserInfo(config, tokens.access_token, "ada", { DPoP }),
      )

      assert.strictEqual(tokens.token_type, "dpop")
      assert.strictEqual(info.sub, "ada")
    }),
  )
})
