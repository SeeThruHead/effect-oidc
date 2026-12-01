import { runInNewContext } from "node:vm"
import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { DateTime, Effect, Layer } from "effect"
import { Digest } from "effect/crypto"
import { AuthorizationFields } from "../authorization/Authorization.ts"
import * as Features from "../feature/Features.ts"
import { SecretHash } from "../identifier/Ids.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Installed from "../testing/Installed.ts"
import { ada, aSession, callback, clientWith, issuer } from "../testing/Samples.ts"
import * as Web from "../testing/Web.ts"
import { page, script } from "./CheckSession.ts"
import { SessionManagement } from "./SessionManagement.ts"

const Foundation = Layer.mergeAll(
  Secrets.layer,
  ProviderConfig.layer({ issuer }),
  Features.Features.layer,
).pipe(Layer.provideMerge(BunCrypto.layer))

const Live = Layer.unwrap(
  Effect.map(Effect.context<Layer.Success<typeof Foundation>>(), (context) =>
    Web.Web.serving(
      Layer.effectDiscard(SessionManagement).pipe(
        Layer.provide(SessionManagement.layer),
        Layer.provide(Layer.succeedContext(context)),
      ),
    ),
  ),
).pipe(Layer.provideMerge(Foundation))

const stateFor = Effect.gen(function* () {
  const field = yield* Installed.entry(AuthorizationFields, "session_state")
  const client = clientWith()
  const fields = yield* field({
    client,
    request: {
      client: client.id,
      responseType: "code",
      target: { client: client.id, redirectUri: callback, mode: "query" },
      scopes: [],
      prompts: [],
    },
    session: {
      id: aSession,
      token: SecretHash.make("t".repeat(43)),
      signIn: { account: ada.id, at: DateTime.makeUnsafe(0) },
      expiresAt: DateTime.makeUnsafe(1),
    },
  })

  return fields["session_state"] ?? ""
})

layer(Live)("the state of a session", (it) => {
  it.effect("is what a script at the app's origin can work out from its cookie", () =>
    Effect.gen(function* () {
      const digest = yield* Digest.Digest
      const state = yield* stateFor
      const [hash = "", salt = ""] = state.split(".")
      const text = ["web", "https://app.example", aSession, salt].join(" ")
      const expected = yield* digest.digestHex(Digest.sha256, new TextEncoder().encode(text))

      assert.strictEqual(hash, expected)
      assert.notStrictEqual(state, yield* stateFor)
    }),
  )

  it.effect("is asked of a page that is served, and announced", () =>
    Effect.gen(function* () {
      const seen = yield* Web.send("/check-session")

      assert.strictEqual(seen.status, 200)
      assert.strictEqual(seen.body, page)
      assert.include(page, script)
      assert.include(seen.headers.get("content-type") ?? "", "text/html")
      assert.strictEqual(seen.headers.get("cache-control"), "public, max-age=300")
      assert.deepStrictEqual(yield* Installed.announced("session_management"), {
        check_session_iframe: `${issuer}/check-session`,
      })
    }),
  )
})

type Sent = { readonly message: string; readonly origin: string }

const run = (cookie: string, asked: unknown, origin: string): Effect.Effect<Sent> =>
  Effect.callback((resume) => {
    const listen = (_: string, handle: (event: object) => void) =>
      handle({
        data: asked,
        origin,
        source: {
          postMessage: (message: string, target: string) =>
            resume(Effect.succeed({ message, origin: target })),
        },
      })
    runInNewContext(script, { addEventListener: listen, document: { cookie } })
  })

layer(Live)("the page that is asked", (it) => {
  const origin = "https://app.example"

  it.effect("says whether the session is still the one the app knows", () =>
    Effect.gen(function* () {
      const state = yield* stateFor
      const cookie = `a=1; __Host-oidc-state=${aSession}; b=2`
      const answers = yield* Effect.all([
        run(cookie, `web ${state}`, origin),
        run("a=1", `web ${state}`, origin),
        run(cookie, `web ${state}`, "https://evil.example"),
        run(cookie, `other ${state}`, origin),
        run(cookie, "nonsense", origin),
        run(cookie, "web unsalted", origin),
      ])

      assert.deepStrictEqual(
        answers.map(({ message }) => message),
        ["unchanged", "changed", "changed", "changed", "error", "error"],
      )
      assert.strictEqual(answers[0].origin, origin)
    }),
  )
})
