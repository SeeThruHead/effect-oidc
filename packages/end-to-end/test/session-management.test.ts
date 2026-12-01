import { runInNewContext } from "node:vm"
import { script } from "@effect-oidc/provider/session-management/CheckSession"
import { assert, layer } from "@effect/vitest"
import { Effect, Schema } from "effect"
import { layer as siteLayer, visitor } from "../support/Browser.ts"
import { signIn } from "../support/Flow.ts"

type Message = { readonly data: unknown; readonly origin: string }

const decodeAnswer = Schema.decodeUnknownEffect(Schema.Tuple([Schema.String, Schema.String]))

const ask = (cookie: string, { data, origin }: Message) =>
  Effect.callback<ReadonlyArray<unknown>>((resume) => {
    const source = {
      postMessage: (...sent: ReadonlyArray<unknown>) => resume(Effect.succeed(sent)),
    }
    const listen = (_: string, handler: (event: object) => void) =>
      handler({ data, origin, source })

    runInNewContext(script, { addEventListener: listen, document: { cookie } })
  }).pipe(
    Effect.flatMap(decodeAnswer),
    Effect.map(([answer]) => answer),
  )

const app = "https://app.example"

layer(siteLayer())("session management", (it) => {
  it.effect("the frame says unchanged until the session changes, and only to that app", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* signIn(ada)
      const state = reply.location.searchParams.get("session_state") ?? ""
      const cookies = yield* ada.cookies
      const jar = `a=b; __Host-oidc-state=${cookies["__Host-oidc-state"]}`
      const data = `web ${state}`
      const answers = yield* Effect.all([
        ask(jar, { data, origin: app }),
        ask(jar, { data, origin: "https://evil.example" }),
        ask(jar, { data: `other ${state}`, origin: app }),
        ask("", { data, origin: app }),
        ask(jar, { data: "web", origin: app }),
        ask(jar, { data: "web nosalt", origin: app }),
      ])

      assert.deepStrictEqual(answers, [
        "unchanged",
        "changed",
        "changed",
        "changed",
        "error",
        "error",
      ])
    }),
  )

  it.effect("the frame can be framed and carries the script", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* ada.get("/check-session")

      assert.include(reply.body, script)
      assert.isNull(reply.headers.get("x-frame-options"))
    }),
  )
})
