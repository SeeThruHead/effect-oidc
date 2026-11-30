import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { TestClock } from "effect/testing"
import { Site, visitor } from "../support/Browser.ts"
import { authorizeUrl, interactionOf, signIn, tokens } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"

const other = { client_id: "other", scope: "openid" }

layer(Site.layerBare.pipe(Layer.provideMerge(Provider.layerBare())))(
  "a provider without extensions",
  (it) => {
    it.effect("offers the code flow and nothing else", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get("/.well-known/openid-configuration")

        assert.deepInclude(reply.json, {
          response_types_supported: ["code"],
          grant_types_supported: ["authorization_code", "refresh_token"],
          request_parameter_supported: false,
          request_uri_parameter_supported: false,
        })
        ;["registration_endpoint", "end_session_endpoint", "introspection_endpoint"].map((name) =>
          assert.notProperty(reply.json, name),
        )
      }),
    )

    it.effect.each([
      [{ response_type: "id_token" }, "unsupported_response_type"],
      [{ request: "a.b.c" }, "request_not_supported"],
      [{ request_uri: "urn:x" }, "request_uri_not_supported"],
    ] as const)(
      "%s is sent back as %s",
      Effect.fn(function* ([changes, code]) {
        const ada = yield* visitor
        const reply = yield* ada.get(authorizeUrl(changes))

        assert.strictEqual(reply.location.searchParams.get("error"), code)
      }),
    )

    it.effect("has no token state or logout to ask", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { access_token } = yield* tokens(ada)
        const exit = yield* Effect.exit(ada.post("/introspect", { token: access_token }))

        assert.strictEqual(exit._tag, "Failure")
      }),
    )

    it.effect("asks for consent again after a year", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const asked = yield* signIn(ada, other)
        yield* ada.post(`${interactionOf(asked)}/consent`, { scope: "openid" })
        yield* TestClock.adjust("366 days")
        const again = yield* signIn(ada, other)

        assert.match(again.location.pathname, /^\/interaction\//)
      }),
    )
  },
)
