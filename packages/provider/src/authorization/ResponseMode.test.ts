import { assert, describe, it, layer } from "@effect/vitest"
import { Reply } from "../endpoint/Endpoint.ts"
import { Effect, Layer, Option } from "effect"
import * as Features from "../feature/Features.ts"
import { ClientId } from "../identifier/Ids.ts"
import { RedirectUri } from "../identifier/Uris.ts"
import { callback } from "../testing/Samples.ts"
import {
  ResponseMode,
  ResponseModes,
  StandardModes,
  resolveMode,
  sendingMode,
  sends,
  type Target,
} from "./ResponseMode.ts"

const target: Target = { client: ClientId.make("web"), redirectUri: callback, mode: "query" }

const fields = { code: "a b&c", state: "é" }

const ENCODED = "code=a+b%26c&state=%C3%A9"

describe("an answer", () => {
  it.effect("in the query goes behind what is there", () =>
    Effect.gen(function* () {
      const asked = RedirectUri.make(`${callback}?kept=1`)
      const first = yield* sends.query.send(target, fields)
      const more = yield* sends.query.send({ ...target, redirectUri: asked }, fields)

      assert.deepStrictEqual(
        first,
        Reply.cases.Redirect.make({ location: `${callback}?${ENCODED}` }),
      )
      assert.deepStrictEqual(more, Reply.cases.Redirect.make({ location: `${asked}&${ENCODED}` }))
    }),
  )

  it.effect("in the fragment goes behind a hash", () =>
    Effect.gen(function* () {
      const reply = yield* sends.fragment.send(target, fields)

      assert.deepStrictEqual(
        reply,
        Reply.cases.Redirect.make({ location: `${callback}#${ENCODED}` }),
      )
    }),
  )

  it.effect("in a form is posted by the page", () =>
    Effect.gen(function* () {
      const reply = yield* sends.form_post.send(target, fields)

      assert.deepStrictEqual(reply, Reply.cases.AutoSubmit.make({ action: callback, fields }))
    }),
  )

  it("says where it is carried", () => {
    assert.deepStrictEqual(
      Object.entries(sends).map(([name, { carrier }]) => [name, carrier]),
      [
        ["query", "query"],
        ["fragment", "fragment"],
        ["form_post", "body"],
      ],
    )
  })
})

const Alias = Layer.effectDiscard(
  Features.add([
    ResponseModes.entry("jwt", ResponseMode.StandsFor({ mode: (usual) => `${usual}.jwt` })),
  ]),
)

layer(Layer.mergeAll(StandardModes.layer, Alias).pipe(Layer.provideMerge(Features.Features.layer)))(
  "a mode",
  (test) => {
    test.effect("that stands for another is the one it stands for", () =>
      Effect.gen(function* () {
        const modes = yield* Features.view(ResponseModes)
        const resolved = yield* Effect.all([
          resolveMode(modes, "jwt", "query"),
          resolveMode(modes, "jwt", "fragment"),
          resolveMode(modes, "form_post", "query"),
          resolveMode(modes, "unknown", "query"),
        ])

        assert.deepStrictEqual(resolved, [
          Option.some("query.jwt"),
          Option.some("fragment.jwt"),
          Option.some("form_post"),
          Option.none(),
        ])
      }),
    )

    test.effect("sends only when it does not stand for another", () =>
      Effect.gen(function* () {
        const modes = yield* Features.view(ResponseModes)
        const query = yield* sendingMode(modes, "query")
        const alias = yield* sendingMode(modes, "jwt")
        const unknown = yield* sendingMode(modes, "unknown")

        assert.deepStrictEqual(query, Option.some(sends.query))
        assert.deepStrictEqual([alias, unknown], [Option.none(), Option.none()])
      }),
    )
  },
)
