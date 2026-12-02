import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Schema } from "effect"
import { Site, visitor, type Reply, type Visitor } from "../support/Browser.ts"
import { authorizeUrl, codeIn, exchange, interactionOf, tokensIn } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"

const FRONT = "https://login.example"

const Live = Site.layerSteps([FRONT]).pipe(Layer.provideMerge(Provider.layer()))

const Shown = Schema.Struct({
  _tag: Schema.String,
  id: Schema.optionalKey(Schema.String),
  location: Schema.optionalKey(Schema.String),
})

const shown = (reply: Reply) => Schema.decodeUnknownSync(Shown)(reply.json)

const apiOf = (asked: Reply): string =>
  `/api/v1/interactions/${interactionOf(asked).split("/").at(-1)}`

const answer = (
  ada: Visitor,
  api: string,
  step: string | undefined,
  given: object,
  origin: string = Provider.issuer,
) =>
  ada.send(api, {
    method: "POST",
    headers: { origin, "content-type": "application/json" },
    body: JSON.stringify({ step, answer: given }),
  })

const password = (text: string) => ({ _tag: "Password", username: "ada", password: text })

layer(Live, { timeout: "30 seconds" })("signing in through the API", (it) => {
  it.effect("goes from the app to a code it can use, the code never passing through the API", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const asked = yield* ada.get(authorizeUrl())
      const api = apiOf(asked)
      const first = yield* ada.get(api)
      const wrong = yield* answer(ada, api, shown(first).id, password("wrong"))
      const stale = yield* answer(ada, api, shown(first).id, password("right"))
      const right = yield* answer(ada, api, shown(wrong).id, password("right"))
      const location = new URL(shown(right).location ?? "about:blank")
      const finished = yield* ada.get(location.pathname)
      const again = yield* ada.get(location.pathname)
      const tokens = yield* Effect.flatMap(exchange(ada, codeIn(finished)), ({ json }) =>
        tokensIn(json),
      )

      assert.strictEqual(shown(first)._tag, "SignIn")
      assert.include(wrong.body, "not_matched")
      assert.deepStrictEqual(stale.json, wrong.json)
      assert.strictEqual(shown(right)._tag, "Continue")
      assert.notInclude(right.body, "code=")
      assert.strictEqual(location.origin, Provider.issuer)
      assert.strictEqual(finished.status, 303)
      assert.strictEqual(finished.location.href.startsWith(Provider.callback), true)
      assert.strictEqual(again.status, 410)
      assert.isString(tokens.access_token)
    }),
  )

  it.effect("belongs to the browser that began it", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const mallory = yield* visitor
      const asked = yield* ada.get(authorizeUrl())
      const api = apiOf(asked)
      const first = yield* ada.get(api)
      const theirs = yield* mallory.get(api)
      const answered = yield* answer(mallory, api, shown(first).id, password("right"))

      assert.deepStrictEqual([theirs.status, answered.status], [410, 410])
    }),
  )

  it.effect("takes answers from the front end it was told of, and from nowhere else", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const asked = yield* ada.get(authorizeUrl())
      const api = apiOf(asked)
      const first = yield* ada.get(api)
      const elsewhere = yield* answer(
        ada,
        api,
        shown(first).id,
        password("right"),
        "https://evil.example",
      )
      const front = yield* answer(ada, api, shown(first).id, password("right"), FRONT)

      assert.deepStrictEqual([elsewhere.status, shown(elsewhere)._tag], [400, "Failed"])
      assert.strictEqual(shown(front)._tag, "Continue")
      assert.strictEqual(front.headers.get("access-control-allow-origin"), FRONT)
    }),
  )
})
