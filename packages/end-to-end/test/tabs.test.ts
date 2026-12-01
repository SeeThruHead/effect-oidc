import { assert, layer } from "@effect/vitest"
import { Effect } from "effect"
import { layer as siteLayer, visitor, type Visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  claimsOf,
  codeIn,
  exchange,
  interactionOf,
  tokensIn,
} from "../support/Flow.ts"

const opened = (person: Visitor, changes: Readonly<Record<string, string | undefined>> = {}) =>
  person.get(authorizeUrl(changes))

const finished = (person: Visitor, interaction: string, username = "ada") =>
  person.post(`${interaction}/sign-in`, { username, password: "right" })

const subjectOf = Effect.fnUntraced(function* (person: Visitor, code: string) {
  const answered = yield* exchange(person, code)
  const { id_token } = yield* tokensIn(answered.json)
  const claims = yield* claimsOf(id_token)

  return claims["sub"]
})

const stateIn = (reply: { readonly location: URL }): string | null =>
  reply.location.searchParams.get("state")

layer(siteLayer({ holds: true }))("one browser", (it) => {
  it.effect("with two tabs finishes each request with its own answer", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const one = yield* opened(ada, { state: "1" })
      const two = yield* opened(ada, { state: "2" })
      const second = yield* finished(ada, interactionOf(two))
      const first = yield* finished(ada, interactionOf(one))

      assert.deepStrictEqual([stateIn(first), stateIn(second)], ["1", "2"])
      assert.notStrictEqual(codeIn(first), codeIn(second))
    }),
  )

  it.effect("with two tabs and two people gives each code to who signed in there", () =>
    Effect.gen(function* () {
      const person = yield* visitor
      const one = yield* opened(person, { state: "1" })
      const two = yield* opened(person, { state: "2" })
      const first = yield* finished(person, interactionOf(one))
      const second = yield* finished(person, interactionOf(two), "grace")
      const after = yield* opened(person, { prompt: "none" })

      assert.strictEqual(yield* subjectOf(person, codeIn(second)), "grace")
      assert.strictEqual(yield* subjectOf(person, codeIn(after)), "grace")
      assert.notStrictEqual(codeIn(first), "")
    }),
  )

  it.effect(
    "that goes back to a page already answered is told so, and nothing is given twice",
    () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const asked = yield* opened(ada)
        yield* finished(ada, interactionOf(asked))
        const shown = yield* ada.get(interactionOf(asked))
        const again = yield* finished(ada, interactionOf(asked))

        assert.deepStrictEqual([shown.status, again.status], [410, 410])
        assert.strictEqual(codeIn(again), "")
      }),
  )

  it.effect("that shows a page of a closed tab again can still use it", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const asked = yield* opened(ada)
      const shown = yield* ada.get(interactionOf(asked))
      const restored = yield* ada.get(interactionOf(asked))
      const reply = yield* finished(ada, interactionOf(asked))

      assert.deepStrictEqual([shown.status, restored.status], [200, 200])
      assert.notStrictEqual(codeIn(reply), "")
    }),
  )

  it.effect("that keeps no cookies signs nobody in", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const nobody = yield* visitor
      const asked = yield* opened(ada)
      const shown = yield* nobody.get(interactionOf(asked))
      const reply = yield* finished(nobody, interactionOf(asked))

      assert.deepStrictEqual([shown.status, reply.status], [410, 410])
    }),
  )

  it.effect("is never answered silently for someone it is not", () =>
    Effect.gen(function* () {
      const person = yield* visitor
      const asked = yield* opened(person)
      const signed = yield* finished(person, interactionOf(asked))
      const answered = yield* exchange(person, codeIn(signed))
      const { id_token = "" } = yield* tokensIn(answered.json)
      const other = yield* opened(person, { prompt: "login" })
      yield* finished(person, interactionOf(other), "grace")
      const silent = yield* opened(person, { prompt: "none", id_token_hint: id_token })

      assert.strictEqual(silent.location.searchParams.get("error"), "login_required")
    }),
  )
})
