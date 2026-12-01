import { assert, layer } from "@effect/vitest"
import { Effect } from "effect"
import { TestClock } from "effect/testing"
import { layer as siteLayer, visitor, type Visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  claimsOf,
  codeIn,
  exchange,
  interactionOf,
  signIn,
  tokensIn,
} from "../support/Flow.ts"

type Changes = Readonly<Record<string, string | undefined>>

const opened = (person: Visitor, changes: Changes = {}) => person.get(authorizeUrl(changes))

const finished = (person: Visitor, interaction: string, username = "ada") =>
  person.post(`${interaction}/sign-in`, { username, password: "right" })

const late = Effect.fnUntraced(function* (person: Visitor, changes: Changes = {}) {
  const asked = yield* opened(person, changes)
  yield* TestClock.adjust("61 minutes")

  return yield* finished(person, interactionOf(asked))
})

const errorIn = (location: URL): string | null => location.searchParams.get("error")

const isAsked = (reply: { readonly location: URL }): boolean =>
  reply.location.pathname.startsWith("/interaction/")

layer(siteLayer({ holds: true }))("a sign-in that finishes after its request ran out", (it) => {
  it.effect("is held, says where to go, and finishes the app's next request, once", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const held = yield* late(ada)
      const next = yield* opened(ada, { state: "another" })
      const answered = yield* exchange(ada, codeIn(next))
      const { id_token } = yield* tokensIn(answered.json)
      const claims = yield* claimsOf(id_token)
      const again = yield* opened(ada)

      assert.strictEqual(held.status, 200)
      assert.include(held.body, "signed_in")
      assert.strictEqual(next.location.searchParams.get("state"), "another")
      assert.strictEqual(claims["sub"], "ada")
      assert.notStrictEqual(codeIn(again), "")
    }),
  )

  it.effect("is not another browser's", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const eve = yield* visitor
      const asked = yield* opened(ada)
      yield* opened(eve)
      yield* TestClock.adjust("61 minutes")
      const stolen = yield* finished(eve, interactionOf(asked))
      const next = yield* opened(eve)

      assert.strictEqual(stolen.status, 410)
      assert.isTrue(isAsked(next))
    }),
  )

  it.effect("is forgotten after five minutes", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* late(ada)
      yield* TestClock.adjust("5 minutes")

      assert.isTrue(isAsked(yield* opened(ada)))
    }),
  )

  it.effect("answers no request that must not ask, and is still there after", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* late(ada)
      const silent = yield* opened(ada, { prompt: "none" })
      const next = yield* opened(ada)

      assert.strictEqual(errorIn(silent.location), "login_required")
      assert.notStrictEqual(codeIn(next), "")
    }),
  )

  it.effect("answers no request for a new sign-in, but the very one it was for", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* late(ada, { prompt: "login", state: "mine" })
      const other = yield* opened(ada, { prompt: "login", state: "other" })
      const own = yield* opened(ada, { prompt: "login", state: "mine" })

      assert.isTrue(isAsked(other))
      assert.notStrictEqual(codeIn(own), "")
    }),
  )

  it.effect("answers no request that wants a newer one", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* late(ada)
      yield* TestClock.adjust("2 minutes")

      assert.isTrue(isAsked(yield* opened(ada, { max_age: "60" })))
    }),
  )

  it.effect("is dropped by a sign-in of another account, and by a newer one", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const asked = yield* opened(ada)
      yield* TestClock.adjust("61 minutes")
      yield* finished(ada, interactionOf(asked))
      const fresh = yield* opened(ada, { prompt: "login" })
      yield* finished(ada, interactionOf(fresh), "grace")
      const next = yield* opened(ada)
      const answered = yield* exchange(ada, codeIn(next))
      const { id_token } = yield* tokensIn(answered.json)
      const claims = yield* claimsOf(id_token)

      assert.strictEqual(claims["sub"], "grace")
    }),
  )

  it.effect("is dropped by signing out", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* late(ada)
      yield* ada.get("/end-session")

      assert.isTrue(isAsked(yield* opened(ada)))
    }),
  )
})

layer(siteLayer())("without it", (it) => {
  it.effect("a sign-in that is late is told to start again", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* signIn(ada)
      const bob = yield* visitor

      assert.strictEqual((yield* late(bob)).status, 410)
    }),
  )
})
