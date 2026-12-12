import { Pages } from "./Pages.ts"
import * as Problems from "./Problems.ts"
import { assert, layer } from "@effect/vitest"
import { Effect, Predicate, Schema } from "effect"

class Sleeping extends Schema.TaggedError<Sleeping, { readonly brand: unique symbol }>()(
  "Sleeping",
  {},
) {
  override get message() {
    return "come back in the morning"
  }

  get problemPage() {
    return { code: "sleeping", status: 423 }
  }
}

const asleep = Effect.suspend(() => new Sleeping())

layer(Pages.layer)("a problem an app defines", (it) => {
  it.effect("is shown with its own code and status", () =>
    Effect.gen(function* () {
      const pages = yield* Pages
      const response = yield* Problems.shown(pages)(asleep)
      const { body } = response

      assert.strictEqual(response.status, 423)
      assert.strictEqual(body._tag, "Uint8Array")
      if (!Predicate.isTagged(body, "Uint8Array")) return
      assert.include(new TextDecoder().decode(body.body), "come back in the morning")
    }),
  )
})
