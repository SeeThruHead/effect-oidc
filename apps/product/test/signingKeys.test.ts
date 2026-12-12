import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { assert, layer } from "@effect/vitest"
import { Effect } from "effect"
import { TestClock } from "effect/testing"
import { AuditEvent, AuditLog } from "../src/audit/AuditLog.ts"
import { SigningKeys } from "../src/keys/SigningKeys.ts"
import * as Product from "./Product.ts"

const admin = AccountId.make("an-admin")

const statesOf = Effect.fnUntraced(function* (algorithm: string) {
  const keys = yield* SigningKeys
  const all = yield* keys.list

  return all
    .filter((key) => key.algorithm === algorithm)
    .map(({ state }) => state)
    .toSorted()
})

layer(Product.layer)("signing keys", (it) => {
  it.effect("are announced, then sign, then only check, and rotate one at a time", () =>
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const keys = yield* SigningKeys
      const first = yield* statesOf("ES256")
      yield* keys.rotate(admin, "ES256")
      yield* TestClock.adjust("6 seconds")
      const announced = yield* statesOf("ES256")
      const again = yield* Effect.flip(keys.rotate(admin, "ES256"))
      yield* TestClock.adjust("25 hours")
      const rotated = yield* statesOf("ES256")
      const others = yield* statesOf("RS256")
      const unknown = yield* Effect.flip(keys.rotate(admin, "PS256"))
      const events = yield* audit.ofAccount(admin)

      assert.deepStrictEqual(first, ["signing"])
      assert.deepStrictEqual(announced, ["next", "signing"])
      assert.strictEqual(again._tag, "Refused")
      assert.deepStrictEqual(rotated, ["retired", "signing"])
      assert.deepStrictEqual(others, ["signing"])
      assert.strictEqual(unknown._tag, "Refused")
      assert.deepStrictEqual(
        events.map(({ event }) => event),
        [AuditEvent.cases.KeyRotated.make({ algorithm: "ES256" })],
      )
    }),
  )
})
