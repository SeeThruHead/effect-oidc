import { Effect } from "effect"
import { TestClock } from "effect/testing"

const tick = Effect.andThen(
  TestClock.adjust("30 seconds"),
  TestClock.withLive(Effect.sleep("2 millis")),
)

const settled = TestClock.withLive(Effect.sleep("50 millis"))

export const passed = (minutes: number) =>
  Effect.andThen(Effect.replicateEffect(tick, minutes * 2, { discard: true }), settled)

export const soon = Effect.andThen(TestClock.adjust("1 second"), settled)
