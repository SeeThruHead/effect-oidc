import { Effect } from "effect"
import { TestClock } from "effect/testing"

export const passed = (minutes: number) =>
  Effect.forEach(
    Array.from({ length: minutes * 2 }),
    () =>
      Effect.andThen(TestClock.adjust("30 seconds"), TestClock.withLive(Effect.sleep("2 millis"))),
    { discard: true },
  )

export const soon = Effect.andThen(
  TestClock.adjust("1 second"),
  TestClock.withLive(Effect.sleep("20 millis")),
)
