import { Array, Clock, Effect, Order } from "effect"

const ROUNDS = 15

export const median = (times: ReadonlyArray<number>): number =>
  Array.sort(times, Order.Number)[Math.floor(times.length / 2)] ?? 0

export const timed = Effect.fnUntraced(function* <A, E, R>(effect: Effect.Effect<A, E, R>) {
  const started = yield* Clock.currentTimeNanos
  yield* effect
  const ended = yield* Clock.currentTimeNanos

  return Number(ended - started) / 1e6
})

export const medianOf = <A, E, R>(make: (round: number) => Effect.Effect<A, E, R>) =>
  Effect.map(
    Effect.forEach(Array.range(1, ROUNDS), (round) => timed(make(round))),
    median,
  )

export const isAlike = (known: number, unknown: number): boolean =>
  Math.abs(known - unknown) <= Math.max(known, unknown) * 0.5 + 2
