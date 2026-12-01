import { Array, DateTime, Duration, Option, Order, Schema } from "effect"
import { Jwk } from "effect/jose"

export const StoredKey = Schema.Struct({
  kid: Schema.String,
  algorithm: Jwk.AsymmetricAlgorithm,
  published: Jwk.PublicJwk,
  wrapped: Schema.String,
  activeFrom: Schema.DateTimeUtc,
})
export type StoredKey = typeof StoredKey.Type

export type Timed = Pick<StoredKey, "activeFrom" | "algorithm" | "kid">

export type Periods = {
  readonly announceFor: Duration.Duration
  readonly rotateEvery: Duration.Duration
  readonly keepFor: Duration.Duration
}

const oldestFirst = Order.combine(
  Order.mapInput(DateTime.Order, (key: Timed) => key.activeFrom),
  Order.mapInput(Order.String, (key: Timed) => key.kid),
)

const forAlgorithm = <K extends Timed>(
  keys: ReadonlyArray<K>,
  algorithm: string,
): ReadonlyArray<K> =>
  Array.sort(
    keys.filter((key) => key.algorithm === algorithm),
    oldestFirst,
  )

const hasStarted =
  (now: DateTime.Utc) =>
  (key: Timed): boolean =>
    !DateTime.isGreaterThan(key.activeFrom, now)

export const signingKey = <K extends Timed>(
  keys: ReadonlyArray<K>,
  algorithm: string,
  now: DateTime.Utc,
): Option.Option<K> => Array.last(forAlgorithm(keys, algorithm).filter(hasStarted(now)))

export const isDue = (
  keys: ReadonlyArray<Timed>,
  algorithm: string,
  now: DateTime.Utc,
  { announceFor, rotateEvery }: Periods,
): boolean =>
  Option.match(Array.last(forAlgorithm(keys, algorithm)), {
    onNone: () => true,
    onSome: (newest) =>
      !DateTime.isGreaterThan(
        DateTime.addDuration(newest.activeFrom, rotateEvery),
        DateTime.addDuration(now, announceFor),
      ),
  })

const isKept =
  (now: DateTime.Utc, { keepFor }: Periods) =>
  (_: Timed, index: number, sorted: ReadonlyArray<Timed>): boolean => {
    const successor = sorted[index + 1]
    if (successor === undefined) return true

    return DateTime.isGreaterThan(DateTime.addDuration(successor.activeFrom, keepFor), now)
  }

export const publishedKeys = <K extends Timed>(
  keys: ReadonlyArray<K>,
  now: DateTime.Utc,
  periods: Periods,
): ReadonlyArray<K> =>
  Array.dedupe(keys.map((key) => key.algorithm)).flatMap((algorithm) =>
    forAlgorithm(keys, algorithm).filter(isKept(now, periods)),
  )
