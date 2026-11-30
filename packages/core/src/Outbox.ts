import { DateTime, Duration, Effect, Option, Queue, Schedule, Schema, type Scope } from "effect"
import { Secrets } from "./Secrets.ts"
import * as Table from "./Table.ts"

const PENDING = "pending"

const ATTEMPTS = 8

const LEASE = Duration.seconds(30)

const RETAINED = Duration.days(2)

const CONCURRENCY = 8

export class OutboxUnavailable extends Schema.TaggedError<
  OutboxUnavailable,
  { readonly brand: unique symbol }
>()("OutboxUnavailable", { cause: Schema.Defect() }) {}

type Entry<A> = {
  readonly id: string
  readonly attempts: number
  readonly dueAt: DateTime.Utc
  readonly payload: A
}

type Claimed<A> = { readonly won: boolean; readonly entry: Entry<A> }

export type Outbox<A> = {
  readonly add: (
    payloads: ReadonlyArray<A>,
    dueAt?: DateTime.Utc,
  ) => Effect.Effect<void, OutboxUnavailable>
  readonly drain: Effect.Effect<void, OutboxUnavailable>
  readonly start: Effect.Effect<void, never, Scope.Scope>
}

const waitAfter = (attempts: number): Duration.Duration =>
  Duration.times(LEASE, 2 ** Math.max(attempts - 1, 0))

const claimAt =
  (now: DateTime.Utc) =>
  <A>(current: Entry<A>): Table.Change<Entry<A>, Claimed<A>> => {
    if (DateTime.isGreaterThan(current.dueAt, now))
      return { value: current, result: { won: false, entry: current } }

    const attempts = current.attempts + 1
    const entry = { ...current, attempts, dueAt: DateTime.addDuration(now, waitAfter(attempts)) }

    return { value: entry, result: { won: true, entry } }
  }

export const make = Effect.fnUntraced(function* <A, E>(options: {
  readonly name: string
  readonly payload: Schema.ConstraintCodec<A, unknown>
  readonly deliver: (payload: A) => Effect.Effect<void, E>
}) {
  const { deliver, name } = options
  const secrets = yield* Secrets
  const table = yield* Table.make<Entry<A>>(
    name,
    Schema.Struct({
      id: Schema.String,
      attempts: Schema.Int,
      dueAt: Schema.DateTimeUtc,
      payload: options.payload,
    }),
  )
  const woken = yield* Queue.sliding<void>(1)

  const insert = Effect.fnUntraced(function* (payload: A, dueAt: DateTime.Utc) {
    const id = yield* secrets.mintId((text) => text)

    yield* table.insert(
      id,
      { id, attempts: 0, dueAt, payload },
      { tags: [PENDING], expiresAt: DateTime.addDuration(dueAt, RETAINED) },
    )
  })

  const add = Effect.fn("Outbox.add")(
    function* (payloads: ReadonlyArray<A>, dueAt?: DateTime.Utc) {
      const now = yield* DateTime.now
      yield* Effect.forEach(payloads, (payload) => insert(payload, dueAt ?? now), {
        discard: true,
      })
      yield* Queue.offer(woken, undefined)
    },
    Effect.mapError((cause) => new OutboxUnavailable({ cause })),
  )

  const giveUp = Effect.fnUntraced(function* ({ attempts, id }: Entry<A>, error: E) {
    yield* Effect.logWarning("a delivery failed", error).pipe(
      Effect.annotateLogs({ outbox: name, attempts }),
    )
    if (attempts >= ATTEMPTS) yield* table.remove(id)
  })

  const attempt = Effect.fn("Outbox.attempt")(function* (entry: Entry<A>) {
    yield* Effect.annotateCurrentSpan({ outbox: name, attempts: entry.attempts })
    yield* deliver(entry.payload).pipe(
      Effect.matchEffect({
        onSuccess: () => Effect.asVoid(table.remove(entry.id)),
        onFailure: (error) => giveUp(entry, error),
      }),
    )
  })

  const claim = Effect.fnUntraced(function* ({ id }: Entry<A>) {
    const now = yield* DateTime.now
    const claimed = yield* table.change(id, claimAt(now))

    return Option.map(
      Option.filter(claimed, ({ won }) => won),
      ({ entry }) => entry,
    )
  })

  const claimAndAttempt = Effect.fnUntraced(function* (pending: Entry<A>) {
    const claimed = yield* claim(pending)
    if (Option.isSome(claimed)) yield* attempt(claimed.value)
  })

  const drain = Effect.gen(function* () {
    const pending = yield* table.tagged(PENDING)

    yield* Effect.forEach(pending, claimAndAttempt, { concurrency: CONCURRENCY, discard: true })
  }).pipe(
    Effect.mapError((cause) => new OutboxUnavailable({ cause })),
    Effect.withSpan("Outbox.drain"),
  )

  const round = drain.pipe(Effect.catch((error) => Effect.logError(error)))

  const start = Effect.gen(function* () {
    yield* Queue.take(woken).pipe(Effect.andThen(round), Effect.forever, Effect.forkScoped)
    yield* round.pipe(Effect.repeat(Schedule.spaced(LEASE)), Effect.forkScoped)
  })

  const outbox: Outbox<A> = { add, drain, start }

  return outbox
})
