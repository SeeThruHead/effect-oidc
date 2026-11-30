import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { AccountId, ClientId, SessionId } from "@effect-oidc/core/Ids"
import { Secrets } from "@effect-oidc/core/Secrets"
import * as Table from "@effect-oidc/core/Table"
import { WebUrl } from "@effect-oidc/core/Uris"
import { Context, DateTime, Duration, Effect, Layer, Option, Queue, Schedule, Schema } from "effect"
import { HttpClient, HttpClientRequest } from "effect/http"
import { LogoutTokens } from "./LogoutTokens.ts"

const PENDING = "pending"

const ATTEMPTS = 8

const TIMEOUT = Duration.seconds(5)

const LEASE = Duration.seconds(30)

const RETAINED = Duration.days(2)

const Delivery = Schema.Struct({
  id: Schema.String,
  client: ClientId,
  uri: WebUrl,
  account: AccountId,
  session: SessionId,
  attempts: Schema.Int,
  dueAt: Schema.DateTimeUtc,
})
type Delivery = typeof Delivery.Type

export type NewDelivery = Pick<Delivery, "account" | "client" | "session" | "uri">

export class OutboxUnavailable extends Schema.TaggedError<
  OutboxUnavailable,
  { readonly brand: unique symbol }
>()("OutboxUnavailable", { cause: Schema.Defect() }) {}

const waitAfter = (attempts: number): Duration.Duration =>
  Duration.times(LEASE, 2 ** Math.max(attempts - 1, 0))

type Claimed = { readonly won: boolean; readonly delivery: Delivery }

const claimAt =
  (now: DateTime.Utc) =>
  (current: Delivery): Table.Change<Delivery, Claimed> => {
    if (DateTime.isGreaterThan(current.dueAt, now))
      return { value: current, result: { won: false, delivery: current } }

    const attempts = current.attempts + 1
    const delivery = {
      ...current,
      attempts,
      dueAt: DateTime.addDuration(now, waitAfter(attempts)),
    }

    return { value: delivery, result: { won: true, delivery } }
  }

export class Outbox extends Context.Service<
  Outbox,
  {
    readonly add: (deliveries: ReadonlyArray<NewDelivery>) => Effect.Effect<void, OutboxUnavailable>
    readonly drain: Effect.Effect<void, OutboxUnavailable>
    readonly woken: Queue.Dequeue<void>
  }
>()("@effect-oidc/logout-backchannel/Outbox") {
  static readonly layer = Layer.effect(
    Outbox,
    Effect.gen(function* () {
      const clients = yield* ClientRegistry
      const http = yield* HttpClient.HttpClient
      const secrets = yield* Secrets
      const tokens = yield* LogoutTokens
      const table = yield* Table.make("logout-outbox", Delivery)
      const woken = yield* Queue.sliding<void>(1)

      const add = Effect.fn("Outbox.add")(
        function* (deliveries: ReadonlyArray<NewDelivery>) {
          const now = yield* DateTime.now
          yield* Effect.forEach(
            deliveries,
            Effect.fnUntraced(function* (wanted) {
              const id = yield* secrets.mintId((text) => text)

              yield* table.insert(
                id,
                { ...wanted, id, attempts: 0, dueAt: now },
                { tags: [PENDING], expiresAt: DateTime.addDuration(now, RETAINED) },
              )
            }),
            { discard: true },
          )
          yield* Queue.offer(woken, undefined)
        },
        Effect.mapError((cause) => new OutboxUnavailable({ cause })),
      )

      const post = Effect.fnUntraced(function* (delivery: Delivery) {
        const client = yield* clients.find(delivery.client)
        if (Option.isNone(client)) return

        const token = yield* tokens.sign({ ...delivery, client: client.value })
        yield* HttpClientRequest.post(delivery.uri).pipe(
          HttpClientRequest.bodyUrlParams({ logout_token: token }),
          HttpClient.filterStatusOk(http).execute,
          Effect.timeout(TIMEOUT),
        )
      })

      const giveUp = Effect.fnUntraced(function* (delivery: Delivery, error: unknown) {
        yield* Effect.logWarning("back-channel logout failed", error).pipe(
          Effect.annotateLogs({ client: delivery.client, attempts: delivery.attempts }),
        )
        if (delivery.attempts >= ATTEMPTS) yield* table.remove(delivery.id)
      })

      const deliver = Effect.fn("Outbox.deliver")(function* (delivery: Delivery) {
        yield* Effect.annotateCurrentSpan({ client: delivery.client })
        yield* post(delivery).pipe(
          Effect.andThen(table.remove(delivery.id)),
          Effect.catch((error) => giveUp(delivery, error)),
        )
      })

      const claim = Effect.fnUntraced(function* (pending: Delivery) {
        const now = yield* DateTime.now
        const claimed = yield* table.change(pending.id, claimAt(now))

        return Option.map(
          Option.filter(claimed, ({ won }) => won),
          ({ delivery }) => delivery,
        )
      })

      const drain = Effect.gen(function* () {
        const pending = yield* table.tagged(PENDING)

        yield* Effect.forEach(
          pending,
          (each) =>
            Effect.flatMap(
              claim(each),
              Option.match({ onNone: () => Effect.void, onSome: deliver }),
            ),
          { concurrency: 8, discard: true },
        )
      }).pipe(
        Effect.mapError((cause) => new OutboxUnavailable({ cause })),
        Effect.withSpan("Outbox.drain"),
      )

      return Outbox.of({ add, drain, woken })
    }),
  )

  static readonly layerWorker = Layer.effectDiscard(
    Effect.gen(function* () {
      const outbox = yield* Outbox
      const round = outbox.drain.pipe(Effect.catch((error) => Effect.logError(error)))

      yield* Queue.take(outbox.woken).pipe(Effect.andThen(round), Effect.forever, Effect.forkScoped)
      yield* round.pipe(Effect.repeat(Schedule.spaced(LEASE)), Effect.forkScoped)
    }),
  )
}
