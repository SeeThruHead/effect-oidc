import type { Grant } from "@effect-oidc/core/Grant"
import { Grants } from "@effect-oidc/core/Grants"
import { AccountId, ClientId, GrantId, Scope, SecretHash } from "@effect-oidc/core/Ids"
import { Extensions } from "@effect-oidc/core/RequestExtensions"
import * as Rule from "@effect-oidc/core/Rule"
import * as Table from "@effect-oidc/core/Table"
import { DateTime, Duration, Effect, Option, Schema } from "effect"
import * as DeviceLifecycle from "./DeviceLifecycle.ts"
import type { Outcome } from "./Polling.ts"

export const Waiting = Schema.Struct({
  key: SecretHash,
  client: ClientId,
  scopes: Schema.Array(Scope),
  extensions: Extensions.pipe(Schema.withDecodingDefaultKey(Effect.succeed({}))),
  account: Schema.optionalKey(AccountId),
  notice: Schema.optionalKey(
    Schema.Struct({
      id: Schema.String,
      token: Schema.String,
      mode: Schema.Literals(["ping", "push"]),
    }),
  ),
  expiresAt: Schema.DateTimeUtc,
  interval: Schema.Int,
  nextPollAt: Schema.Int,
  denied: Schema.Boolean,
  redeemed: Schema.Boolean,
  grant: Schema.optionalKey(GrantId),
})
export type Waiting = typeof Waiting.Type

export const INTERVAL_SECONDS = 5

const REMEMBERED = Duration.minutes(5)

export const unanswered = {
  interval: INTERVAL_SECONDS,
  nextPollAt: 0,
  denied: false,
  redeemed: false,
} as const

const secondsOf = (at: DateTime.Utc): number => Math.floor(DateTime.toEpochMillis(at) / 1000)

const factsOf = (waiting: Waiting): DeviceLifecycle.DeviceFacts => ({
  approved: waiting.grant !== undefined,
  denied: waiting.denied,
  redeemed: waiting.redeemed,
  interval: waiting.interval,
  nextPollAt: waiting.nextPollAt,
  expiresAt: secondsOf(waiting.expiresAt),
  deviceClient: waiting.client,
})

const withFacts = (waiting: Waiting, facts: DeviceLifecycle.DeviceFacts): Waiting => ({
  ...waiting,
  denied: facts.denied,
  redeemed: facts.redeemed,
  interval: facts.interval,
  nextPollAt: facts.nextPollAt,
})

const answeredWith = (waiting: Waiting, facts: DeviceLifecycle.DeviceFacts): Waiting => {
  const answered = withFacts(waiting, facts)

  return waiting.notice === undefined ? answered : { ...answered, nextPollAt: 0 }
}

const isOpenAt =
  (now: DateTime.Utc) =>
  ({ denied, expiresAt, grant }: Waiting): boolean =>
    grant === undefined && !denied && DateTime.isLessThan(now, expiresAt)

export const make = Effect.fnUntraced(function* (name: string) {
  const grants = yield* Grants
  const table = yield* Table.make(name, Waiting)

  const open = Effect.fnUntraced(function* (key: string) {
    const found = yield* table.find(key)
    const now = yield* DateTime.now

    return Option.filter(found, isOpenAt(now))
  })

  const isUnanswered = Effect.fnUntraced(function* (key: string) {
    const found = yield* table.find(key)

    return Option.exists(found, ({ denied, grant }) => grant === undefined && !denied)
  })

  const approved = Effect.fnUntraced(function* (key: string, client: ClientId) {
    const found = yield* table.find(key)

    return found.pipe(
      Option.filter((waiting) => waiting.client === client && !waiting.redeemed),
      Option.flatMap(({ grant }) => Option.fromUndefinedOr(grant)),
    )
  })

  const poll = Effect.fnUntraced(function* (
    key: string,
    client: ClientId,
    seen: Option.Option<GrantId>,
  ) {
    const now = yield* DateTime.now
    const polled = yield* table.change(key, (waiting) => {
      const verdict = Rule.decide(DeviceLifecycle.poll, {
        ...factsOf(waiting),
        approved: Option.isSome(seen),
        now: secondsOf(now),
        nextIfPolled: secondsOf(now) + waiting.interval,
        client,
      })

      return { value: withFacts(waiting, verdict.facts), result: verdict.outcome }
    })

    return Option.match(polled, {
      onNone: (): Outcome => "Unknown",
      onSome: (outcome): Outcome =>
        outcome === "WrongClient" || outcome === "Used" ? "Unknown" : outcome,
    })
  })

  const approve = Effect.fnUntraced(function* (key: string, grant: Grant) {
    const now = yield* DateTime.now
    const answered = yield* table.change(key, (waiting) => {
      const { facts, outcome } = Rule.decide(DeviceLifecycle.approve, {
        ...factsOf(waiting),
        now: secondsOf(now),
      })
      if (outcome !== "Approved") return { value: waiting, result: Option.none() }

      const value = { ...answeredWith(waiting, facts), grant: grant.id }

      return { value, result: Option.some(value) }
    })
    const won = Option.flatten(answered)
    if (Option.isNone(won)) yield* grants.revoke(grant.id)

    return won
  })

  const deny = Effect.fnUntraced(function* (key: string) {
    const now = yield* DateTime.now
    const answered = yield* table.change(key, (waiting) => {
      const { facts, outcome } = Rule.decide(DeviceLifecycle.deny, {
        ...factsOf(waiting),
        now: secondsOf(now),
      })
      if (outcome !== "Denied") return { value: waiting, result: Option.none() }

      const value = answeredWith(waiting, facts)

      return { value, result: Option.some(value) }
    })

    return Option.flatten(answered)
  })

  return {
    insert: (waiting: Waiting) =>
      table.insert(waiting.key, waiting, {
        expiresAt: DateTime.addDuration(waiting.expiresAt, REMEMBERED),
      }),
    open,
    isUnanswered,
    approved,
    poll,
    approve,
    deny,
  }
})
