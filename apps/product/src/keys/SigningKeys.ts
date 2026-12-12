import type { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { signingKey, type Timed } from "@effect-oidc/provider/rotating-keys/KeySchedule"
import {
  RotatingKeys,
  type KeysUnavailable,
} from "@effect-oidc/provider/rotating-keys/RotatingKeys"
import { Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { Jwk } from "effect/jose"
import { Refused } from "../api/Contract.ts"
import { AuditEvent, AuditLog, fromInside, type AuditUnavailable } from "../audit/AuditLog.ts"

export const KeyState = Schema.Literals(["next", "signing", "retired"])
export type KeyState = typeof KeyState.Type

export const KeyView = Schema.Struct({
  kid: Schema.String,
  algorithm: Jwk.AsymmetricAlgorithm,
  activeFrom: Schema.DateTimeUtc,
  state: KeyState,
})
export type KeyView = typeof KeyView.Type

const isLater =
  (now: DateTime.Utc) =>
  ({ activeFrom }: Timed): boolean =>
    DateTime.isGreaterThan(activeFrom, now)

const stateOf = (keys: ReadonlyArray<Timed>, key: Timed, now: DateTime.Utc): KeyState => {
  if (isLater(now)(key)) return "next"
  const signing = signingKey(keys, key.algorithm, now)

  return Option.exists(signing, ({ kid }) => kid === key.kid) ? "signing" : "retired"
}

export class SigningKeys extends Context.Service<
  SigningKeys,
  {
    readonly list: Effect.Effect<ReadonlyArray<KeyView>, KeysUnavailable>
    readonly rotate: (
      by: AccountId,
      algorithm: Jwk.AsymmetricAlgorithm,
    ) => Effect.Effect<void, AuditUnavailable | KeysUnavailable | Refused>
  }
>()("@effect-oidc/product/SigningKeys") {
  static readonly layer = Layer.effect(
    SigningKeys,
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const keys = yield* RotatingKeys

      const list = Effect.gen(function* () {
        const now = yield* DateTime.now
        const all = yield* keys.all

        return all.map((key): KeyView => ({
          kid: key.kid,
          algorithm: key.algorithm,
          activeFrom: key.activeFrom,
          state: stateOf(all, key, now),
        }))
      })

      const rotate = Effect.fn("SigningKeys.rotate")(function* (
        by: AccountId,
        algorithm: Jwk.AsymmetricAlgorithm,
      ) {
        const now = yield* DateTime.now
        const all = yield* keys.all
        const own = all.filter((key) => key.algorithm === algorithm)
        if (own.length === 0) return yield* new Refused({ reason: "there is no such key" })
        if (own.some(isLater(now)))
          return yield* new Refused({ reason: "the next key is already announced" })

        yield* keys.rotate(algorithm)
        yield* audit.append(AuditEvent.cases.KeyRotated.make({ algorithm }), by, fromInside)
      })

      return SigningKeys.of({ list, rotate })
    }),
  )
}
