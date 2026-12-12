import { Effect, Predicate, Schema } from "effect"
import { Refused, Unavailable } from "./Contract.ts"

const refusals: Readonly<Record<string, string>> = {
  NameTaken: "that username or email belongs to someone else",
  NoSuchUser: "this person is gone",
  GroupNameTaken: "another group has that name",
  NoSuchClient: "this app is gone",
}

const reasonOf = (error: Readonly<Record<"_tag", string>>): string | undefined => {
  if (Predicate.hasProperty(error, "reason") && Predicate.isString(error.reason))
    return error.reason

  return refusals[error._tag]
}

const isRefused = Schema.is(Refused)

const isUnavailable = Schema.is(Unavailable)

const answerFor = (error: Readonly<Record<"_tag", string>>): Refused | Unavailable => {
  if (isRefused(error)) return error
  const reason = reasonOf(error)

  return reason === undefined ? new Unavailable() : new Refused({ reason })
}

export const answering = <A, E extends { readonly _tag: string }, R>(
  effect: Effect.Effect<A, E, R>,
) =>
  effect.pipe(
    Effect.tapError((error) =>
      isUnavailable(answerFor(error)) ? Effect.logError(error) : Effect.void,
    ),
    Effect.mapError(answerFor),
  )
