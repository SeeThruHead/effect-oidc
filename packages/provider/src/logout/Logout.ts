import type { Client } from "../client/Client.ts"
import { ClientRegistry, type ClientRegistryError } from "../client/ClientRegistry.ts"
import type { Grant } from "../grant/Grant.ts"
import { Grants, type GrantsUnavailable } from "../grant/Grants.ts"
import * as Feature from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"
import { Sessions, type Session, type SessionsUnavailable } from "../session/Sessions.ts"
import { Array, Context, Effect, Layer, Schema } from "effect"

export class LogoutStepFailed extends Schema.TaggedError<
  LogoutStepFailed,
  { readonly brand: unique symbol }
>()("LogoutStepFailed", { cause: Schema.Defect() }) {}

export type Ended = {
  readonly session: Session
  readonly clients: ReadonlyArray<Client>
}

export type Frames = ReadonlyArray<string>

export type LogoutStep = (ended: Ended) => Effect.Effect<Frames, LogoutStepFailed>

export type LogoutError =
  | ClientRegistryError
  | GrantsUnavailable
  | LogoutStepFailed
  | SessionsUnavailable

const keepsWorking = (grant: Grant): boolean =>
  grant.scopes.some((scope) => scope === "offline_access")

export const LogoutSteps = Feature.slot<LogoutStep>("LogoutSteps")

export class Logout extends Context.Service<
  Logout,
  {
    readonly end: (session: Session) => Effect.Effect<Frames, LogoutError>
  }
>()("@effect-oidc/provider/logout/Logout") {
  static readonly layer = Layer.effect(
    Logout,
    Effect.gen(function* () {
      const grants = yield* Grants
      const sessions = yield* Sessions
      const clients = yield* ClientRegistry
      const steps = yield* Features.view(LogoutSteps)

      const clientsIn = Effect.fnUntraced(function* (opened: ReadonlyArray<Grant>) {
        const ids = Array.dedupe(opened.map((grant) => grant.client))
        const found = yield* Effect.forEach(ids, (id) => clients.find(id))

        return Array.getSomes(found)
      })

      const end = Effect.fn("Logout.end")(function* (session: Session) {
        const opened = yield* grants.ofSession(session.id)
        const ended: Ended = { session, clients: yield* clientsIn(opened) }
        const run = yield* steps.all
        const frames = yield* Effect.forEach(run, (step) => step(ended))
        const closing = opened.filter((grant) => !keepsWorking(grant))

        yield* Effect.forEach(closing, (grant) => grants.revoke(grant.id), { discard: true })
        yield* sessions.end(session)

        return frames.flat()
      })

      return Logout.of({ end })
    }),
  )
}
