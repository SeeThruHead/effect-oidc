import type { Client } from "@effect-oidc/core/Client"
import { ClientRegistry, type ClientRegistryError } from "@effect-oidc/core/ClientRegistry"
import type { Grant } from "@effect-oidc/core/Grant"
import { Grants, type GrantsUnavailable } from "@effect-oidc/core/Grants"
import * as Registry from "@effect-oidc/core/Registry"
import { Sessions, type Session, type SessionsUnavailable } from "@effect-oidc/core/Sessions"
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

export class Logout extends Context.Service<
  Logout,
  {
    readonly steps: Registry.Registry<LogoutStep>
    readonly end: (session: Session) => Effect.Effect<Frames, LogoutError>
  }
>()("@effect-oidc/logout/Logout") {
  static readonly layer = Layer.effect(
    Logout,
    Effect.gen(function* () {
      const grants = yield* Grants
      const sessions = yield* Sessions
      const clients = yield* ClientRegistry
      const steps = yield* Registry.make<LogoutStep>("LogoutSteps")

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

      return Logout.of({ steps, end })
    }),
  )
}
