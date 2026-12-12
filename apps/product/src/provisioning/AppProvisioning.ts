import type { Client } from "@effect-oidc/provider/client/Client"
import { ClientId, type AccountId } from "@effect-oidc/provider/identifier/Ids"
import * as Table from "@effect-oidc/provider/storage/Table"
import { WebUrl } from "@effect-oidc/provider/identifier/Uris"
import {
  Owned,
  ownedAfter,
  provision,
  type Desired,
  type DesiredPerson,
  type Outcome,
} from "@effect-oidc/scim/Provisioning"
import { ExternalId, Scim } from "@effect-oidc/scim/Scim"
import {
  Context,
  DateTime,
  Effect,
  Layer,
  Option,
  Redacted,
  Schedule,
  Schema,
  Semaphore,
} from "effect"
import { mayUse } from "../access/ClientAccess.ts"
import { Refused } from "../api/Contract.ts"
import { AuditEvent, AuditLog, fromInside } from "../audit/AuditLog.ts"
import { Clients } from "../clients/Clients.ts"
import { Groups, type Group } from "../groups/Groups.ts"
import { Sealed, SealedBytes } from "../passwords/Sealed.ts"
import { displayName, type User } from "../users/User.ts"
import { Users } from "../users/Users.ts"

const ALL = "all"

const EVERY = "1 hour"

const AFTER_START = "10 seconds"

const LastRun = Schema.Struct({
  at: Schema.DateTimeUtc,
  changes: Schema.Int,
  problems: Schema.Array(Schema.String),
})
export type LastRun = typeof LastRun.Type

const Target = Schema.Struct({
  client: ClientId,
  endpoint: WebUrl,
  token: SealedBytes,
  owned: Owned,
  last: Schema.optionalKey(LastRun),
})
type Target = typeof Target.Type

export type TargetView = {
  readonly endpoint: WebUrl
  readonly last: Option.Option<LastRun>
}

export type TargetChange = {
  readonly endpoint: WebUrl
  readonly token: Option.Option<Redacted.Redacted>
}

export class ProvisioningUnavailable extends Schema.TaggedError<
  ProvisioningUnavailable,
  { readonly brand: unique symbol }
>()("ProvisioningUnavailable", { cause: Schema.Defect() }) {}

const isRefused = Schema.is(Refused)

const settle = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (error) =>
    isRefused(error) ? error : new ProvisioningUnavailable({ cause: error }),
  )

const viewOf = ({ endpoint, last }: Target): TargetView => ({
  endpoint,
  last: Option.fromUndefinedOr(last),
})

const bytesOf = (token: Redacted.Redacted) =>
  Redacted.make(new TextEncoder().encode(Redacted.value(token)))

const nobody: Owned = { people: [], groups: [] }

const desiredPerson = (user: User): DesiredPerson => ({
  externalId: ExternalId.make(user.id),
  userName: user.username,
  givenName: user.firstName,
  familyName: user.lastName,
  displayName: displayName(user),
  email: user.email ?? "",
})

const isOpenTo =
  (client: Client) =>
  (group: Group): boolean =>
    mayUse(client, { groups: [group.id] })

export const desiredFor = (
  client: Client,
  users: ReadonlyArray<User>,
  groups: ReadonlyArray<Group>,
): Desired => {
  const people = users.filter((user) => !user.disabled && mayUse(client, user))

  return {
    people: people.map(desiredPerson),
    groups: groups.filter(isOpenTo(client)).map((group) => ({
      externalId: ExternalId.make(group.id),
      displayName: group.name,
      members: people
        .filter((user) => user.groups.includes(group.id))
        .map(({ id }) => ExternalId.make(id)),
    })),
  }
}

export class AppProvisioning extends Context.Service<
  AppProvisioning,
  {
    readonly find: (
      client: ClientId,
    ) => Effect.Effect<Option.Option<TargetView>, ProvisioningUnavailable>
    readonly save: (
      by: AccountId,
      client: ClientId,
      change: TargetChange,
    ) => Effect.Effect<void, ProvisioningUnavailable | Refused>
    readonly stop: (by: AccountId, client: ClientId) => Effect.Effect<void, ProvisioningUnavailable>
    readonly run: (client: ClientId) => Effect.Effect<void, ProvisioningUnavailable>
    readonly runAll: Effect.Effect<void, ProvisioningUnavailable>
  }
>()("@effect-oidc/product/AppProvisioning") {
  static readonly layer = Layer.effect(
    AppProvisioning,
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const clients = yield* Clients
      const groups = yield* Groups
      const scim = yield* Scim
      const sealed = yield* Sealed
      const users = yield* Users
      const table = yield* Table.make("scim-targets", Target)
      const oneAtATime = yield* Semaphore.make(1)

      const put = (target: Target) => table.put(target.client, target, { tags: [ALL] })

      const record = (by: AccountId, client: ClientId) =>
        audit.append(AuditEvent.cases.AppChanged.make({ client }), by, fromInside)

      const tokenFor = Effect.fnUntraced(function* (
        known: Option.Option<Target>,
        { endpoint, token }: TargetChange,
      ) {
        if (Option.isSome(token)) return yield* sealed.seal(bytesOf(token.value))

        const kept = Option.filter(known, (target) => target.endpoint === endpoint)
        if (Option.isNone(kept))
          return yield* new Refused({ reason: "a new address needs its token as well" })

        return kept.value.token
      })

      const save = Effect.fn("AppProvisioning.save")(function* (
        by: AccountId,
        client: ClientId,
        change: TargetChange,
      ) {
        const known = yield* table.find(client)
        const token = yield* tokenFor(known, change)
        const same = Option.filter(known, ({ endpoint }) => endpoint === change.endpoint)
        const owned = Option.match(same, { onNone: () => nobody, onSome: (target) => target.owned })
        yield* put({ client, endpoint: change.endpoint, token, owned })
        yield* record(by, client)
      }, settle)

      const provisioned = Effect.fnUntraced(
        function* (target: Target, desired: Desired) {
          const opened = yield* sealed.open(target.token)
          const token = Redacted.make(new TextDecoder().decode(Redacted.value(opened)))
          const session = scim.open({ endpoint: new URL(target.endpoint), token })

          return yield* provision({ session, desired, owned: target.owned })
        },
        Effect.catch((error) => Effect.succeed<Outcome>({ changes: 0, problems: [error.message] })),
      )

      const runTarget = Effect.fnUntraced(
        function* (target: Target) {
          const client = yield* clients.find(target.client)
          const everyone = yield* users.list
          const all = yield* groups.list
          const desired = desiredFor(client, everyone, all)
          yield* table.change(target.client, (current) => ({
            value: { ...current, owned: ownedAfter(desired, current.owned) },
            result: undefined,
          }))
          const outcome = yield* provisioned(target, desired)
          const at = yield* DateTime.now
          yield* table.change(target.client, (current) => ({
            value: { ...current, last: { ...outcome, at } },
            result: undefined,
          }))
        },
        (running, target) =>
          Effect.catchTag(running, "NoSuchClient", () => table.remove(target.client)),
      )

      const run = Effect.fn("AppProvisioning.run")(
        function* (client: ClientId) {
          const found = yield* table.find(client)
          yield* Effect.forEach(Option.toArray(found), runTarget, { discard: true })
        },
        oneAtATime.withPermit,
        Effect.mapError((cause) => new ProvisioningUnavailable({ cause })),
      )

      const runAll = table.tagged(ALL).pipe(
        Effect.mapError((cause) => new ProvisioningUnavailable({ cause })),
        Effect.flatMap(Effect.forEach(({ client }) => run(client), { discard: true })),
        Effect.withSpan("AppProvisioning.runAll"),
      )

      yield* runAll.pipe(
        Effect.catch((error) => Effect.logError(error)),
        Effect.repeat(Schedule.spaced(EVERY)),
        Effect.delay(AFTER_START),
        Effect.forkScoped,
      )

      return AppProvisioning.of({
        find: (client) =>
          table.find(client).pipe(
            Effect.mapBoth({
              onSuccess: Option.map(viewOf),
              onFailure: (cause) => new ProvisioningUnavailable({ cause }),
            }),
          ),
        save,
        stop: (by, client) =>
          table.remove(client).pipe(
            Effect.andThen(record(by, client)),
            Effect.mapError((cause) => new ProvisioningUnavailable({ cause })),
          ),
        run,
        runAll,
      })
    }),
  )
}
