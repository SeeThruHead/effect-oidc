import { AccountId, ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import { Context, DateTime, Duration, Effect, Layer, Order, Schema } from "effect"
import { ApiId } from "../apis/Apis.ts"
import { GroupId } from "../users/User.ts"

const ALL = "all"

const KEPT = Duration.days(365)

export const AuditEvent = Schema.TaggedUnion({
  SignedIn: { method: Schema.String },
  SignInFailed: { reason: Schema.String },
  AppAuthorized: { client: ClientId },
  AppRefused: { client: ClientId },
  PasskeyAdded: { name: Schema.String },
  PasskeyRemoved: { name: Schema.String },
  LinkMade: { purpose: Schema.String },
  LinkUsed: { purpose: Schema.String },
  SignedOutEverywhere: {},
  AccountChanged: { by: AccountId },
  AccountSynced: {},
  ApiKeyMade: { name: Schema.String },
  ApiKeyRemoved: { name: Schema.String },
  PasswordSet: {},
  PasswordRemoved: {},
  CodeSet: {},
  CodeRemoved: {},
  AppChanged: { client: ClientId },
  GroupChanged: { group: GroupId },
  ApiChanged: { api: ApiId },
  KeyRotated: { algorithm: Schema.String },
  SignedUp: {},
  SignUpLinkChanged: {},
})
export type AuditEvent = typeof AuditEvent.Type

export const AuditEntry = Schema.Struct({
  id: Schema.String,
  at: Schema.DateTimeUtc,
  account: Schema.optionalKey(AccountId),
  address: Schema.String,
  agent: Schema.String,
  event: AuditEvent,
})
export type AuditEntry = typeof AuditEntry.Type

export type Seen = { readonly address: string; readonly agent: string }

export const fromInside: Seen = { address: "", agent: "" }

export class AuditUnavailable extends Schema.TaggedError<
  AuditUnavailable,
  { readonly brand: unique symbol }
>()("AuditUnavailable", { cause: Schema.Defect() }) {}

const newestFirst = Order.mapInput(Order.flip(Order.String), (entry: AuditEntry) => entry.id)

const tagsFor = (account: AccountId | undefined): ReadonlyArray<string> =>
  account === undefined ? [ALL] : [ALL, `account:${account}`]

export class AuditLog extends Context.Service<
  AuditLog,
  {
    readonly append: (
      event: AuditEvent,
      account: AccountId | undefined,
      seen: Seen,
    ) => Effect.Effect<void, AuditUnavailable>
    readonly all: Effect.Effect<ReadonlyArray<AuditEntry>, AuditUnavailable>
    readonly ofAccount: (
      account: AccountId,
    ) => Effect.Effect<ReadonlyArray<AuditEntry>, AuditUnavailable>
  }
>()("@effect-oidc/product/AuditLog") {
  static readonly layer = Layer.effect(
    AuditLog,
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const table = yield* Table.make("audit", AuditEntry)

      const append = Effect.fn("AuditLog.append")(
        function* (event: AuditEvent, account: AccountId | undefined, seen: Seen) {
          const at = yield* DateTime.now
          const id = yield* secrets.mintId((text) => text)
          const entry: AuditEntry = {
            id,
            at,
            event,
            ...seen,
            ...(account === undefined ? {} : { account }),
          }

          yield* table.insert(id, entry, {
            tags: tagsFor(account),
            expiresAt: DateTime.addDuration(at, KEPT),
          })
          yield* Effect.logInfo("audit", event._tag).pipe(Effect.annotateLogs({ account }))
        },
        Effect.mapError((cause) => new AuditUnavailable({ cause })),
      )

      const tagged = (tag: string) =>
        table.tagged(tag).pipe(
          Effect.mapBoth({
            onSuccess: (entries) => entries.toSorted(newestFirst),
            onFailure: (cause) => new AuditUnavailable({ cause }),
          }),
        )

      return AuditLog.of({
        append,
        all: tagged(ALL),
        ofAccount: (account) => tagged(`account:${account}`),
      })
    }),
  )
}
