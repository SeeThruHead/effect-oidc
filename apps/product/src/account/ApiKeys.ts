import { AccountId, SecretHash } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import { Context, DateTime, Duration, Effect, Layer, Option, Redacted, Schema } from "effect"

const ALL = "all"

const PREFIX = "oidc_"

export const ApiKeyName = Schema.NonEmptyString.check(Schema.isMaxLength(64)).pipe(
  Schema.brand("ApiKeyName"),
)
export type ApiKeyName = typeof ApiKeyName.Type

export const ApiKeyId = Schema.String.check(Schema.isUUID(7)).pipe(Schema.brand("ApiKeyId"))
export type ApiKeyId = typeof ApiKeyId.Type

export const ApiKey = Schema.Struct({
  id: ApiKeyId,
  account: AccountId,
  name: ApiKeyName,
  hash: SecretHash,
  createdAt: Schema.DateTimeUtc,
  expiresAt: Schema.optionalKey(Schema.DateTimeUtc),
})
export type ApiKey = typeof ApiKey.Type

export class ApiKeysUnavailable extends Schema.TaggedError<
  ApiKeysUnavailable,
  { readonly brand: unique symbol }
>()("ApiKeysUnavailable", { cause: Schema.Defect() }) {}

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new ApiKeysUnavailable({ cause }))

const tagFor = (account: AccountId): string => `account:${account}`

const isLive =
  (now: DateTime.Utc) =>
  ({ expiresAt }: ApiKey): boolean =>
    expiresAt === undefined || DateTime.isLessThan(now, expiresAt)

export class ApiKeys extends Context.Service<
  ApiKeys,
  {
    readonly make: (
      account: AccountId,
      name: ApiKeyName,
      lifetime: Option.Option<Duration.Duration>,
    ) => Effect.Effect<Redacted.Redacted, ApiKeysUnavailable>
    readonly holderOf: (
      key: Redacted.Redacted,
    ) => Effect.Effect<Option.Option<AccountId>, ApiKeysUnavailable>
    readonly ofAccount: (
      account: AccountId,
    ) => Effect.Effect<ReadonlyArray<ApiKey>, ApiKeysUnavailable>
    readonly remove: (account: AccountId, id: ApiKeyId) => Effect.Effect<void, ApiKeysUnavailable>
    readonly removeAll: (account: AccountId) => Effect.Effect<void, ApiKeysUnavailable>
    readonly isNamed: (name: ApiKeyName) => Effect.Effect<boolean, ApiKeysUnavailable>
  }
>()("@effect-oidc/product/ApiKeys") {
  static readonly layer = Layer.effect(
    ApiKeys,
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const table = yield* Table.make("api-keys", ApiKey)

      const make = Effect.fn("ApiKeys.make")(function* (
        account: AccountId,
        name: ApiKeyName,
        lifetime: Option.Option<Duration.Duration>,
      ) {
        const createdAt = yield* DateTime.now
        const id = yield* secrets.mintId((text) => ApiKeyId.make(text))
        const key = yield* secrets.mint((text) => `${PREFIX}${text}`)
        const hash = yield* secrets.hash(key)
        const expiry = Option.match(lifetime, {
          onNone: () => ({}),
          onSome: (length) => ({ expiresAt: DateTime.addDuration(createdAt, length) }),
        })
        yield* table.insert(
          hash,
          { id, account, name, hash, createdAt, ...expiry },
          { tags: [ALL, tagFor(account)], ...expiry },
        )

        return Redacted.make(key)
      }, unavailable)

      const holderOf = Effect.fn("ApiKeys.holderOf")(function* (key: Redacted.Redacted) {
        const hash = yield* secrets.hash(Redacted.value(key))
        const found = yield* table.find(hash)
        const now = yield* DateTime.now

        return Option.map(Option.filter(found, isLive(now)), ({ account }) => account)
      }, unavailable)

      const ofAccount = (account: AccountId) => table.tagged(tagFor(account))

      const removeWhere = Effect.fnUntraced(function* (
        account: AccountId,
        isChosen: (key: ApiKey) => boolean,
      ) {
        const own = yield* ofAccount(account)
        yield* Effect.forEach(own.filter(isChosen), ({ hash }) => table.remove(hash), {
          discard: true,
        })
      }, unavailable)

      return ApiKeys.of({
        make,
        holderOf,
        ofAccount: (account) => unavailable(ofAccount(account)),
        remove: (account, id) => removeWhere(account, (key) => key.id === id),
        removeAll: (account) => removeWhere(account, () => true),
        isNamed: (name) =>
          unavailable(
            Effect.map(table.tagged(ALL), (keys) => keys.some((key) => key.name === name)),
          ),
      })
    }),
  )
}
