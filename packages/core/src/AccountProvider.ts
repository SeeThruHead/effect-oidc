import { Context, Effect, HashMap, Layer, Option, Schema } from "effect"
import type { ClaimSet } from "./Claims.ts"
import type { AccountId } from "./Ids.ts"

export class AccountProviderError extends Schema.TaggedError<
  AccountProviderError,
  { readonly brand: unique symbol }
>()("AccountProviderError", { cause: Schema.Defect() }) {}

export type Account = { readonly id: AccountId; readonly claims: ClaimSet }

export class AccountProvider extends Context.Service<
  AccountProvider,
  {
    readonly find: (id: AccountId) => Effect.Effect<Option.Option<Account>, AccountProviderError>
  }
>()("@effect-oidc/core/AccountProvider") {
  static readonly layerStatic = (accounts: ReadonlyArray<Account>) => {
    const known = HashMap.fromIterable(accounts.map((account) => [account.id, account] as const))

    return Layer.succeed(
      AccountProvider,
      AccountProvider.of({ find: (id) => Effect.succeed(HashMap.get(known, id)) }),
    )
  }
}
