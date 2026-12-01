import { Context, Effect, HashMap, Layer, Option, Schema } from "effect"
import { scopeClaims, type ClaimSet } from "./Claims.ts"
import type { AccountId, Scope } from "../identifier/Ids.ts"
import type { ScopeClaims } from "../configuration/ProviderConfig.ts"

export class AccountProviderError extends Schema.TaggedError<
  AccountProviderError,
  { readonly brand: unique symbol }
>()("AccountProviderError", { cause: Schema.Defect() }) {}

export type Account = {
  readonly id: AccountId
  readonly claims: ClaimSet
  readonly scopes?: ScopeClaims
}

export const releasedClaims = (
  account: Account,
  granted: ReadonlyArray<Scope>,
  known: ScopeClaims,
): ReadonlyArray<string> => [
  ...scopeClaims(granted, known),
  ...scopeClaims(granted, account.scopes ?? {}),
]

export class AccountProvider extends Context.Service<
  AccountProvider,
  {
    readonly find: (id: AccountId) => Effect.Effect<Option.Option<Account>, AccountProviderError>
  }
>()("@effect-oidc/provider/account/AccountProvider") {
  static readonly layerStatic = (accounts: ReadonlyArray<Account>) => {
    const known = HashMap.fromIterable(accounts.map((account) => [account.id, account] as const))

    return Layer.succeed(
      AccountProvider,
      AccountProvider.of({ find: (id) => Effect.succeed(HashMap.get(known, id)) }),
    )
  }
}
