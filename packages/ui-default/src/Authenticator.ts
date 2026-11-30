import type { AccountId } from "@effect-oidc/core/Ids"
import { Context, Schema, type Effect, type Option, type Redacted } from "effect"

export class AuthenticatorError extends Schema.TaggedError<
  AuthenticatorError,
  { readonly brand: unique symbol }
>()("AuthenticatorError", { cause: Schema.Defect() }) {}

export type Verified = {
  readonly account: AccountId
  readonly acr?: string
  readonly amr?: ReadonlyArray<string>
}

export class Authenticator extends Context.Service<
  Authenticator,
  {
    readonly check: (credentials: {
      readonly username: string
      readonly password: Redacted.Redacted
    }) => Effect.Effect<Option.Option<Verified>, AuthenticatorError>
  }
>()("@effect-oidc/ui-default/Authenticator") {}
