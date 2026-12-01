import type { AccountId } from "../identifier/Ids.ts"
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
      readonly address: Option.Option<string>
    }) => Effect.Effect<Option.Option<Verified>, AuthenticatorError>
  }
>()("@effect-oidc/provider/pages/Authenticator") {}
