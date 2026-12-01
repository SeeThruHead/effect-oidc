import type { Effect, Redacted, Scope } from "effect"
import type { Digest, SecureRandom, Signature } from "effect/crypto"
import type { HttpClient } from "effect/http"

type Secret = Redacted.Redacted

type ClientAuth = { readonly _clientAuth?: never }

type Transaction = { readonly state: string; readonly nonce?: string }

type Tokens = {
  readonly accessToken: Secret
  readonly refreshToken?: Secret
  readonly idToken?: Secret
}

type Client = {
  readonly authorize: (options: {
    readonly redirectUri: string
    readonly scopes: ReadonlyArray<string>
    readonly parameters: Readonly<Record<string, string>>
  }) => Effect.Effect<{ readonly url: URL; readonly transaction: Transaction }, Error>
  readonly callback: (
    transaction: Transaction,
    answer: URL,
  ) => Effect.Effect<Tokens & { readonly claims: { readonly sub: string } }, Error>
  readonly refresh: (token: Secret | string) => Effect.Effect<Tokens, Error>
  readonly userInfo: (
    token: Secret,
    options: { readonly subject: string },
  ) => Effect.Effect<{ readonly sub: string; readonly [claim: string]: unknown }, Error>
  readonly revoke: (
    token: Secret | string,
    options: { readonly tokenTypeHint: "refresh_token" },
  ) => Effect.Effect<void, Error>
}

export type EffectOAuth = {
  readonly ClientAuth: { readonly secretBasic: (secret: string) => ClientAuth }
  readonly Oidc: {
    readonly make: (options: {
      readonly issuer: string
      readonly clientId: string
      readonly clientAuth: ClientAuth
    }) => Effect.Effect<
      Client,
      never,
      | Digest.Digest
      | HttpClient.HttpClient
      | Scope.Scope
      | SecureRandom.SecureRandom
      | Signature.Signature
    >
  }
}
