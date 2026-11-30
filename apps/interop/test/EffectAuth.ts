import type { DateTime, Effect, Redacted, Schema, Scope } from "effect"
import type { Digest, SecureRandom, Signature } from "effect/crypto"
import type { HttpClient } from "effect/http"

type Secret = Redacted.Redacted

type Metadata = { readonly issuer: string }

type Receipt = { readonly _receipt?: never }

type Client = {
  readonly authorizationUrl: (input: {
    readonly redirectUri: string
    readonly scopes: ReadonlyArray<string>
    readonly state: Secret
    readonly codeChallenge: string
    readonly nonce: Secret
    readonly prompt: "consent"
  }) => Effect.Effect<Secret, Error>
  readonly codeGrant: (input: {
    readonly code: Secret
    readonly redirectUri: string
    readonly pkceVerifier: Secret
  }) => Effect.Effect<Receipt, Error>
  readonly refreshGrant: (input: { readonly refreshToken: Secret }) => Effect.Effect<Receipt, Error>
  readonly fetchProfile: (accessToken: Secret) => Effect.Effect<Schema.JsonObject, Error>
  readonly revoke: (input: {
    readonly token: Secret
    readonly tokenTypeHint: "refresh_token"
  }) => Effect.Effect<void, Error>
}

type Verifier = {
  readonly verify: (
    token: Secret,
    input: {
      readonly verificationStartedAt: DateTime.Utc
      readonly nonce: Secret
      readonly accessToken: Secret
    },
  ) => Effect.Effect<{ readonly subject: string }, Error, Digest.Digest | Signature.Signature>
}

type Timed = { readonly timeout: string }

export type EffectAuth = {
  readonly OAuth: {
    readonly make: (
      options: Timed & {
        readonly metadata: Metadata
        readonly clientId: string
        readonly authentication: {
          readonly method: "client_secret_basic"
          readonly secret: Secret
        }
        readonly profile: { readonly url: string }
      },
    ) => Effect.Effect<Client, Error, HttpClient.HttpClient | Scope.Scope>
    readonly tokens: (receipt: Receipt) => Effect.Effect<
      {
        readonly accessToken: Secret
        readonly refreshToken?: Secret
        readonly idToken?: Secret
      },
      Error
    >
  }
  readonly Oidc: {
    readonly discover: (
      issuer: string,
      options: Timed,
    ) => Effect.Effect<Metadata, Error, HttpClient.HttpClient>
    readonly makeVerifier: (
      options: Timed & { readonly metadata: Metadata; readonly clientId: string },
    ) => Effect.Effect<Verifier, Error, HttpClient.HttpClient | Scope.Scope>
  }
  readonly Pkce: {
    readonly random: () => Effect.Effect<Secret, never, SecureRandom.SecureRandom>
    readonly make: () => Effect.Effect<
      { readonly verifier: Secret; readonly challenge: string },
      never,
      Digest.Digest | SecureRandom.SecureRandom
    >
  }
}
