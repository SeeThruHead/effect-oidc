import { Context, Layer, type DateTime, type Effect, type Option } from "effect"
import type { ClaimSet } from "./Claims.ts"
import type { Client } from "./Client.ts"
import type { Grant } from "./Grant.ts"
import type { AccessToken, Scope } from "./Ids.ts"
import type { ServerError } from "./OAuthError.ts"
import * as Registry from "./Registry.ts"

export type AccessTokenFormat = (options: {
  readonly client: Client
  readonly grant: Grant
  readonly scopes: ReadonlyArray<Scope>
  readonly claims: ClaimSet
  readonly issuedAt: DateTime.Utc
  readonly expiresAt: DateTime.Utc
}) => Effect.Effect<Option.Option<AccessToken>, ServerError>

export class AccessTokenFormats extends Context.Service<
  AccessTokenFormats,
  Registry.Registry<AccessTokenFormat>
>()("@effect-oidc/core/AccessTokenFormats") {
  static readonly layer = Layer.effect(
    AccessTokenFormats,
    Registry.make<AccessTokenFormat>("AccessTokenFormats"),
  )
}
