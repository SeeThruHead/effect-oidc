import { Context, Layer, type DateTime, type Effect, type Option } from "effect"
import type { ClaimSet } from "../account/Claims.ts"
import type { Client } from "../client/Client.ts"
import type { Grant } from "../grant/Grant.ts"
import type { AccessToken, Scope } from "../identifier/Ids.ts"
import type { ServerError } from "../endpoint/OAuthError.ts"
import * as Registry from "../registry/Registry.ts"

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
>()("@effect-oidc/provider/token/AccessTokenFormats") {
  static readonly layer = Layer.effect(
    AccessTokenFormats,
    Registry.make<AccessTokenFormat>("AccessTokenFormats"),
  )
}
