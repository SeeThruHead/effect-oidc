import { ClientId } from "../identifier/Ids.ts"
import { RedirectUri, WebUrl } from "../identifier/Uris.ts"
import { Schema } from "effect"
import { Jwks } from "effect/jose"

export const ClientMetadata = Schema.Struct({
  redirect_uris: Schema.optionalKey(Schema.Array(Schema.String)),
  token_endpoint_auth_method: Schema.optionalKey(Schema.String),
  grant_types: Schema.optionalKey(Schema.Array(Schema.String)),
  response_types: Schema.optionalKey(Schema.Array(Schema.String)),
  application_type: Schema.optionalKey(Schema.Literals(["web", "native"])),
  client_name: Schema.optionalKey(Schema.NonEmptyString),
  client_uri: Schema.optionalKey(WebUrl),
  logo_uri: Schema.optionalKey(WebUrl),
  policy_uri: Schema.optionalKey(WebUrl),
  tos_uri: Schema.optionalKey(WebUrl),
  jwks_uri: Schema.optionalKey(WebUrl),
  jwks: Schema.optionalKey(Jwks.KeySet),
  scope: Schema.optionalKey(Schema.String),
  contacts: Schema.optionalKey(Schema.Array(Schema.String)),
  id_token_signed_response_alg: Schema.optionalKey(Schema.String),
  userinfo_signed_response_alg: Schema.optionalKey(Schema.String),
  authorization_signed_response_alg: Schema.optionalKey(Schema.String),
  default_max_age: Schema.optionalKey(Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))),
})
export type ClientMetadata = typeof ClientMetadata.Type

export const Registration = Schema.Struct({
  given: Schema.JsonObject,
  known: ClientMetadata,
  redirectUris: Schema.Array(RedirectUri),
  before: Schema.optionalKey(
    Schema.Struct({
      client: ClientId,
      given: Schema.JsonObject,
      redirectUris: Schema.Array(RedirectUri),
    }),
  ),
})
export type Registration = typeof Registration.Type
