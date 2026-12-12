import { Schema } from "effect"
import { ClientId, Scope, SecretHash } from "../identifier/Ids.ts"
import { RedirectUri, matchesRedirectUri } from "../identifier/Uris.ts"

export const Authentication = Schema.TaggedUnion({
  Public: {},
  Confidential: {
    method: Schema.String,
    secrets: Schema.Array(SecretHash),
  },
})
export type Authentication = typeof Authentication.Type

export const isPublicClient = Authentication.isAnyOf(["Public"])

export const isConfidentialClient = Authentication.isAnyOf(["Confidential"])

export const Pkce = Schema.Literals(["Required", "Optional"])
export type Pkce = typeof Pkce.Type

const mayWaivePkce = (client: {
  readonly authentication: Authentication
  readonly application: "Web" | "Native"
}): boolean => client.application === "Web" && isConfidentialClient(client.authentication)

export const Client = Schema.Struct({
  id: ClientId,
  name: Schema.NonEmptyString,
  application: Schema.Literals(["Web", "Native"]),
  authentication: Authentication,
  redirectUris: Schema.Array(RedirectUri),
  grantTypes: Schema.Array(Schema.String),
  responseTypes: Schema.Array(Schema.String),
  scopes: Schema.Array(Scope),
  consent: Schema.Literals(["Required", "Implicit"]),
  pkce: Pkce,
  idTokenAlgorithm: Schema.String,
  metadata: Schema.JsonObject,
}).check(
  Schema.makeFilter((client) => client.pkce === "Required" || mayWaivePkce(client), {
    expected: "a public or native client to require PKCE",
  }),
)
export type Client = typeof Client.Type

export const allowsGrant = (client: Client, grantType: string): boolean =>
  client.grantTypes.includes(grantType)

export const acceptsRedirect = (client: Client, requested: RedirectUri): boolean =>
  client.redirectUris.some((registered) =>
    matchesRedirectUri({ registered, requested, native: client.application === "Native" }),
  )
