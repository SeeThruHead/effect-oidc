import { Authentication, Client, isConfidentialClient } from "../client/Client.ts"
import type { ClientId, Scope, SecretHash } from "../identifier/Ids.ts"
import { words } from "../internal/SpaceDelimited.ts"
import type { RedirectUri } from "../identifier/Uris.ts"
import type { ClientMetadata, Registration } from "./ClientMetadata.ts"

const DEFAULT_METHOD = "client_secret_basic"

export const methodOf = (metadata: ClientMetadata): string =>
  metadata.token_endpoint_auth_method ?? DEFAULT_METHOD

export const usesSecret = (method: string): boolean => method.startsWith("client_secret_")

const addressName = (redirectUris: ReadonlyArray<RedirectUri>, id: ClientId): string => {
  const hosts = redirectUris.map((uri) => new URL(uri).host).filter((host) => host !== "")

  return hosts[0] ?? id
}

const scopesFor = (metadata: ClientMetadata, known: ReadonlyArray<Scope>): ReadonlyArray<Scope> => {
  const asked = words(metadata.scope ?? "")

  return asked.length === 0 ? known : known.filter((scope) => asked.includes(scope))
}

const authenticationFor = (method: string, secrets: ReadonlyArray<SecretHash>): Authentication =>
  method === "none"
    ? Authentication.cases.Public.make({})
    : Authentication.cases.Confidential.make({ method, secrets })

export const clientFrom = (options: {
  readonly id: ClientId
  readonly registration: Registration
  readonly secrets: ReadonlyArray<SecretHash>
  readonly scopes: ReadonlyArray<Scope>
  readonly pkce: "Required" | "Optional"
  readonly consent?: "Required" | "Implicit"
}): Client => {
  const { given, known, redirectUris } = options.registration
  const application = known.application_type === "native" ? "Native" : "Web"
  const authentication = authenticationFor(methodOf(known), options.secrets)
  const mayWaive = isConfidentialClient(authentication) && application === "Web"

  return Client.make({
    id: options.id,
    name: known.client_name ?? addressName(redirectUris, options.id),
    application,
    authentication,
    redirectUris,
    grantTypes: known.grant_types ?? ["authorization_code"],
    responseTypes: known.response_types ?? ["code"],
    scopes: scopesFor(known, options.scopes),
    consent: options.consent ?? "Required",
    pkce: mayWaive ? options.pkce : "Required",
    idTokenAlgorithm: known.id_token_signed_response_alg ?? "RS256",
    metadata: given,
  })
}
