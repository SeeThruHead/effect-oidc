import { DateTime, Option } from "effect"
import type { Account } from "../account/AccountProvider.ts"
import { Authentication, Client } from "../client/Client.ts"
import type { Presented } from "../client/ClientAuthentication.ts"
import type { Call } from "../endpoint/Endpoint.ts"
import { Parameters } from "../endpoint/Parameters.ts"
import type { Grant } from "../grant/Grant.ts"
import { AccountId, ClientId, GrantId, Scope, SessionId } from "../identifier/Ids.ts"
import { Issuer, RedirectUri } from "../identifier/Uris.ts"

export const issuer = Issuer.make("https://op.example")

export const callback = RedirectUri.make("https://app.example/callback")

export type ClientFields = (typeof Client)["~type.make.in"]

export const scopesNamed = (names: string): ReadonlyArray<Scope> =>
  names.split(" ").map((name) => Scope.make(name))

export const clientWith = (changes: Partial<ClientFields> = {}): Client =>
  Client.make({
    id: ClientId.make("web"),
    name: "The web app",
    application: "Web",
    authentication: Authentication.cases.Confidential.make({
      method: "client_secret_basic",
      secrets: [],
    }),
    redirectUris: [callback],
    grantTypes: ["authorization_code", "refresh_token"],
    responseTypes: ["code"],
    scopes: scopesNamed("openid profile email offline_access"),
    consent: "Implicit",
    pkce: "Optional",
    idTokenAlgorithm: "ES256",
    metadata: {},
    ...changes,
  })

export const publicClient = (changes: Partial<ClientFields> = {}): Client =>
  clientWith({
    id: ClientId.make("native"),
    application: "Native",
    authentication: Authentication.cases.Public.make({}),
    pkce: "Required",
    ...changes,
  })

export const ada: Account = {
  id: AccountId.make("ada"),
  claims: { name: "Ada Lovelace", email: "ada@example.com", email_verified: true },
}

export const aSession = SessionId.make("01a22baa-1952-74b8-b6da-b73d7bbfada1")

export const grantWith = (changes: Partial<Grant> = {}): Grant => ({
  id: GrantId.make("01a22baa-1952-74b8-b6da-b73d7bbfada2"),
  client: ClientId.make("web"),
  signIn: { account: ada.id, at: DateTime.makeUnsafe(0) },
  session: aSession,
  scopes: scopesNamed("openid email"),
  issuedAt: DateTime.makeUnsafe(0),
  status: "Active",
  code: "Unused",
  generation: 0,
  ...changes,
})

export const presentedWith = (
  parameters: Readonly<Record<string, string>> = {},
  changes: Partial<Presented> = {},
): Presented => ({
  authorization: Option.none(),
  parameters: Parameters.make({ ...parameters }),
  proofs: {},
  ...changes,
})

export const withParameters = (
  parameters: Parameters,
  changes: Readonly<Record<string, string>>,
): Parameters =>
  Parameters.make(Object.fromEntries([...Object.entries(parameters), ...Object.entries(changes)]))

export const callWith = (
  parameters: Readonly<Record<string, string>> = {},
  changes: Partial<Call> = {},
): Call => ({
  method: "POST",
  parameters: Object.entries(parameters),
  proofs: {},
  ...changes,
})
