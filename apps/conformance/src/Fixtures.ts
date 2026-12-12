import { type Account } from "@effect-oidc/provider/account/AccountProvider"
import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { AccountId, ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { Effect } from "effect"
import * as FapiKeys from "./FapiKeys.ts"

const scopes = ["openid", "profile", "email", "address", "phone", "offline_access"].map((name) =>
  Scope.make(name),
)

type Registration = {
  readonly id: string
  readonly secret: string
  readonly method: string
}

export const registrations: ReadonlyArray<Registration> = [
  { id: "first", secret: "first-secret-used-by-the-suite-only", method: "client_secret_basic" },
  { id: "second", secret: "second-secret-used-by-the-suite-only", method: "client_secret_basic" },
  { id: "posted", secret: "posted-secret-used-by-the-suite-only", method: "client_secret_post" },
]

export const clientsFor = Effect.fnUntraced(function* (suite: string, alias: string) {
  const secrets = yield* Secrets
  const callback = `${suite}/test/a/${alias}/callback`

  return yield* Effect.forEach(
    registrations,
    Effect.fnUntraced(function* ({ id, method, secret }) {
      const hash = yield* secrets.hash(secret)

      return Client.make({
        id: ClientId.make(id),
        name: `Conformance ${id}`,
        application: "Web",
        authentication: Authentication.cases.Confidential.make({ method, secrets: [hash] }),
        redirectUris: [
          RedirectUri.make(callback),
          RedirectUri.make(`${callback}?dummy1=lorem&dummy2=ipsum`),
        ],
        grantTypes: ["authorization_code", "refresh_token"],
        responseTypes: ["code"],
        scopes,
        consent: "Required",
        pkce: "Optional",
        idTokenAlgorithm: "RS256",
        metadata: {
          post_logout_redirect_uris: [`${suite}/test/a/${alias}/post_logout_redirect`],
          backchannel_logout_uri: `${suite}/test/a/${alias}/backchannel_logout`,
          frontchannel_logout_uri: `${suite}/test/a/${alias}/frontchannel_logout`,
        },
      })
    }),
  )
})

export const fapiClientsFor = (
  suite: string,
  alias: string,
  keys: FapiKeys.FapiKeys,
  profile: string,
): ReadonlyArray<Client> =>
  FapiKeys.names.map((name) =>
    Client.make({
      id: ClientId.make(`fapi-${name}`),
      name: `Conformance ${name}`,
      application: "Web",
      authentication: Authentication.cases.Confidential.make({
        method: "private_key_jwt",
        secrets: [],
      }),
      redirectUris: [
        RedirectUri.make(`${suite}/test/a/${alias}/callback`),
        RedirectUri.make(`${suite}/test/a/${alias}/callback?dummy1=lorem&dummy2=ipsum`),
      ],
      grantTypes: ["authorization_code", "refresh_token"],
      responseTypes: ["code"],
      scopes,
      consent: "Required",
      pkce: "Required",
      idTokenAlgorithm: "PS256",
      metadata: { security_profile: profile, jwks: { keys: [FapiKeys.published(keys[name])] } },
    }),
  )

export type CibaMode = "poll" | "ping"

export const cibaClientsFor = (
  suite: string,
  alias: string,
  keys: FapiKeys.FapiKeys,
  mode: CibaMode,
): ReadonlyArray<Client> =>
  FapiKeys.names.map((name) =>
    Client.make({
      id: ClientId.make(`fapi-${name}`),
      name: `Conformance ${name}`,
      application: "Web",
      authentication: Authentication.cases.Confidential.make({
        method: "private_key_jwt",
        secrets: [],
      }),
      redirectUris: [],
      grantTypes: ["urn:openid:params:grant-type:ciba", "refresh_token"],
      responseTypes: [],
      scopes,
      consent: "Required",
      pkce: "Required",
      idTokenAlgorithm: "PS256",
      metadata: {
        jwks: { keys: [FapiKeys.published(keys[name])] },
        tls_client_certificate_bound_access_tokens: true,
        backchannel_token_delivery_mode: mode,
        backchannel_client_notification_endpoint: `${suite}/test/a/${alias}/ciba-notification-endpoint`,
      },
    }),
  )

export const username = "foo"

export const account: Account = {
  id: AccountId.make(username),
  claims: {
    name: "Foo Example",
    given_name: "Foo",
    family_name: "Example",
    middle_name: "Bar",
    nickname: "foo",
    preferred_username: "foo",
    profile: "https://example.com/foo",
    picture: "https://example.com/foo.png",
    website: "https://example.com",
    gender: "unspecified",
    birthdate: "1990-01-01",
    zoneinfo: "America/Toronto",
    locale: "en-CA",
    updated_at: 1_700_000_000,
    email: "foo@example.com",
    email_verified: true,
    address: {
      formatted: "1 Example Street, Toronto",
      locality: "Toronto",
      country: "CA",
    },
    phone_number: "+14165550100",
    phone_number_verified: false,
  },
}
