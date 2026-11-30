import { AccountProvider, type Account } from "@effect-oidc/core/AccountProvider"
import { Client } from "@effect-oidc/core/Client"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { AccountId, ClientId, Scope } from "@effect-oidc/core/Ids"
import { KeyStore } from "@effect-oidc/core/KeyStore"
import * as CoreProvider from "@effect-oidc/core/Provider"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Records } from "@effect-oidc/core/Records"
import { Secrets } from "@effect-oidc/core/Secrets"
import { Subjects } from "@effect-oidc/core/Subjects"
import { Issuer, RedirectUri } from "@effect-oidc/core/Uris"
import * as AuthorizationCodeGrant from "@effect-oidc/grant-authorization-code/AuthorizationCodeGrant"
import * as RefreshTokenGrant from "@effect-oidc/grant-refresh-token/RefreshTokenGrant"
import { BunCrypto } from "@effect/platform-bun"
import { Effect, Layer } from "effect"

export const issuer = Issuer.make("https://op.example")

export const callback = "https://app.example/callback"

export const secret = "the-web-client-secret"

export const otherSecret = "the-other-client-secret"

export const scopes = ["openid", "profile", "email", "address", "phone", "offline_access"].map(
  (name) => Scope.make(name),
)

export const account: Account = {
  id: AccountId.make("ada"),
  claims: {
    sub: "never-from-here",
    name: "Ada Lovelace",
    email: "ada@example.com",
    email_verified: true,
    nickname: "ada",
    department: "engines",
  },
}

export const secondAccount: Account = {
  id: AccountId.make("grace"),
  claims: { name: "Grace Hopper" },
}

export type ClientFields = (typeof Client)["~type.make.in"]

export const webClient = Effect.fnUntraced(function* (
  id: string,
  plain: string,
  changes: Partial<ClientFields> = {},
) {
  const secrets = yield* Secrets
  const hash = yield* secrets.hash(plain)

  return Client.make({
    id: ClientId.make(id),
    name: `The <${id}> app`,
    application: "Web",
    authentication: { _tag: "Confidential", method: "client_secret_basic", secrets: [hash] },
    redirectUris: [RedirectUri.make(callback), RedirectUri.make(`${callback}?kept=1`)],
    grantTypes: ["authorization_code", "refresh_token"],
    responseTypes: ["code"],
    scopes,
    consent: "Implicit",
    pkce: "Optional",
    idTokenAlgorithm: "RS256",
    metadata: {},
    ...changes,
  })
})

const nativeClient = Client.make({
  id: ClientId.make("native"),
  name: "The native app",
  application: "Native",
  authentication: { _tag: "Public" },
  redirectUris: [
    RedirectUri.make("http://127.0.0.1/callback"),
    RedirectUri.make("com.example.app:/callback"),
  ],
  grantTypes: ["authorization_code", "refresh_token"],
  responseTypes: ["code"],
  scopes,
  consent: "Implicit",
  pkce: "Required",
  idTokenAlgorithm: "EdDSA",
  metadata: {},
})

const clients = Effect.gen(function* () {
  const web = yield* webClient("web", secret)
  const other = yield* webClient("other", otherSecret, { consent: "Required" })
  const posted = yield* Secrets.pipe(
    Effect.flatMap((secrets) => secrets.hash(secret)),
    Effect.flatMap((hash) =>
      webClient("posted", secret, {
        authentication: { _tag: "Confidential", method: "client_secret_post", secrets: [hash] },
        idTokenAlgorithm: "ES384",
      }),
    ),
  )
  const strict = yield* webClient("strict", secret, { pkce: "Required" })
  const unsigned = yield* webClient("unsigned", secret, { idTokenAlgorithm: "PS256" })
  const limited = yield* webClient("limited", secret, {
    grantTypes: ["authorization_code"],
    responseTypes: [],
  })

  const online = yield* webClient("online", secret, { grantTypes: ["authorization_code"] })

  return [web, other, posted, strict, unsigned, limited, online, nativeClient]
})

export type Options = Partial<Parameters<typeof ProviderConfig.layer>[0]> & {
  readonly records?: Layer.Layer<Records>
  readonly accounts?: Layer.Layer<AccountProvider>
  readonly registry?: Layer.Layer<ClientRegistry>
}

export const AllAccounts = AccountProvider.layerStatic([account, secondAccount])

export const AllClients = Layer.unwrap(Effect.map(clients, ClientRegistry.layerStatic)).pipe(
  Layer.provide(Secrets.layer),
  Layer.provide(BunCrypto.layer),
)

export const Foundation = ({
  accounts = AllAccounts,
  records = Records.layerMemory,
  registry = AllClients,
  ...config
}: Options = {}) =>
  Layer.mergeAll(
    registry,
    ProviderConfig.layer({ issuer, ...config }),
    accounts,
    KeyStore.layerGenerated(["RS256", "ES384", "EdDSA"]),
    records,
    Subjects.layerPublic,
  ).pipe(Layer.provideMerge(BunCrypto.layer))

export const Features = Layer.mergeAll(AuthorizationCodeGrant.layer, RefreshTokenGrant.layer)

export const layer = (options: Options = {}) =>
  Features.pipe(Layer.provideMerge(CoreProvider.layer), Layer.provideMerge(Foundation(options)))
