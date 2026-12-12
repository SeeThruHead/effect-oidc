import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { AccountId, ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import { KeyStore } from "@effect-oidc/provider/keys/KeyStore"
import * as Provider from "@effect-oidc/provider/Provider"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Subjects } from "@effect-oidc/provider/account/Subjects"
import { Issuer, RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { AuthorizationCodeGrant } from "@effect-oidc/provider/authorization-code/AuthorizationCodeGrant"
import { RefreshTokenGrant } from "@effect-oidc/provider/refresh-token/RefreshTokenGrant"
import { Authenticator } from "@effect-oidc/provider/pages/Authenticator"
import * as InteractionRoutes from "@effect-oidc/provider/pages/InteractionRoutes"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import { BunCrypto } from "@effect/platform-bun"
import { Effect, Layer, Option, Redacted } from "effect"

export const issuer = Issuer.make("http://localhost:3000")

const ada = AccountId.make("ada")

const app = Client.make({
  id: ClientId.make("app"),
  name: "The example app",
  application: "Native",
  authentication: Authentication.cases.Public.make({}),
  redirectUris: [RedirectUri.make("http://127.0.0.1/callback")],
  grantTypes: ["authorization_code", "refresh_token"],
  responseTypes: ["code"],
  scopes: ["openid", "profile", "offline_access"].map((name) => Scope.make(name)),
  consent: "Required",
  pkce: "Required",
  idTokenAlgorithm: "ES256",
  metadata: {},
})

const Foundation = Layer.mergeAll(
  ClientRegistry.layerStatic([app]),
  AccountProvider.layerStatic([{ id: ada, claims: { name: "Ada Lovelace" } }]),
  ProviderConfig.layer({ issuer }),
  KeyStore.layerGenerated(["ES256"]),
  Records.layerMemory,
  Subjects.layerPublic,
).pipe(Layer.provideMerge(BunCrypto.layer))

const Grants = Layer.mergeAll(AuthorizationCodeGrant.layer, RefreshTokenGrant.layer)

export const layer = Grants.pipe(Layer.provideMerge(Provider.layer), Layer.provideMerge(Foundation))

const Passwords = Layer.succeed(
  Authenticator,
  Authenticator.of({
    check: ({ password, username }) =>
      Effect.succeed(
        username === ada && Redacted.value(password) === "lovelace"
          ? Option.some({ account: ada })
          : Option.none(),
      ),
  }),
)

export const layerOptions = InteractionRoutes.layerOptions({ stateCookie: false }).pipe(
  Layer.provide(Pages.layer),
)

export const layerPages = InteractionRoutes.layer.pipe(
  Layer.provide([Passwords, Pages.layer, layerOptions]),
)
