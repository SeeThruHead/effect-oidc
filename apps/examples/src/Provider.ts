import { AccountProvider } from "@effect-oidc/core/AccountProvider"
import { Client } from "@effect-oidc/core/Client"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { AccountId, ClientId, Scope } from "@effect-oidc/core/Ids"
import { KeyStore } from "@effect-oidc/core/KeyStore"
import * as Provider from "@effect-oidc/core/Provider"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Records } from "@effect-oidc/core/Records"
import { Subjects } from "@effect-oidc/core/Subjects"
import { Issuer, RedirectUri } from "@effect-oidc/core/Uris"
import * as AuthorizationCodeGrant from "@effect-oidc/grant-authorization-code/AuthorizationCodeGrant"
import * as RefreshTokenGrant from "@effect-oidc/grant-refresh-token/RefreshTokenGrant"
import { Authenticator } from "@effect-oidc/ui-default/Authenticator"
import * as InteractionRoutes from "@effect-oidc/ui-default/InteractionRoutes"
import { Pages } from "@effect-oidc/ui-default/Pages"
import { BunCrypto } from "@effect/platform-bun"
import { Effect, Layer, Option, Redacted } from "effect"

export const issuer = Issuer.make("http://localhost:3000")

const ada = AccountId.make("ada")

const app = Client.make({
  id: ClientId.make("app"),
  name: "The example app",
  application: "Native",
  authentication: { _tag: "Public" },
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
