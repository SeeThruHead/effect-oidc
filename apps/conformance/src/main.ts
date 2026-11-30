import { AccountProvider } from "@effect-oidc/core/AccountProvider"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { KeyStore } from "@effect-oidc/core/KeyStore"
import * as Provider from "@effect-oidc/core/Provider"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Records } from "@effect-oidc/core/Records"
import { Secrets } from "@effect-oidc/core/Secrets"
import { Subjects } from "@effect-oidc/core/Subjects"
import { Issuer } from "@effect-oidc/core/Uris"
import * as AuthorizationCodeGrant from "@effect-oidc/grant-authorization-code/AuthorizationCodeGrant"
import * as RefreshTokenGrant from "@effect-oidc/grant-refresh-token/RefreshTokenGrant"
import * as HttpEndpoints from "@effect-oidc/http/HttpEndpoints"
import { Authenticator } from "@effect-oidc/ui-default/Authenticator"
import * as InteractionRoutes from "@effect-oidc/ui-default/InteractionRoutes"
import { Pages } from "@effect-oidc/ui-default/Pages"
import { BunCrypto, BunHttpServer, BunRuntime } from "@effect/platform-bun"
import { Config, Effect, Layer, Option } from "effect"
import { HttpRouter } from "effect/http"
import { account, clientsFor, username } from "./Fixtures.ts"

const settings = Config.all({
  issuer: Config.schema(Issuer, "ISSUER"),
  suite: Config.String("SUITE_URL"),
  alias: Config.String("SUITE_ALIAS"),
  port: Config.Int("PORT"),
  certificate: Config.String("TLS_CERTIFICATE"),
  key: Config.String("TLS_KEY"),
})

const AnyPassword = Layer.succeed(
  Authenticator,
  Authenticator.of({
    check: (credentials) =>
      Effect.succeed(
        credentials.username === username
          ? Option.some({ account: account.id, acr: "1", amr: ["pwd"] })
          : Option.none(),
      ),
  }),
)

const server = Effect.gen(function* () {
  const { alias, certificate, issuer, key, port, suite } = yield* settings

  const Clients = Layer.unwrap(Effect.map(clientsFor(suite, alias), ClientRegistry.layerStatic))

  const Foundation = Layer.mergeAll(
    Clients,
    ProviderConfig.layer({ issuer, acrValues: ["1"] }),
    AccountProvider.layerStatic([account]),
    KeyStore.layerGenerated(["RS256", "ES256"]),
    Records.layerMemory,
    Subjects.layerPublic,
  ).pipe(Layer.provide(Secrets.layer), Layer.provideMerge(BunCrypto.layer))

  const Features = Layer.mergeAll(AuthorizationCodeGrant.layer, RefreshTokenGrant.layer)

  const Core = Features.pipe(Layer.provideMerge(Provider.layer), Layer.provide(Foundation))

  const Routes = Layer.unwrap(
    Effect.map(Pages, (pages) =>
      Layer.mergeAll(
        HttpEndpoints.layer(InteractionRoutes.optionsFrom(pages)),
        InteractionRoutes.layer,
      ),
    ),
  ).pipe(Layer.provide([Core, Pages.layer, AnyPassword]))

  return HttpRouter.serve(Routes).pipe(
    Layer.provide(
      BunHttpServer.layer({
        port,
        hostname: "0.0.0.0",
        tls: { cert: Bun.file(certificate), key: Bun.file(key) },
      }),
    ),
  )
})

BunRuntime.runMain(Layer.launch(Layer.unwrap(server)))
