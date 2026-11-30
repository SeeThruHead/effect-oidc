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
import * as IntrospectionEndpoint from "@effect-oidc/introspection/IntrospectionEndpoint"
import * as BackChannelLogout from "@effect-oidc/logout-backchannel/BackChannelLogout"
import * as FrontChannelLogout from "@effect-oidc/logout-frontchannel/FrontChannelLogout"
import { EndSessionEndpoint } from "@effect-oidc/logout/EndSessionEndpoint"
import { Logout } from "@effect-oidc/logout/Logout"
import * as RevocationEndpoint from "@effect-oidc/revocation/RevocationEndpoint"
import * as SessionManagement from "@effect-oidc/session-management/SessionManagement"
import { Authenticator } from "@effect-oidc/ui-default/Authenticator"
import * as InteractionRoutes from "@effect-oidc/ui-default/InteractionRoutes"
import * as LogoutRoutes from "@effect-oidc/ui-default/LogoutRoutes"
import { Pages } from "@effect-oidc/ui-default/Pages"
import { BunCrypto, BunHttpServer, BunRuntime } from "@effect/platform-bun"
import { Config, Effect, Layer, Option } from "effect"
import { FetchHttpClient, HttpRouter } from "effect/http"
import { account, clientsFor, username } from "./Fixtures.ts"

const settings = Config.all({
  issuer: Config.schema(Issuer, "ISSUER"),
  suite: Config.String("SUITE_URL"),
  alias: Config.String("SUITE_ALIAS"),
  port: Config.Int("PORT"),
  certificate: Config.String("TLS_CERTIFICATE"),
  key: Config.String("TLS_KEY"),
  channels: Config.String("LOGOUT_CHANNELS").pipe(Config.withDefault("")),
})

const selfSigned: BunFetchRequestInit = { tls: { rejectUnauthorized: false } }

const SelfSigned = Layer.succeed(FetchHttpClient.RequestInit, selfSigned)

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
  const { alias, certificate, channels, issuer, key, port, suite } = yield* settings

  const logoutChannels = channels.split(",")

  const managed = logoutChannels.includes("session")

  const Clients = Layer.unwrap(Effect.map(clientsFor(suite, alias), ClientRegistry.layerStatic))

  const Foundation = Layer.mergeAll(
    Clients,
    ProviderConfig.layer({ issuer, acrValues: ["1"] }),
    AccountProvider.layerStatic([account]),
    KeyStore.layerGenerated(["RS256", "ES256"]),
    Records.layerMemory,
    Subjects.layerPublic,
  ).pipe(Layer.provide(Secrets.layer), Layer.provideMerge(BunCrypto.layer))

  const LogoutChannels = Layer.mergeAll(
    logoutChannels.includes("backchannel") ? BackChannelLogout.layer : Layer.empty,
    logoutChannels.includes("frontchannel") ? FrontChannelLogout.layer : Layer.empty,
  )

  const SingleLogout = LogoutChannels.pipe(
    Layer.provideMerge(EndSessionEndpoint.layer),
    Layer.provideMerge(Logout.layer),
  )

  const Features = Layer.mergeAll(
    AuthorizationCodeGrant.layer,
    RefreshTokenGrant.layer,
    RevocationEndpoint.layer,
    IntrospectionEndpoint.layer(),
    SingleLogout,
  ).pipe(Layer.provide(FetchHttpClient.layer), Layer.provide(SelfSigned))

  const Core = Features.pipe(Layer.provideMerge(Provider.layer), Layer.provideMerge(Foundation))

  const Routes = Layer.mergeAll(
    HttpEndpoints.layer,
    InteractionRoutes.layer,
    LogoutRoutes.layer,
    managed ? SessionManagement.layer : Layer.empty,
  ).pipe(
    Layer.provide(InteractionRoutes.layerOptions({ stateCookie: managed })),
    Layer.provide([Core, Pages.layer, AnyPassword]),
  )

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
