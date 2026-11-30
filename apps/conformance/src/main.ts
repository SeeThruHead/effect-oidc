import * as ClientAssertion from "@effect-oidc/client-assertion/ClientAssertion"
import { ClientDocuments } from "@effect-oidc/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/client-documents/ClientKeys"
import * as Implicit from "@effect-oidc/implicit/Implicit"
import { RotatingKeys } from "@effect-oidc/keys-rotating/RotatingKeys"
import * as Pairwise from "@effect-oidc/pairwise/Pairwise"
import * as RegistrationEndpoint from "@effect-oidc/registration/RegistrationEndpoint"
import { Registrations } from "@effect-oidc/registration/Registrations"
import * as RequestObject from "@effect-oidc/request-object/RequestObject"
import { AccountProvider } from "@effect-oidc/core/AccountProvider"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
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
import { Config, Duration, Effect, Layer, Option, Redacted } from "effect"
import { FetchHttpClient, HttpRouter, HttpServerResponse } from "effect/http"
import { Jwk } from "effect/jose"
import { account, clientsFor, username } from "./Fixtures.ts"

const settings = Config.all({
  issuer: Config.schema(Issuer, "ISSUER"),
  suite: Config.String("SUITE_URL"),
  alias: Config.String("SUITE_ALIAS"),
  port: Config.Int("PORT"),
  certificate: Config.String("TLS_CERTIFICATE"),
  key: Config.String("TLS_KEY"),
  enabled: Config.String("FEATURES").pipe(Config.withDefault("")),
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

const Keys = Layer.unwrap(
  Effect.map(Jwk.generateSecret("dir"), (wrappingKey) =>
    RotatingKeys.layer({
      algorithms: ["RS256", "ES256"],
      wrappingKey,
      announceFor: Duration.hours(1),
      rotateEvery: Duration.days(30),
      keepFor: Duration.days(1),
    }),
  ),
)

const RotateRoute = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const keys = yield* RotatingKeys

    yield* router.add(
      "POST",
      "/conformance/rotate-keys",
      Effect.as(keys.rotate("RS256"), HttpServerResponse.empty()),
    )
  }),
)

const server = Effect.gen(function* () {
  const { alias, certificate, enabled, issuer, key, port, suite } = yield* settings

  const features = enabled.split(",")

  const managed = features.includes("session")

  const dynamic = features.includes("dynamic")

  const Clients = Layer.unwrap(
    Effect.map(clientsFor(suite, alias), ClientRegistry.layerStaticAndRecords),
  )

  const Foundation = Layer.mergeAll(
    Clients,
    ProviderConfig.layer({ issuer, acrValues: ["1"] }),
    AccountProvider.layerStatic([account]),
    Keys,
    dynamic ? Pairwise.layer({ salt: Redacted.make(issuer) }) : Subjects.layerPublic,
  ).pipe(
    Layer.provide(Secrets.layer),
    Layer.provideMerge(Records.layerMemory),
    Layer.provideMerge(BunCrypto.layer),
  )

  const LogoutChannels = Layer.mergeAll(
    features.includes("backchannel") ? BackChannelLogout.layer : Layer.empty,
    features.includes("frontchannel") ? FrontChannelLogout.layer : Layer.empty,
  )

  const SingleLogout = LogoutChannels.pipe(
    Layer.provideMerge(EndSessionEndpoint.layer),
    Layer.provideMerge(Logout.layer),
  )

  const Dynamic = Layer.mergeAll(
    ClientAssertion.layer(),
    RequestObject.layer(),
    Implicit.layer([...Implicit.implicit, ...Implicit.hybrid]),
    Pairwise.layerRegistration,
    RegistrationEndpoint.layer({ access: { _tag: "Open" } }),
  ).pipe(
    Layer.provide(Registrations.layer({ pkce: "Optional" })),
    Layer.provide(ClientKeys.layer),
    Layer.provide(ClientDocuments.layer({ mayFetch: () => true })),
  )

  const Features = Layer.mergeAll(
    AuthorizationCodeGrant.layer,
    RefreshTokenGrant.layer,
    RevocationEndpoint.layer,
    IntrospectionEndpoint.layer(),
    SingleLogout,
    dynamic ? Dynamic : Layer.empty,
  ).pipe(Layer.provide(FetchHttpClient.layer), Layer.provide(SelfSigned))

  const Core = Features.pipe(Layer.provideMerge(Provider.layer), Layer.provideMerge(Foundation))

  const Routes = Layer.mergeAll(
    HttpEndpoints.layer,
    InteractionRoutes.layer,
    LogoutRoutes.layer,
    managed ? SessionManagement.layer : Layer.empty,
    RotateRoute,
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
