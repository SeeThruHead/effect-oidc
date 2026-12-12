import { ApprovalGrant } from "@effect-oidc/provider/approval/ApprovalGrant"
import { Certificates } from "@effect-oidc/provider/client-certificates/Certificates"
import { read } from "@effect-oidc/x509/Certificate"
import { ClientCertificates } from "@effect-oidc/provider/client-certificates/ClientCertificates"
import * as ApprovalRoutes from "@effect-oidc/provider/pages/ApprovalRoutes"
import { ClientAssertion } from "@effect-oidc/provider/client-assertion/ClientAssertion"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/provider/client-documents/ClientKeys"
import { Implicit, hybrid, implicit } from "@effect-oidc/provider/implicit/Implicit"
import { RotatingKeys } from "@effect-oidc/provider/rotating-keys/RotatingKeys"
import * as PairwiseSubjects from "@effect-oidc/provider/pairwise-subjects/PairwiseSubjects"
import {
  Access,
  RegistrationEndpoint,
} from "@effect-oidc/provider/client-registration/RegistrationEndpoint"
import { Registrations } from "@effect-oidc/provider/client-registration/Registrations"
import { SignedRequests } from "@effect-oidc/provider/signed-requests/SignedRequests"
import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import * as Provider from "@effect-oidc/provider/Provider"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { Subjects } from "@effect-oidc/provider/account/Subjects"
import { Issuer } from "@effect-oidc/provider/identifier/Uris"
import { KeyBoundTokens } from "@effect-oidc/provider/key-bound-tokens/KeyBoundTokens"
import * as SecurityProfile from "@effect-oidc/provider/security-profile/SecurityProfile"
import { SignedResponses } from "@effect-oidc/provider/signed-responses/SignedResponses"
import { PushedRequests } from "@effect-oidc/provider/pushed-requests/PushedRequests"
import { AuthorizationCodeGrant } from "@effect-oidc/provider/authorization-code/AuthorizationCodeGrant"
import { RefreshTokenGrant } from "@effect-oidc/provider/refresh-token/RefreshTokenGrant"
import * as HttpEndpoints from "@effect-oidc/provider/http/HttpEndpoints"
import { IntrospectionEndpoint } from "@effect-oidc/provider/introspection/IntrospectionEndpoint"
import { BackChannelLogout } from "@effect-oidc/provider/back-channel-logout/BackChannelLogout"
import { FrontChannelLogout } from "@effect-oidc/provider/front-channel-logout/FrontChannelLogout"
import { EndSessionEndpoint } from "@effect-oidc/provider/logout/EndSessionEndpoint"
import { Logout } from "@effect-oidc/provider/logout/Logout"
import { RevocationEndpoint } from "@effect-oidc/provider/revocation/RevocationEndpoint"
import { SessionManagement } from "@effect-oidc/provider/session-management/SessionManagement"
import { Authenticator } from "@effect-oidc/provider/pages/Authenticator"
import * as InteractionRoutes from "@effect-oidc/provider/pages/InteractionRoutes"
import * as LogoutRoutes from "@effect-oidc/provider/pages/LogoutRoutes"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import {
  DarkAccent,
  ImageSource,
  LightAccent,
  palettes,
  type Theme,
} from "@effect-oidc/provider/pages/Theme"
import { Connector } from "@effect-oidc/provider/outgoing/Connector"
import { Outgoing } from "@effect-oidc/provider/outgoing/Outgoing"
import { BunCrypto, BunDns, BunHttpServer, BunRuntime, BunServices } from "@effect/platform-bun"
import { Config, Duration, Effect, Layer, Option, Redacted } from "effect"
import { FetchHttpClient, HttpRouter, HttpServerResponse } from "effect/http"
import { Jwk } from "effect/jose"
import { IpNetwork } from "effect/net"
import * as CibaApprovals from "./CibaApprovals.ts"
import * as FapiKeys from "./FapiKeys.ts"
import {
  account,
  cibaClientsFor,
  clientsFor,
  fapiClientsFor,
  username,
  type CibaMode,
} from "./Fixtures.ts"

const settings = Config.all({
  issuer: Config.schema(Issuer, "ISSUER"),
  suite: Config.String("SUITE_URL"),
  alias: Config.String("SUITE_ALIAS"),
  port: Config.Int("PORT"),
  certificate: Config.String("TLS_CERTIFICATE"),
  key: Config.String("TLS_KEY"),
  enabled: Config.String("FEATURES").pipe(Config.withDefault("")),
})

const CIPHERS =
  "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384"

const dockerNetworks = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].map(
  IpNetwork.fromStringUnsafe,
)

const Reaching = Outgoing.layer({ allowed: dockerNetworks }).pipe(
  Layer.provide(Connector.layerBun),
  Layer.provide(FetchHttpClient.layer),
  Layer.provide(BunDns.layer),
)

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

const theme: Theme = {
  palette: palettes(LightAccent.make("#7a1f5c"), DarkAccent.make("#ffb3e1")),
  shape: { font: "Georgia, serif", radius: 0, spacing: 1.25, layout: "start" },
  links: [{ text: "Help", href: ImageSource.make("https://help.example/") }],
  words: { toContinueTo: "to go on to {app}" },
}

const Keys = Layer.unwrap(
  Effect.map(Jwk.generateSecret("dir"), (wrappingKey) =>
    RotatingKeys.layer({
      algorithms: ["RS256", "ES256", "PS256"],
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
  const themed = features.includes("themed")

  const signing = features.includes("fapi-message-signing")

  const fapi = signing || features.includes("fapi")

  const ciba = features.some((feature) => feature.startsWith("fapi-ciba-"))

  const Ordinary = Layer.unwrap(
    Effect.map(clientsFor(suite, alias), ClientRegistry.layerStaticAndRecords),
  )

  const Profiled = SecurityProfile.layer.pipe(
    Layer.provide(
      Layer.unwrap(
        Effect.gen(function* () {
          const path = yield* Config.String("FAPI_KEYS")
          const keys = yield* FapiKeys.read(path)
          const profile = signing ? "fapi2-message-signing" : "fapi2"

          return ClientRegistry.layerStatic(fapiClientsFor(suite, alias, keys, profile))
        }),
      ),
    ),
    Layer.provide(BunServices.layer),
  )

  const mode: CibaMode = features.includes("fapi-ciba-ping") ? "ping" : "poll"

  const Backchannel = Layer.unwrap(
    Effect.gen(function* () {
      const path = yield* Config.String("FAPI_KEYS")
      const keys = yield* FapiKeys.read(path)

      return ClientRegistry.layerStatic(cibaClientsFor(suite, alias, keys, mode))
    }),
  ).pipe(Layer.provide(BunServices.layer))

  const Clients = Option.getOrElse(
    Option.orElse(ciba ? Option.some(Backchannel) : Option.none(), () =>
      fapi ? Option.some(Profiled) : Option.none(),
    ),
    () => Ordinary,
  )

  const Foundation = Layer.mergeAll(
    Clients,
    ProviderConfig.layer({ issuer, acrValues: ["1"] }),
    AccountProvider.layerStatic([account]),
    Keys,
    dynamic ? PairwiseSubjects.layer({ salt: Redacted.make(issuer) }) : Subjects.layerPublic,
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
    SignedRequests.layer(),
    Implicit.layer([...implicit, ...hybrid]),
    PairwiseSubjects.PairwiseRegistration.layer,
    RegistrationEndpoint.layer({ access: Access.Open() }),
  ).pipe(
    Layer.provide(Registrations.layer({ pkce: "Optional" })),
    Layer.provide(ClientKeys.layer),
    Layer.provide(ClientDocuments.layer),
  )

  const FapiFeatures = Layer.mergeAll(
    PushedRequests.layer({ required: true }),
    KeyBoundTokens.layer({ algorithms: SecurityProfile.algorithms, nonces: true, required: true }),
    SignedResponses.layer,
    ClientAssertion.layer({ algorithms: SecurityProfile.algorithms, audience: "IssuerOnly" }),
    signing
      ? SignedRequests.layer({
          outside: "Ignored",
          algorithms: SecurityProfile.algorithms,
          longest: SecurityProfile.longestRequest,
          required: true,
        })
      : Layer.empty,
  ).pipe(Layer.provide(ClientKeys.layer), Layer.provide(ClientDocuments.layer))

  const CibaFeatures = Layer.mergeAll(
    ApprovalGrant.layer({ requestAlgorithms: SecurityProfile.algorithms }),
    ClientCertificates.layer({ trust: "AnyCertificate" }).pipe(
      Layer.provide(Certificates.layer(read)),
    ),
    ClientAssertion.layer({ algorithms: SecurityProfile.algorithms }),
    SignedRequests.layer({
      algorithms: SecurityProfile.algorithms,
      longest: SecurityProfile.longestRequest,
      required: true,
    }),
  ).pipe(Layer.provide(ClientKeys.layer), Layer.provide(ClientDocuments.layer))

  const Features = Layer.mergeAll(
    ciba ? CibaFeatures : Layer.empty,
    AuthorizationCodeGrant.layer,
    RefreshTokenGrant.layer,
    RevocationEndpoint.layer,
    IntrospectionEndpoint.layer(),
    SingleLogout,
    dynamic ? Dynamic : Layer.empty,
    fapi ? FapiFeatures : Layer.empty,
  ).pipe(Layer.provide(Reaching))

  const Core = Features.pipe(Layer.provideMerge(Provider.layer), Layer.provideMerge(Foundation))

  const Routes = Layer.mergeAll(
    HttpEndpoints.layer,
    InteractionRoutes.layer,
    LogoutRoutes.layer,
    managed ? SessionManagement.layer : Layer.empty,
    ciba ? Layer.mergeAll(ApprovalRoutes.layer, CibaApprovals.layerRoute(port)) : Layer.empty,
    RotateRoute,
  ).pipe(
    Layer.provide(
      InteractionRoutes.layerOptions({
        stateCookie: managed,
        ...(ciba ? { certificateHeader: "x-forwarded-tls-client-cert" } : {}),
      }),
    ),
    Layer.provide([Core, themed ? Pages.layerThemed(theme) : Pages.layer, AnyPassword]),
    Layer.provide(CibaApprovals.layerApprovers),
  )

  const tls = { cert: Bun.file(certificate), key: Bun.file(key), ciphers: CIPHERS }

  return HttpRouter.serve(Routes).pipe(
    Layer.provide(BunHttpServer.layer({ port, hostname: "0.0.0.0", ...(ciba ? {} : { tls }) })),
  )
})

BunRuntime.runMain(Layer.launch(Layer.unwrap(server)))
