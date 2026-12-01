import { ClientAssertion } from "@effect-oidc/provider/client-assertion/ClientAssertion"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/provider/client-documents/ClientKeys"
import * as Provider from "@effect-oidc/provider/Provider"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { Subjects } from "@effect-oidc/provider/account/Subjects"
import { AuthorizationCodeGrant } from "@effect-oidc/provider/authorization-code/AuthorizationCodeGrant"
import { RefreshTokenGrant } from "@effect-oidc/provider/refresh-token/RefreshTokenGrant"
import { Tries } from "@effect-oidc/provider/tries/Tries"
import { ProxyWatch } from "@effect-oidc/provider/http/ProxyWatch"
import * as NotFound from "@effect-oidc/provider/http/NotFound"
import * as HttpEndpoints from "@effect-oidc/provider/http/HttpEndpoints"
import { IntrospectionEndpoint } from "@effect-oidc/provider/introspection/IntrospectionEndpoint"
import { RotatingKeys } from "@effect-oidc/provider/rotating-keys/RotatingKeys"
import { BackChannelLogout } from "@effect-oidc/provider/back-channel-logout/BackChannelLogout"
import { FrontChannelLogout } from "@effect-oidc/provider/front-channel-logout/FrontChannelLogout"
import { EndSessionEndpoint } from "@effect-oidc/provider/logout/EndSessionEndpoint"
import { Logout } from "@effect-oidc/provider/logout/Logout"
import { Connector } from "@effect-oidc/provider/outgoing/Connector"
import { Outgoing } from "@effect-oidc/provider/outgoing/Outgoing"
import {
  RegistrationEndpoint,
  type Access,
} from "@effect-oidc/provider/client-registration/RegistrationEndpoint"
import { Registrations } from "@effect-oidc/provider/client-registration/Registrations"
import { RevocationEndpoint } from "@effect-oidc/provider/revocation/RevocationEndpoint"
import * as InteractionRoutes from "@effect-oidc/provider/pages/InteractionRoutes"
import * as LogoutRoutes from "@effect-oidc/provider/pages/LogoutRoutes"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import { BunCrypto, BunDns } from "@effect/platform-bun"
import { Duration, Effect, Layer, Option, Redacted } from "effect"
import { Kdf, Password } from "effect/crypto"
import { FetchHttpClient, HttpRouter, HttpServerResponse } from "effect/http"
import * as Clients from "./Clients.ts"
import * as Database from "./Database.ts"
import * as People from "./People.ts"
import { Settings } from "./Settings.ts"

const PURGE_EVERY = Duration.hours(1)

const Keys = Layer.unwrap(
  Effect.map(Settings, ({ wrappingKey }) =>
    RotatingKeys.layer({
      algorithms: ["RS256", "ES256", "EdDSA"],
      wrappingKey: Redacted.make({ kty: "oct", k: Redacted.value(wrappingKey) }),
      announceFor: Duration.days(1),
      rotateEvery: Duration.days(90),
      keepFor: Duration.days(1),
    }),
  ),
)

const Configured = Layer.unwrap(
  Effect.map(Settings, ({ issuer }) => ProviderConfig.layer({ issuer })),
)

const Foundation = Layer.mergeAll(
  Clients.layer,
  People.layerAccounts,
  Keys,
  Subjects.layerPublic,
  Records.layerPurge(PURGE_EVERY),
).pipe(
  Layer.provideMerge(Configured),
  Layer.provide(Secrets.layer),
  Layer.provideMerge(Database.layer),
  Layer.provideMerge(BunCrypto.layer),
)

const Reaching = Layer.unwrap(
  Effect.map(Settings, ({ allowedNetworks }) => Outgoing.layer({ allowed: allowedNetworks })),
).pipe(
  Layer.provide(Connector.layerBun),
  Layer.provide(FetchHttpClient.layer),
  Layer.provide(BunDns.layer),
)

const LogoutChannels = Layer.unwrap(
  Effect.map(Settings, ({ features }) =>
    Layer.mergeAll(
      features.logout_backchannel === false ? Layer.empty : BackChannelLogout.layer,
      features.logout_frontchannel === true ? FrontChannelLogout.layer : Layer.empty,
    ),
  ),
)

const SingleLogout = LogoutChannels.pipe(
  Layer.provideMerge(EndSessionEndpoint.layer),
  Layer.provideMerge(Logout.layer),
)

const accessFor = (token: Option.Option<Redacted.Redacted>): Access =>
  Option.match(token, {
    onNone: () => ({ _tag: "Open" }),
    onSome: (known) => ({ _tag: "Token", token: known }),
  })

const Registration = Layer.unwrap(
  Effect.map(Settings, ({ features, registrationToken }) =>
    features.registration === true
      ? RegistrationEndpoint.layer({ access: accessFor(registrationToken) }).pipe(
          Layer.provide(Registrations.layer({ pkce: "Required" })),
        )
      : Layer.empty,
  ),
)

const Features = Layer.mergeAll(
  AuthorizationCodeGrant.layer,
  RefreshTokenGrant.layer,
  RevocationEndpoint.layer,
  IntrospectionEndpoint.layer(),
  ClientAssertion.layer(),
  Registration,
  SingleLogout,
).pipe(
  Layer.provide(ClientKeys.layer),
  Layer.provide(ClientDocuments.layer),
  Layer.provide(Reaching),
)

const Core = Features.pipe(Layer.provideMerge(Provider.layer), Layer.provideMerge(Foundation))

const Passwords = People.layerAuthenticator.pipe(
  Layer.provide(Password.layer({ algorithm: Kdf.argon2id() })),
  Layer.provide(Tries.layer),
  Layer.provide(BunCrypto.layer),
)

const Watch = Layer.unwrap(
  Effect.map(Settings, ({ issuer, trustedProxies }) =>
    ProxyWatch.layer({ issuer, trustedProxies }),
  ),
)

const Health = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const records = yield* Records
    const { warning } = yield* ProxyWatch
    const well = Effect.map(warning, (found) =>
      HttpServerResponse.text(["ok", ...Option.toArray(found)].join("\n")),
    )
    const probe = records.find({ table: "health", key: "probe" }).pipe(
      Effect.andThen(well),
      Effect.orElseSucceed(() => HttpServerResponse.text("database", { status: 503 })),
    )

    yield* router.add("GET", "/healthz", probe)
  }),
).pipe(Layer.provide(Watch))

const Options = Layer.unwrap(
  Effect.map(Settings, ({ trustedProxies }) =>
    InteractionRoutes.layerOptions({ stateCookie: false, trustedProxies }),
  ),
)

export const layer = Layer.mergeAll(
  HttpEndpoints.layer,
  InteractionRoutes.layer,
  LogoutRoutes.layer,
  Health,
  NotFound.layer,
).pipe(Layer.provide(Options), Layer.provide([Passwords, Pages.layer]), Layer.provide(Core))
