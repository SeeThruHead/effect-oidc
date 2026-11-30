import * as ClientAssertion from "@effect-oidc/client-assertion/ClientAssertion"
import { ClientDocuments } from "@effect-oidc/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/client-documents/ClientKeys"
import * as Provider from "@effect-oidc/core/Provider"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Records } from "@effect-oidc/core/Records"
import { Secrets } from "@effect-oidc/core/Secrets"
import { Subjects } from "@effect-oidc/core/Subjects"
import * as AuthorizationCodeGrant from "@effect-oidc/grant-authorization-code/AuthorizationCodeGrant"
import * as RefreshTokenGrant from "@effect-oidc/grant-refresh-token/RefreshTokenGrant"
import * as HttpEndpoints from "@effect-oidc/http/HttpEndpoints"
import * as IntrospectionEndpoint from "@effect-oidc/introspection/IntrospectionEndpoint"
import { RotatingKeys } from "@effect-oidc/keys-rotating/RotatingKeys"
import * as BackChannelLogout from "@effect-oidc/logout-backchannel/BackChannelLogout"
import * as FrontChannelLogout from "@effect-oidc/logout-frontchannel/FrontChannelLogout"
import { EndSessionEndpoint } from "@effect-oidc/logout/EndSessionEndpoint"
import { Logout } from "@effect-oidc/logout/Logout"
import { Connector } from "@effect-oidc/outgoing/Connector"
import { Outgoing } from "@effect-oidc/outgoing/Outgoing"
import * as RegistrationEndpoint from "@effect-oidc/registration/RegistrationEndpoint"
import { Registrations } from "@effect-oidc/registration/Registrations"
import * as RevocationEndpoint from "@effect-oidc/revocation/RevocationEndpoint"
import * as InteractionRoutes from "@effect-oidc/ui-default/InteractionRoutes"
import * as LogoutRoutes from "@effect-oidc/ui-default/LogoutRoutes"
import { Pages } from "@effect-oidc/ui-default/Pages"
import { BunCrypto, BunDns } from "@effect/platform-bun"
import { Duration, Effect, Layer, Option, Redacted } from "effect"
import { Kdf, Password } from "effect/crypto"
import { FetchHttpClient, HttpRouter, HttpServerResponse } from "effect/http"
import { RateLimiter } from "effect/persistence"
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

const accessFor = (token: Option.Option<Redacted.Redacted>): RegistrationEndpoint.Access =>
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
  Layer.provide(RateLimiter.layer.pipe(Layer.provide(RateLimiter.layerStoreMemory))),
  Layer.provide(BunCrypto.layer),
)

const Health = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const records = yield* Records
    const probe = records.find({ table: "health", key: "probe" }).pipe(
      Effect.as(HttpServerResponse.text("ok")),
      Effect.orElseSucceed(() => HttpServerResponse.text("database", { status: 503 })),
    )

    yield* router.add("GET", "/healthz", probe)
  }),
)

export const layer = Layer.mergeAll(
  HttpEndpoints.layer,
  InteractionRoutes.layer,
  LogoutRoutes.layer,
  Health,
).pipe(
  Layer.provide(InteractionRoutes.layerOptions({ stateCookie: false })),
  Layer.provide([Core, Pages.layer, Passwords]),
)
