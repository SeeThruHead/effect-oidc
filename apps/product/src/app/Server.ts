import { ClientAssertion } from "@effect-oidc/provider/client-assertion/ClientAssertion"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/provider/client-documents/ClientKeys"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import * as Provider from "@effect-oidc/provider/Provider"
import { ProviderConfig, standardScopes } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { Subjects } from "@effect-oidc/provider/account/Subjects"
import { FederatedCredentials } from "@effect-oidc/provider/federated-credentials/FederatedCredentials"
import { AuthorizationCodeGrant } from "@effect-oidc/provider/authorization-code/AuthorizationCodeGrant"
import { ClientCredentialsGrant } from "@effect-oidc/provider/client-credentials/ClientCredentialsGrant"
import { HeldSignIn } from "@effect-oidc/provider/held-sign-in/HeldSignIn"
import { DeviceGrant } from "@effect-oidc/provider/device/DeviceGrant"
import { RefreshTokenGrant } from "@effect-oidc/provider/refresh-token/RefreshTokenGrant"
import { Tries } from "@effect-oidc/provider/tries/Tries"
import { ProxyWatch } from "@effect-oidc/provider/http/ProxyWatch"
import * as NotFound from "@effect-oidc/provider/http/NotFound"
import * as HttpEndpoints from "@effect-oidc/provider/http/HttpEndpoints"
import { IntrospectionEndpoint } from "@effect-oidc/provider/introspection/IntrospectionEndpoint"
import { JwtAccessToken } from "@effect-oidc/provider/jwt-access-token/JwtAccessToken"
import { RotatingKeys } from "@effect-oidc/provider/rotating-keys/RotatingKeys"
import { Directory } from "@effect-oidc/ldap/Directory"
import { BackChannelLogout } from "@effect-oidc/provider/back-channel-logout/BackChannelLogout"
import { FrontChannelLogout } from "@effect-oidc/provider/front-channel-logout/FrontChannelLogout"
import { EndSessionEndpoint } from "@effect-oidc/provider/logout/EndSessionEndpoint"
import { Logout } from "@effect-oidc/provider/logout/Logout"
import { Connector } from "@effect-oidc/provider/outgoing/Connector"
import { Outgoing } from "@effect-oidc/provider/outgoing/Outgoing"
import { PushedRequests } from "@effect-oidc/provider/pushed-requests/PushedRequests"
import { ResourceIndicators } from "@effect-oidc/provider/resource-indicators/ResourceIndicators"
import { RevocationEndpoint } from "@effect-oidc/provider/revocation/RevocationEndpoint"
import { Scim } from "@effect-oidc/scim/Scim"
import { Mailer } from "@effect-oidc/smtp/Mailer"
import { Authenticator } from "@effect-oidc/provider/pages/Authenticator"
import * as DeviceRoutes from "@effect-oidc/provider/pages/DeviceRoutes"
import * as InteractionRoutes from "@effect-oidc/provider/pages/InteractionRoutes"
import * as LogoutRoutes from "@effect-oidc/provider/pages/LogoutRoutes"
import { Passkeys } from "@effect-oidc/passkeys/Passkeys"
import { BunCrypto, BunDns, BunSocket } from "@effect/platform-bun"
import { Duration, Effect, Layer, Option, Redacted } from "effect"
import { Kdf, Password } from "effect/crypto"
import { FetchHttpClient, HttpRouter, HttpServerResponse } from "effect/http"
import * as ClientAccess from "../access/ClientAccess.ts"
import { PasskeySignIn } from "../access/PasskeySignIn.ts"
import { SignInLog } from "../access/SignInLog.ts"
import { SignOut } from "../access/SignOut.ts"
import { ApiKeys } from "../account/ApiKeys.ts"
import { SelfService } from "../account/SelfService.ts"
import { Administration } from "../admin/Administration.ts"
import * as AdminRoutes from "../admin/AdminRoutes.ts"
import { Actions } from "../api/Actions.ts"
import * as Api from "../api/Api.ts"
import * as JsonRoutes from "../api/JsonRoutes.ts"
import * as McpTools from "../api/McpTools.ts"
import * as ApiRoutes from "../apis/ApiRoutes.ts"
import { Apis, layerResources } from "../apis/Apis.ts"
import * as AuditExport from "../audit/AuditExport.ts"
import { AuditLog } from "../audit/AuditLog.ts"
import * as Whereabouts from "../audit/Whereabouts.ts"
import { Clients, layerBcrypt } from "../clients/Clients.ts"
import * as DirectoryRoutes from "../directory/DirectoryRoutes.ts"
import { DirectorySync } from "../directory/DirectorySync.ts"
import { Groups } from "../groups/Groups.ts"
import * as KeyRoutes from "../keys/KeyRoutes.ts"
import { SigningKeys } from "../keys/SigningKeys.ts"
import { OneTimeLinks } from "../links/OneTimeLinks.ts"
import { LinkMail } from "../mail/LinkMail.ts"
import { Notices } from "../mail/Notices.ts"
import * as AccountRoutes from "../pages/AccountRoutes.ts"
import * as BrandingRoutes from "../pages/BrandingRoutes.ts"
import * as PasswordRoutes from "../pages/PasswordRoutes.ts"
import * as PictureRoutes from "../pages/PictureRoutes.ts"
import * as ProductPages from "../pages/ProductPages.ts"
import * as SignInRoutes from "../pages/SignInRoutes.ts"
import * as ThemeRoutes from "../admin/ThemeRoutes.ts"
import * as StepChecker from "../access/StepChecker.ts"
import { StepFlow } from "@effect-oidc/provider/steps/StepFlow"
import * as StepRoutes from "@effect-oidc/provider/steps/StepRoutes"
import { originsBeside } from "./FrontEndSettings.ts"
import { Visitors } from "../pages/Visitors.ts"
import { Passwords } from "../passwords/Passwords.ts"
import { Sealed } from "../passwords/Sealed.ts"
import { AppProvisioning } from "../provisioning/AppProvisioning.ts"
import * as ProvisioningRoutes from "../provisioning/ProvisioningRoutes.ts"
import * as SignUpRoutes from "../signup/SignUpRoutes.ts"
import { SignUps } from "../signup/SignUps.ts"
import * as Accounts from "../users/Accounts.ts"
import { Pictures } from "../users/Pictures.ts"
import { Users } from "../users/Users.ts"
import * as Bootstrap from "./Bootstrap.ts"
import * as Database from "./Database.ts"
import type { DirectorySettings } from "./DirectorySettings.ts"
import type { MailSettings } from "./MailSettings.ts"
import { Settings } from "./Settings.ts"

const PURGE_EVERY = Duration.hours(1)

const CONNECT_TIMEOUT = Duration.seconds(10)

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
  Effect.map(Settings, ({ issuer, signInTime }) =>
    ProviderConfig.layer({
      issuer,
      scopes: { ...standardScopes, groups: ["groups"] },
      lifetimes: { interaction: signInTime },
    }),
  ),
)

const PasskeyStore = Layer.unwrap(
  Effect.map(Settings, ({ appName, origin, rpId }) =>
    Passkeys.layer({ rpId, name: appName, origins: [origin], userVerification: "required" }),
  ),
)

const People = Layer.mergeAll(
  Groups.layer,
  Pictures.layer,
  OneTimeLinks.layer,
  AuditLog.layer,
  ApiKeys.layer,
  Apis.layer,
  Clients.layer,
).pipe(Layer.provideMerge(Users.layer))

export const layerFoundation = Layer.mergeAll(
  ClientRegistry.layerRecords,
  Accounts.layer,
  PasskeyStore,
  Keys,
  Subjects.layerPublic,
  Records.layerPurge(PURGE_EVERY),
).pipe(
  Layer.provideMerge(People),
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

const SingleLogout = Layer.mergeAll(BackChannelLogout.layer, FrontChannelLogout.layer).pipe(
  Layer.provideMerge(EndSessionEndpoint.layer),
  Layer.provideMerge(Logout.layer),
)

const Features = Layer.mergeAll(
  AuthorizationCodeGrant.layer,
  RefreshTokenGrant.layer,
  RevocationEndpoint.layer,
  IntrospectionEndpoint.layer(),
  ClientAssertion.layer(),
  FederatedCredentials.layer,
  PushedRequests.layer(),
  DeviceGrant.layer,
  HeldSignIn.layer,
  ClientCredentialsGrant.layer,
  JwtAccessToken.layer(),
  ResourceIndicators.layer.pipe(Layer.provide(layerResources)),
  ClientAccess.layer,
  layerBcrypt,
  SingleLogout,
).pipe(
  Layer.provide(ClientKeys.layer),
  Layer.provide(ClientDocuments.layer),
  Layer.provide(Reaching),
)

const mailLayer = ({ from, host, port, security }: MailSettings, greeting: string) =>
  Layer.mergeAll(LinkMail.layer(from), Notices.layer(from)).pipe(
    Layer.provide(Mailer.layer({ greeting, security })),
    Layer.provide(BunSocket.layerNet({ host, port, openTimeout: CONNECT_TIMEOUT })),
  )

const Mail = Layer.unwrap(
  Effect.map(Settings, ({ mail, rpId }) =>
    Option.match(mail, {
      onNone: () => Layer.mergeAll(LinkMail.layerOff, Notices.layerOff),
      onSome: (settings) => mailLayer(settings, rpId),
    }),
  ),
)

const PasswordSignIn = Passwords.layer.pipe(
  Layer.provide(Sealed.layer),
  Layer.provide(Password.layer({ algorithm: Kdf.argon2id() })),
)

const SigningUp = SignUps.layer

const directoryLayer = (settings: DirectorySettings) =>
  DirectorySync.layer(settings).pipe(
    Layer.provide(Directory.layer(settings)),
    Layer.provide(
      BunSocket.layerNet({
        host: settings.host,
        port: settings.port,
        openTimeout: CONNECT_TIMEOUT,
      }),
    ),
  )

const Synced = Layer.unwrap(
  Effect.map(Settings, ({ directory }) =>
    Option.match(directory, {
      onNone: () => DirectorySync.layerOff,
      onSome: directoryLayer,
    }),
  ),
).pipe(Layer.provide(Bootstrap.layer))

const Provisioned = AppProvisioning.layer.pipe(
  Layer.provide(Sealed.layer),
  Layer.provide(Scim.layer.pipe(Layer.provide(Outgoing.layerClient))),
  Layer.provide(Reaching),
)

const Behaviour = Layer.mergeAll(
  Administration.layer,
  SelfService.layer,
  PasskeySignIn.layer,
  SigningKeys.layer,
  SigningUp,
  Provisioned,
  Synced,
).pipe(
  Layer.provideMerge(SignOut.layer.pipe(Layer.provide(Logout.layer))),
  Layer.provideMerge(SignInLog.layer),
  Layer.provideMerge(Mail),
  Layer.provideMerge(PasswordSignIn),
  Layer.provideMerge(Tries.layer),
)

export const layerCore = Layer.mergeAll(Features, Visitors.layer, Bootstrap.layer, Behaviour).pipe(
  Layer.provideMerge(Provider.layer),
  Layer.provideMerge(layerFoundation),
)

const NoPasswords = Layer.succeed(
  Authenticator,
  Authenticator.of({ check: () => Effect.succeedNone }),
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
  Effect.map(Settings, ({ frontEnd }) =>
    InteractionRoutes.layerOptions({
      stateCookie: false,
      ...Option.match(frontEnd, { onNone: () => ({}), onSome: (href) => ({ frontEnd: href }) }),
    }),
  ),
)

const Steps = Layer.unwrap(
  Effect.map(Settings, ({ frontEnd, issuer }) =>
    StepRoutes.layer({ origins: originsBeside(issuer, frontEnd) }),
  ),
).pipe(Layer.provide(StepFlow.layer), Layer.provide(StepChecker.layer))

const Home = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter

    yield* router.add("GET", "/", HttpServerResponse.redirect("/account", { status: 303 }))
  }),
)

export const layer = Layer.mergeAll(
  HttpEndpoints.layer,
  InteractionRoutes.layer,
  DeviceRoutes.layer,
  LogoutRoutes.layer,
  SignInRoutes.layer,
  AccountRoutes.layer,
  PasswordRoutes.layer,
  AdminRoutes.layer,
  ThemeRoutes.layer,
  ApiRoutes.layer,
  DirectoryRoutes.layer,
  ProvisioningRoutes.layer,
  BrandingRoutes.layer,
  KeyRoutes.layer,
  SignUpRoutes.layer,
  AuditExport.layer,
  PictureRoutes.layer,
  Api.layer,
  Steps,
  JsonRoutes.layer,
  McpTools.layer,
  Health,
  Home,
  NotFound.layer,
).pipe(
  Layer.provide(Actions.layer),
  Layer.provide(Whereabouts.layer),
  Layer.provide(Options),
  Layer.provideMerge(ProductPages.layer),
  Layer.provideMerge(layerCore),
  Layer.provide(NoPasswords),
)
