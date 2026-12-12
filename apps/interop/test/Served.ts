import { Approvers, Hint } from "@effect-oidc/provider/approval/Approvers"
import { GRANT_TYPE } from "@effect-oidc/provider/approval/Backchannel"
import { ApprovalGrant } from "@effect-oidc/provider/approval/ApprovalGrant"
import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { AccountId, ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import { KeyStore } from "@effect-oidc/provider/keys/KeyStore"
import * as Provider from "@effect-oidc/provider/Provider"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { Subjects } from "@effect-oidc/provider/account/Subjects"
import { Issuer, RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import { KeyBoundTokens } from "@effect-oidc/provider/key-bound-tokens/KeyBoundTokens"
import { AuthorizationCodeGrant } from "@effect-oidc/provider/authorization-code/AuthorizationCodeGrant"
import { RefreshTokenGrant } from "@effect-oidc/provider/refresh-token/RefreshTokenGrant"
import { RevocationEndpoint } from "@effect-oidc/provider/revocation/RevocationEndpoint"
import * as HttpEndpoints from "@effect-oidc/provider/http/HttpEndpoints"
import { Connector } from "@effect-oidc/provider/outgoing/Connector"
import { Outgoing } from "@effect-oidc/provider/outgoing/Outgoing"
import * as ApprovalRoutes from "@effect-oidc/provider/pages/ApprovalRoutes"
import { Authenticator } from "@effect-oidc/provider/pages/Authenticator"
import * as InteractionRoutes from "@effect-oidc/provider/pages/InteractionRoutes"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import { BunCrypto, BunDns, BunHttpServer } from "@effect/platform-bun"
import { Context, Effect, Layer, Option, Queue, Redacted } from "effect"
import { FetchHttpClient, HttpRouter } from "effect/http"
import { IpNetwork } from "effect/net"

export const issuer = Issuer.make("http://127.0.0.1:18953")

export const secret = "s".repeat(43)

export const callback = "https://app.example/callback"

export const NOTIFIED = 18_954

const ada = AccountId.make("ada")

const isLogin = Hint.$is("Login")

export class Questions extends Context.Service<Questions, Queue.Queue<string>>()(
  "@effect-oidc/interop/Questions",
) {
  static readonly layer = Layer.effect(Questions, Queue.unbounded<string>())
}

const TestApprovers = Layer.effect(
  Approvers,
  Effect.map(Questions, (questions) =>
    Approvers.of({
      find: (hint) =>
        Effect.succeed(isLogin(hint) && hint.text === "ada" ? Option.some(ada) : Option.none()),
      ask: ({ url }) => Effect.asVoid(Queue.offer(questions, url)),
    }),
  ),
)

const clientWith = Effect.fnUntraced(function* (
  id: string,
  grantTypes: ReadonlyArray<string>,
  metadata: Client["metadata"] = {},
) {
  const secrets = yield* Secrets
  const hash = yield* secrets.hash(secret)

  return Client.make({
    id: ClientId.make(id),
    name: id,
    application: "Web",
    authentication: Authentication.cases.Confidential.make({
      method: "client_secret_basic",
      secrets: [hash],
    }),
    redirectUris: [RedirectUri.make(callback)],
    grantTypes,
    responseTypes: ["code"],
    scopes: ["openid", "email", "offline_access"].map((name) => Scope.make(name)),
    consent: "Implicit",
    pkce: "Required",
    idTokenAlgorithm: "ES256",
    metadata,
  })
})

const delivery = (mode: "ping" | "push") => ({
  backchannel_token_delivery_mode: mode,
  backchannel_client_notification_endpoint: `http://127.0.0.1:${NOTIFIED}/notify`,
})

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    return ClientRegistry.layerStatic([
      yield* clientWith("till", [GRANT_TYPE]),
      yield* clientWith("pinged", [GRANT_TYPE], delivery("ping")),
      yield* clientWith("pushed", [GRANT_TYPE], delivery("push")),
      yield* clientWith("web", ["authorization_code", "refresh_token"]),
      yield* clientWith("bound", ["authorization_code"], { dpop_bound_access_tokens: true }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer))

const foundationFor = (at: Issuer) =>
  Layer.mergeAll(
    Clients,
    AccountProvider.layerStatic([{ id: ada, claims: { email: "ada@example.com" } }]),
    ProviderConfig.layer({ issuer: at }),
    KeyStore.layerGenerated(["ES256"]),
    Records.layerMemory,
    Subjects.layerPublic,
  ).pipe(Layer.provideMerge(BunCrypto.layer))

const Reaching = Outgoing.layer({ allowed: [IpNetwork.fromStringUnsafe("127.0.0.0/8")] }).pipe(
  Layer.provide(Connector.layerBun),
  Layer.provide(FetchHttpClient.layer),
  Layer.provide(BunDns.layer),
)

const Features = Layer.mergeAll(
  AuthorizationCodeGrant.layer,
  RefreshTokenGrant.layer,
  RevocationEndpoint.layer,
  KeyBoundTokens.layer({ nonces: true }),
  ApprovalGrant.layer({ push: true }).pipe(Layer.provide(TestApprovers)),
).pipe(Layer.provide(Reaching))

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

const routesFor = (at: Issuer) => {
  const Core = Features.pipe(
    Layer.provideMerge(Provider.layer),
    Layer.provideMerge(foundationFor(at)),
  )

  return Layer.mergeAll(HttpEndpoints.layer, InteractionRoutes.layer, ApprovalRoutes.layer).pipe(
    Layer.provide(InteractionRoutes.layerOptions({ stateCookie: false })),
    Layer.provide([Core, Pages.layer, Passwords]),
  )
}

type Tls = { readonly cert: string; readonly key: string }

export const layerAt = (at: Issuer, tls?: Tls) =>
  HttpRouter.serve(routesFor(at), { disableLogger: true, disableListenLog: true }).pipe(
    Layer.provide(
      BunHttpServer.layer({
        port: Number(new URL(at).port),
        hostname: "127.0.0.1",
        ...(tls === undefined ? {} : { tls }),
      }),
    ),
    Layer.provideMerge(Questions.layer),
  )

export const layer = layerAt(issuer)
