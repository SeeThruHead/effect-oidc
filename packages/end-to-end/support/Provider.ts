import * as ClientAssertion from "@effect-oidc/provider/client-assertion/ClientAssertion"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/provider/client-documents/ClientKeys"
import * as Implicit from "@effect-oidc/provider/implicit/Implicit"
import * as Pairwise from "@effect-oidc/provider/pairwise-subjects/Pairwise"
import * as RegistrationEndpoint from "@effect-oidc/provider/client-registration/RegistrationEndpoint"
import { Registrations } from "@effect-oidc/provider/client-registration/Registrations"
import * as RequestObject from "@effect-oidc/provider/signed-requests/RequestObject"
import { AccountProvider, type Account } from "@effect-oidc/provider/account/AccountProvider"
import { Client } from "@effect-oidc/provider/client/Client"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { AccountId, ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import { KeyStore } from "@effect-oidc/provider/keys/KeyStore"
import * as CoreProvider from "@effect-oidc/provider/Provider"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { Subjects } from "@effect-oidc/provider/account/Subjects"
import { Issuer, RedirectUri } from "@effect-oidc/provider/identifier/Uris"
import * as AuthorizationCodeGrant from "@effect-oidc/provider/authorization-code/AuthorizationCodeGrant"
import * as RefreshTokenGrant from "@effect-oidc/provider/refresh-token/RefreshTokenGrant"
import * as IntrospectionEndpoint from "@effect-oidc/provider/introspection/IntrospectionEndpoint"
import * as BackChannelLogout from "@effect-oidc/provider/back-channel-logout/BackChannelLogout"
import * as FrontChannelLogout from "@effect-oidc/provider/front-channel-logout/FrontChannelLogout"
import { EndSessionEndpoint } from "@effect-oidc/provider/logout/EndSessionEndpoint"
import { Logout } from "@effect-oidc/provider/logout/Logout"
import * as RevocationEndpoint from "@effect-oidc/provider/revocation/RevocationEndpoint"
import { BunCrypto } from "@effect/platform-bun"
import { Effect, Layer, Redacted } from "effect"
import * as Receiver from "./Receiver.ts"

export const issuer = Issuer.make("https://op.example")

export const callback = "https://app.example/callback"

export const registrationToken = "let-me-register"

export const signedOut = "https://app.example/signed-out"

export const secret = "the-web-client-secret"

export const otherSecret = "the-other-client-secret"

export const scopes = ["openid", "profile", "email", "address", "phone", "offline_access"].map(
  (name) => Scope.make(name),
)

export const account: Account = {
  id: AccountId.make("ada"),
  claims: {
    sub: "never-from-here",
    name: "Ada Lovelace",
    email: "ada@example.com",
    email_verified: true,
    nickname: "ada",
    department: "engines",
  },
}

export const secondAccount: Account = {
  id: AccountId.make("grace"),
  claims: { name: "Grace Hopper" },
}

export type ClientFields = (typeof Client)["~type.make.in"]

export const webClient = Effect.fnUntraced(function* (
  id: string,
  plain: string,
  changes: Partial<ClientFields> = {},
) {
  const secrets = yield* Secrets
  const hash = yield* secrets.hash(plain)

  return Client.make({
    id: ClientId.make(id),
    name: `The <${id}> app`,
    application: "Web",
    authentication: { _tag: "Confidential", method: "client_secret_basic", secrets: [hash] },
    redirectUris: [RedirectUri.make(callback), RedirectUri.make(`${callback}?kept=1`)],
    grantTypes: ["authorization_code", "refresh_token"],
    responseTypes: ["code"],
    scopes,
    consent: "Implicit",
    pkce: "Optional",
    idTokenAlgorithm: "RS256",
    metadata: {},
    ...changes,
  })
})

const nativeClient = Client.make({
  id: ClientId.make("native"),
  name: "The native app",
  application: "Native",
  authentication: { _tag: "Public" },
  redirectUris: [
    RedirectUri.make("http://127.0.0.1/callback"),
    RedirectUri.make("com.example.app:/callback"),
  ],
  grantTypes: ["authorization_code", "refresh_token"],
  responseTypes: ["code"],
  scopes,
  consent: "Implicit",
  pkce: "Required",
  idTokenAlgorithm: "EdDSA",
  metadata: {},
})

const clients = Effect.gen(function* () {
  const web = yield* webClient("web", secret, {
    metadata: {
      post_logout_redirect_uris: [signedOut, `${signedOut}?kept=1`],
      backchannel_logout_uri: "https://web.example/backchannel",
    },
  })
  const other = yield* webClient("other", otherSecret, {
    consent: "Required",
    metadata: {
      backchannel_logout_uri: "https://other.example/backchannel",
      frontchannel_logout_uri: "https://other.example/frontchannel?a=1",
    },
  })
  const posted = yield* Secrets.pipe(
    Effect.flatMap((secrets) => secrets.hash(secret)),
    Effect.flatMap((hash) =>
      webClient("posted", secret, {
        authentication: { _tag: "Confidential", method: "client_secret_post", secrets: [hash] },
        idTokenAlgorithm: "ES384",
      }),
    ),
  )
  const strict = yield* webClient("strict", secret, { pkce: "Required" })
  const unsigned = yield* webClient("unsigned", secret, {
    idTokenAlgorithm: "PS256",
    metadata: { authorization_signed_response_alg: "PS256" },
  })
  const limited = yield* webClient("limited", secret, {
    grantTypes: ["authorization_code"],
    responseTypes: [],
  })

  const careful = yield* webClient("careful", secret, { metadata: { default_max_age: 30 } })
  const online = yield* webClient("online", secret, { grantTypes: ["authorization_code"] })

  const muddled = yield* webClient("muddled", secret, {
    metadata: {
      post_logout_redirect_uris: 1,
      jwks: 1,
      logo_uri: 1,
      request_uris: 1,
      subject_type: 1,
    },
  })

  const inside = yield* webClient("inside", secret, {
    metadata: { request_uris: ["https://192.168.0.1/r"] },
  })
  const front = yield* webClient("front", secret, {
    authentication: { _tag: "Public" },
    pkce: "Required",
    grantTypes: ["authorization_code", "implicit"],
    responseTypes: ["code", "id_token", "id_token token", "code id_token token"],
  })

  return [
    careful,
    inside,
    front,
    muddled,
    web,
    other,
    posted,
    strict,
    unsigned,
    limited,
    online,
    nativeClient,
  ]
})

export type Options = Partial<Parameters<typeof ProviderConfig.layer>[0]> & {
  readonly algorithms?: Parameters<typeof KeyStore.layerGenerated>[0]
  readonly records?: Layer.Layer<Records>
  readonly accounts?: Layer.Layer<AccountProvider>
  readonly access?: RegistrationEndpoint.Access
  readonly requests?: RequestObject.Options
  readonly subjects?: typeof PairwiseSubjects | typeof Subjects.layerPublic
  readonly registry?: Layer.Layer<ClientRegistry, never, Records>
}

export const AllAccounts = AccountProvider.layerStatic([account, secondAccount])

const FixedClients = Layer.unwrap(Effect.map(clients, ClientRegistry.layerStatic)).pipe(
  Layer.provide(Secrets.layer),
  Layer.provide(BunCrypto.layer),
)

export const AllClients = Layer.unwrap(
  Effect.map(clients, ClientRegistry.layerStaticAndRecords),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const PairwiseSubjects = Pairwise.layer({ salt: Redacted.make("pepper") }).pipe(
  Layer.provide(Secrets.layer),
)

const bareOptions: Options = { registry: FixedClients, subjects: Subjects.layerPublic }

export const Foundation = ({
  accounts = AllAccounts,
  algorithms = ["RS256", "ES384", "EdDSA"],
  records = Records.layerMemory,
  registry = AllClients,
  subjects = PairwiseSubjects,
  ...config
}: Options = {}) =>
  Layer.mergeAll(
    registry,
    ProviderConfig.layer({ issuer, ...config }),
    accounts,
    KeyStore.layerGenerated(algorithms),
    subjects,
  ).pipe(Layer.provideMerge(records), Layer.provideMerge(BunCrypto.layer))

const SingleLogout = Layer.mergeAll(BackChannelLogout.layer, FrontChannelLogout.layer).pipe(
  Layer.provideMerge(EndSessionEndpoint.layer),
  Layer.provideMerge(Logout.layer),
)

const Dynamic = (access: RegistrationEndpoint.Access, requests?: RequestObject.Options) =>
  Layer.mergeAll(
    ClientAssertion.layer(),
    RequestObject.layer(requests),
    Pairwise.layerRegistration,
    Implicit.layer([...Implicit.implicit, ...Implicit.hybrid]),
    RegistrationEndpoint.layer({ access }),
  ).pipe(
    Layer.provideMerge(Registrations.layer({ pkce: "Optional" })),
    Layer.provide(ClientKeys.layer),
    Layer.provide(ClientDocuments.layer),
  )

const tokenAccess: RegistrationEndpoint.Access = {
  _tag: "Token",
  token: Redacted.make(registrationToken),
}

export const Features = (access: RegistrationEndpoint.Access, requests?: RequestObject.Options) =>
  Layer.mergeAll(
    AuthorizationCodeGrant.layer,
    RefreshTokenGrant.layer,
    RevocationEndpoint.layer,
    IntrospectionEndpoint.layer(),
    SingleLogout,
    Dynamic(access, requests),
  ).pipe(Layer.provideMerge(Receiver.layer))

export const layerBare = (options: Options = {}) =>
  Layer.mergeAll(AuthorizationCodeGrant.layer, RefreshTokenGrant.layer).pipe(
    Layer.provideMerge(CoreProvider.layer),
    Layer.provideMerge(Foundation({ ...bareOptions, ...options })),
  )

export const layer = (options: Options = {}) =>
  Features(options.access ?? tokenAccess, options.requests).pipe(
    Layer.provideMerge(CoreProvider.layer),
    Layer.provideMerge(Foundation(options)),
  )
