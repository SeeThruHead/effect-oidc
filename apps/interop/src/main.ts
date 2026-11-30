import { ClientDocuments } from "@effect-oidc/client-documents/ClientDocuments"
import { AccountProvider } from "@effect-oidc/core/AccountProvider"
import { Client } from "@effect-oidc/core/Client"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { ClientId, Scope } from "@effect-oidc/core/Ids"
import { KeyStore } from "@effect-oidc/core/KeyStore"
import * as Provider from "@effect-oidc/core/Provider"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Records } from "@effect-oidc/core/Records"
import { Subjects } from "@effect-oidc/core/Subjects"
import { Issuer } from "@effect-oidc/core/Uris"
import * as ClientCredentialsGrant from "@effect-oidc/grant-client-credentials/ClientCredentialsGrant"
import * as HttpEndpoints from "@effect-oidc/http/HttpEndpoints"
import * as IntrospectionEndpoint from "@effect-oidc/introspection/IntrospectionEndpoint"
import * as Mtls from "@effect-oidc/mtls/Mtls"
import { Connector } from "@effect-oidc/outgoing/Connector"
import { Outgoing } from "@effect-oidc/outgoing/Outgoing"
import * as InteractionRoutes from "@effect-oidc/ui-default/InteractionRoutes"
import { Pages } from "@effect-oidc/ui-default/Pages"
import { BunCrypto, BunDns, BunHttpServer, BunRuntime, BunServices } from "@effect/platform-bun"
import { Config, Effect, FileSystem, Layer } from "effect"
import { FetchHttpClient, HttpRouter } from "effect/http"

const HEADER = "x-forwarded-tls-client-cert"

const settings = Config.all({
  certificate: Config.String("WORKER_CERTIFICATE"),
  port: Config.Int("PORT"),
  trust: Config.Literals(["AnyCertificate", "VerifiedByProxy"], "TRUST"),
})

const workerWith = (
  trust: Mtls.Options["trust"],
  certificate: string,
): Pick<Client, "authentication" | "metadata"> => {
  const bound = { tls_client_certificate_bound_access_tokens: true }
  const der = certificate.replaceAll(/-----[A-Z ]+-----|\s/g, "")

  return trust === "AnyCertificate"
    ? {
        authentication: {
          _tag: "Confidential",
          method: "self_signed_tls_client_auth",
          secrets: [],
        },
        metadata: { ...bound, jwks: { keys: [{ kty: "EC", x5c: [der] }] } },
      }
    : {
        authentication: { _tag: "Confidential", method: "tls_client_auth", secrets: [] },
        metadata: { ...bound, tls_client_auth_san_dns: "worker.example" },
      }
}

const server = Effect.gen(function* () {
  const { certificate, port, trust } = yield* settings
  const files = yield* FileSystem.FileSystem
  const text = yield* files.readFileString(certificate)
  const worker = Client.make({
    id: ClientId.make("worker"),
    name: "A worker",
    application: "Web",
    redirectUris: [],
    grantTypes: ["client_credentials"],
    responseTypes: [],
    scopes: [Scope.make("jobs")],
    consent: "Implicit",
    pkce: "Required",
    idTokenAlgorithm: "ES256",
    ...workerWith(trust, text),
  })

  const Foundation = Layer.mergeAll(
    ClientRegistry.layerStatic([worker]),
    AccountProvider.layerStatic([]),
    ProviderConfig.layer({ issuer: Issuer.make("https://op.test"), scopes: { jobs: [] } }),
    KeyStore.layerGenerated(["ES256"]),
    Records.layerMemory,
    Subjects.layerPublic,
  ).pipe(Layer.provideMerge(BunCrypto.layer))

  const Features = Layer.mergeAll(
    ClientCredentialsGrant.layer,
    IntrospectionEndpoint.layer(),
    Mtls.layer({ trust }).pipe(Layer.provide(ClientDocuments.layer)),
  ).pipe(
    Layer.provide(Outgoing.layer()),
    Layer.provide(Connector.layerBun),
    Layer.provide(FetchHttpClient.layer),
    Layer.provide(BunDns.layer),
  )

  const Routes = HttpEndpoints.layer.pipe(
    Layer.provide(
      InteractionRoutes.layerOptions({ stateCookie: false, certificateHeader: HEADER }),
    ),
    Layer.provide(Pages.layer),
    Layer.provide(
      Features.pipe(Layer.provideMerge(Provider.layer), Layer.provideMerge(Foundation)),
    ),
  )

  return HttpRouter.serve(Routes).pipe(
    Layer.provide(BunHttpServer.layer({ port, hostname: "0.0.0.0" })),
  )
})

BunRuntime.runMain(Layer.launch(Layer.unwrap(server).pipe(Layer.provide(BunServices.layer))))
