import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { Authentication, Client } from "@effect-oidc/provider/client/Client"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { ClientId, Scope } from "@effect-oidc/provider/identifier/Ids"
import { KeyStore } from "@effect-oidc/provider/keys/KeyStore"
import * as Provider from "@effect-oidc/provider/Provider"
import { ProviderConfig } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Records } from "@effect-oidc/provider/storage/Records"
import { Subjects } from "@effect-oidc/provider/account/Subjects"
import { Issuer } from "@effect-oidc/provider/identifier/Uris"
import { ClientCredentialsGrant } from "@effect-oidc/provider/client-credentials/ClientCredentialsGrant"
import * as HttpEndpoints from "@effect-oidc/provider/http/HttpEndpoints"
import { IntrospectionEndpoint } from "@effect-oidc/provider/introspection/IntrospectionEndpoint"
import { Certificates } from "@effect-oidc/provider/client-certificates/Certificates"
import { read } from "@effect-oidc/x509/Certificate"
import {
  ClientCertificates,
  type Options,
} from "@effect-oidc/provider/client-certificates/ClientCertificates"
import { Connector } from "@effect-oidc/provider/outgoing/Connector"
import { Outgoing } from "@effect-oidc/provider/outgoing/Outgoing"
import * as InteractionRoutes from "@effect-oidc/provider/pages/InteractionRoutes"
import { Pages } from "@effect-oidc/provider/pages/Pages"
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
  trust: Options["trust"],
  certificate: string,
): Pick<Client, "authentication" | "metadata"> => {
  const bound = { tls_client_certificate_bound_access_tokens: true }
  const der = certificate.replaceAll(/-----[A-Z ]+-----|\s/g, "")

  return trust === "AnyCertificate"
    ? {
        authentication: Authentication.cases.Confidential.make({
          method: "self_signed_tls_client_auth",
          secrets: [],
        }),
        metadata: { ...bound, jwks: { keys: [{ kty: "EC", x5c: [der] }] } },
      }
    : {
        authentication: Authentication.cases.Confidential.make({
          method: "tls_client_auth",
          secrets: [],
        }),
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
    ClientCertificates.layer({ trust }).pipe(
      Layer.provide([ClientDocuments.layer, Certificates.layer(read)]),
    ),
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
