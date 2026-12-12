import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Option, Schema } from "effect"
import { Digest } from "effect/crypto"
import { Base64, Base64Url } from "effect/encoding"
import { Authentication, type Client } from "../client/Client.ts"
import { AuthenticationMethods } from "../client/ClientAuthentication.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import { AccessToken } from "../identifier/Ids.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import * as Receiver from "../testing/Receiver.ts"
import {
  callWith,
  clientWith,
  grantWith,
  issuer,
  presentedWith,
  publicClient,
} from "../testing/Samples.ts"
import { ConfirmationKinds } from "../token/Confirmations.ts"
import { TokenChecks } from "../token/TokenEndpoint.ts"
import { TokenRules } from "../token/TokenRules.ts"
import { Certificates, type Certificate } from "./Certificates.ts"
import { ClientCertificates, type Options } from "./ClientCertificates.ts"

class Unreadable extends Schema.TaggedError<Unreadable, { readonly brand: unique symbol }>()(
  "Unreadable",
  {},
) {}

const bytesOf = (text: string): Uint8Array => new TextEncoder().encode(text)

const WORKER = Base64.encode(bytesOf("worker"))

const OTHER = Base64.encode(bytesOf("other"))

const worker: Certificate = {
  subject: "CN=worker one,O=Example\\, Inc,C=CA",
  alternativeNames: [
    { kind: "dns", value: "Worker.example" },
    { kind: "uri", value: "spiffe://example/worker" },
    { kind: "email", value: "worker@example.com" },
    { kind: "ip", value: "192.0.2.1" },
    { kind: "ip", value: "2001:db8::1" },
  ],
}

const read = (der: Uint8Array) => {
  const text = new TextDecoder().decode(der)
  if (text === "worker") return Effect.succeed(worker)

  return text === "other"
    ? Effect.succeed<Certificate>({ subject: "CN=other", alternativeNames: [] })
    : new Unreadable()
}

const live = (options: Options) =>
  ClientCertificates.layer(options).pipe(
    Layer.provide([ClientDocuments.layer, Certificates.layer(read)]),
    Layer.provideMerge(Receiver.layer),
    Layer.provideMerge(Foundation.layer()),
    Layer.provideMerge(BunCrypto.layer),
  )

const thumbprintOf = Effect.fnUntraced(function* (text: string) {
  const digest = yield* Digest.Digest
  const hash = yield* digest.digest(Digest.sha256, bytesOf(text))

  return Base64Url.encode(hash)
})

const proving = (method: string, metadata: Schema.JsonObject): Client =>
  clientWith({
    authentication: Authentication.cases.Confidential.make({ method, secrets: [] }),
    metadata,
  })

const claimed = Effect.fnUntraced(function* (
  method: string,
  presented: ReturnType<typeof presentedWith>,
) {
  const { claim } = yield* Installed.entry(AuthenticationMethods, method)

  return claim(presented)
})

const shown = (certificate: string, parameters: Readonly<Record<string, string>> = {}) =>
  presentedWith({ client_id: "web", ...parameters }, { proofs: { certificate } })

const proves = Effect.fnUntraced(function* (method: string, client: Client, certificate: string) {
  const claim = yield* claimed(method, shown(certificate))

  return yield* Option.getOrThrow(claim).verify(client)
})

const VERIFIED = "tls_client_auth"

const byName = (metadata: Schema.JsonObject, certificate = WORKER) =>
  proves(VERIFIED, proving(VERIFIED, metadata), certificate)

layer(live({ trust: "VerifiedByProxy" }))("a certificate the proxy verified", (it) => {
  it.effect.each([
    { tls_client_auth_subject_dn: "CN = worker one, O=Example\\, Inc, C=CA" },
    { tls_client_auth_san_dns: "worker.EXAMPLE" },
    { tls_client_auth_san_uri: "spiffe://example/worker" },
    { tls_client_auth_san_email: "worker@example.com" },
    { tls_client_auth_san_ip: "192.0.2.1" },
    { tls_client_auth_san_ip: "2001:DB8:0::1" },
  ])(
    "proves the app named by %o",
    Effect.fn(function* (metadata) {
      assert.isTrue(yield* byName({ ...metadata }))
      assert.isFalse(yield* byName({ ...metadata }, OTHER))
    }),
  )

  it.effect.each([
    {},
    { tls_client_auth_subject_dn: "CN=worker two,O=Example\\, Inc,C=CA" },
    { tls_client_auth_san_dns: "other.example" },
    { tls_client_auth_san_dns: "worker@example.com" },
    { tls_client_auth_san_uri: "SPIFFE://example/worker" },
    { tls_client_auth_san_email: "Worker@example.com" },
    { tls_client_auth_san_ip: "192.0.2.2" },
    { tls_client_auth_san_ip: "x y" },
    { tls_client_auth_san_dns: 1 },
    { tls_client_auth_san_dns: "worker.example", tls_client_auth_san_ip: "192.0.2.1" },
  ])(
    "does not prove the app named by %o",
    Effect.fn(function* (metadata) {
      assert.isFalse(yield* byName({ ...metadata }))
    }),
  )

  it.effect("is claimed for the app that is named, when nothing else proves one", () =>
    Effect.gen(function* () {
      const named = yield* claimed(VERIFIED, shown(WORKER))
      const none = yield* Effect.all([
        claimed(VERIFIED, presentedWith({ client_id: "web" })),
        claimed(VERIFIED, presentedWith({}, { proofs: { certificate: WORKER } })),
        claimed(VERIFIED, shown(WORKER, { client_secret: "s" })),
        claimed(VERIFIED, shown(WORKER, { client_assertion: "a" })),
        claimed(VERIFIED, { ...shown(WORKER), authorization: Option.some("Basic x") }),
      ])

      assert.deepStrictEqual(
        Option.map(named, ({ client }) => client),
        Option.some("web"),
      )
      none.map((claim) => assert.deepStrictEqual(claim, Option.none()))
    }),
  )

  it.effect("leaves an app that proves nothing as it is, and proves no other", () =>
    Effect.gen(function* () {
      const metadata = { tls_client_auth_san_dns: "worker.example" }

      assert.isTrue(yield* proves(VERIFIED, publicClient(), "nonsense"))
      assert.isFalse(yield* proves(VERIFIED, proving("client_secret_basic", metadata), WORKER))
    }),
  )

  it.effect.each(["", "!", Base64.encode(bytesOf("nonsense"))])(
    "that is %o proves nothing",
    Effect.fn(function* (certificate) {
      assert.isFalse(yield* byName({ tls_client_auth_san_dns: "worker.example" }, certificate))
    }),
  )

  it.effect("is the only kind, and is announced", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* Installed.names(AuthenticationMethods), [VERIFIED])
      assert.deepStrictEqual(yield* Installed.announced("mtls"), {
        tls_client_certificate_bound_access_tokens: true,
      })
    }),
  )
})

const SELF = "self_signed_tls_client_auth"

const bySelf = (metadata: Schema.JsonObject, certificate = WORKER) =>
  proves(SELF, proving(SELF, metadata), certificate)

const keysAt = "https://app.example/keys"

const aliases = { token_endpoint: "https://mtls.op.example/token" }

layer(live({ trust: "AnyCertificate", aliases }))("any certificate", (it) => {
  it.effect("proves the app that registered it, itself or its thumbprint", () =>
    Effect.gen(function* () {
      const thumbprint = yield* thumbprintOf("worker")
      const whole = { jwks: { keys: [{ kty: "EC" }, { x5c: [WORKER, OTHER] }] } }
      const short = { jwks: { keys: [{ "x5t#S256": thumbprint }] } }
      const answers = yield* Effect.all([
        bySelf(whole),
        bySelf(short),
        bySelf(whole, OTHER),
        bySelf(short, OTHER),
      ])

      assert.deepStrictEqual(answers, [true, true, false, false])
    }),
  )

  it.effect("proves the app that publishes it, and no other", () =>
    Effect.gen(function* () {
      yield* Receiver.publish(keysAt, JSON.stringify({ keys: [{ x5c: [WORKER] }] }))
      yield* Receiver.publish(`${keysAt}/odd`, "nonsense")
      const answers = yield* Effect.all([
        bySelf({ jwks_uri: keysAt }),
        bySelf({ jwks_uri: keysAt }, OTHER),
        bySelf({ jwks_uri: `${keysAt}/odd` }),
        bySelf({ jwks_uri: "https://192.168.0.1/keys" }),
        bySelf({}),
        bySelf({ jwks: 1 }),
      ])

      assert.deepStrictEqual(answers, [true, false, false, false, false, false])
    }),
  )

  it.effect("is never taken by its names, which nobody checked", () =>
    Effect.gen(function* () {
      assert.isFalse(yield* bySelf({ tls_client_auth_san_dns: "worker.example" }))
      assert.deepStrictEqual(yield* Installed.names(AuthenticationMethods), [SELF])
      assert.deepStrictEqual(yield* Installed.announced("mtls"), {
        tls_client_certificate_bound_access_tokens: true,
        mtls_endpoint_aliases: aliases,
      })
    }),
  )
})

layer(live({ trust: "AnyCertificate" }))("a token", (it) => {
  const binding = clientWith({ metadata: { tls_client_certificate_bound_access_tokens: true } })

  const ruled = Effect.fnUntraced(function* (
    client: Client,
    proofs: Readonly<Record<string, string>>,
  ) {
    const rule = yield* Installed.entry(TokenRules, "mtls")
    const check = yield* Installed.entry(TokenChecks, "mtls")
    const presented = presentedWith({}, { proofs })
    yield* check({ client, presented })

    return yield* rule({ client, grant: grantWith(), scopes: [], presented })
  })

  it.effect("is bound to the certificate of an app that asks for that, and of no other", () =>
    Effect.gen(function* () {
      const thumbprint = yield* thumbprintOf("worker")
      const bound = yield* ruled(binding, { certificate: WORKER })
      const free = yield* ruled(clientWith(), { certificate: WORKER })
      const refusals = yield* Effect.forEach(
        [{}, { certificate: "" }, { certificate: Base64.encode(bytesOf("nonsense")) }],
        (proofs) => Effect.flip(ruled(binding, proofs)),
      )

      assert.deepStrictEqual(bound, { bound: { "x5t#S256": thumbprint } })
      assert.deepStrictEqual(free, {})
      refusals.map((error) => {
        assert.strictEqual(error._tag, "InvalidRequest")
        assert.include(error, { description: "a client certificate is required" })
      })
    }),
  )

  it.effect("is confirmed by the same certificate, as a bearer token", () =>
    Effect.gen(function* () {
      const { confirms, scheme } = yield* Installed.entry(ConfirmationKinds, "x5t#S256")
      const thumbprint = yield* thumbprintOf("worker")
      const confirmed = (proofs: Readonly<Record<string, string>>) =>
        confirms(thumbprint, {
          call: callWith({}, { proofs }),
          scheme: "Bearer",
          token: AccessToken.make("a".repeat(43)),
          url: issuer,
        })

      assert.strictEqual(scheme, "Bearer")
      assert.deepStrictEqual(
        yield* Effect.all([
          confirmed({ certificate: WORKER }),
          confirmed({ certificate: OTHER }),
          confirmed({}),
        ]),
        [true, false, false],
      )
    }),
  )
})
