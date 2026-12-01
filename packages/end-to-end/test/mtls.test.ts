import * as Ber from "@effect-oidc/ber/Ber"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Scope } from "@effect-oidc/provider/identifier/Ids"
import { standardScopes } from "@effect-oidc/provider/configuration/ProviderConfig"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as ClientCredentialsGrant from "@effect-oidc/provider/client-credentials/ClientCredentialsGrant"
import * as Certificate from "@effect-oidc/provider/client-certificates/Certificate"
import * as Mtls from "@effect-oidc/provider/client-certificates/Mtls"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it as plain, layer } from "@effect/vitest"
import { Effect, Layer, Option, Schema } from "effect"
import { Site, visitor, type Visitor } from "../support/Browser.ts"
import * as Certificates from "../support/Certificates.ts"
import { basic, bearer, codeIn, exchange, signIn, tokensIn } from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"
import { publish } from "../support/Receiver.ts"

const { secret, webClient } = Provider

const HEADER = "x-client-cert"

const machine = (method: string, metadata: Schema.JsonObject): Partial<Provider.ClientFields> => ({
  authentication: { _tag: "Confidential", method, secrets: [] },
  grantTypes: ["client_credentials"],
  scopes: [Scope.make("jobs")],
  metadata,
})

const named = {
  dn: { tls_client_auth_subject_dn: "CN=worker one, O=Example\\, Inc, C=CA" },
  dns: { tls_client_auth_san_dns: "worker.example" },
  uri: { tls_client_auth_san_uri: "spiffe://example/worker" },
  email: { tls_client_auth_san_email: "worker@example.com" },
  ip: { tls_client_auth_san_ip: "192.0.2.1" },
  ip6: { tls_client_auth_san_ip: "2001:DB8:0::1" },
}

const strangers = {
  "other-dn": { tls_client_auth_subject_dn: "CN=worker two,O=Example\\, Inc,C=CA" },
  "other-dns": { tls_client_auth_san_dns: "other.example" },
  "other-ip": { tls_client_auth_san_ip: "192.0.2.2" },
  nothing: {},
  two: { ...named.dn, ...named.dns },
  muddled: { tls_client_auth_san_dns: 1 },
}

const keysAt = "https://app.example/keys"

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    const verified = yield* Effect.forEach(
      Object.entries({ ...named, ...strangers }),
      ([id, metadata]) => webClient(id, secret, machine("tls_client_auth", metadata)),
    )
    const selfSigned = yield* Effect.forEach(
      Object.entries({
        "by-certificate": { jwks: { keys: [{ kty: "EC", x5c: [Certificates.worker] }] } },
        "by-thumbprint": {
          jwks: { keys: [{ kty: "EC", "x5t#S256": Certificates.workerThumbprint }] },
        },
        "by-address": { jwks_uri: keysAt },
        "by-nothing": {},
        "by-muddle": { jwks: 1 },
        "by-other": { jwks: { keys: [{ kty: "EC", x5c: [Certificates.odd] }] } },
        "by-missing": { jwks_uri: "https://app.example/missing" },
      }),
      ([id, metadata]) => webClient(id, secret, machine("self_signed_tls_client_auth", metadata)),
    )

    return ClientRegistry.layerStatic([
      ...verified,
      ...selfSigned,
      yield* webClient("web", secret),
      yield* webClient("bound", secret, {
        metadata: { tls_client_certificate_bound_access_tokens: true },
      }),
      yield* webClient("front", secret, {
        authentication: { _tag: "Public" },
        pkce: "Required",
        grantTypes: ["implicit"],
        responseTypes: ["id_token token"],
        metadata: { tls_client_certificate_bound_access_tokens: true },
      }),
      yield* webClient("public", secret, { authentication: { _tag: "Public" }, pkce: "Required" }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const siteWith = (options: Mtls.Options, certificateHeader?: string) =>
  Site.layerWith({
    stateCookie: false,
    ...(certificateHeader === undefined ? {} : { certificateHeader }),
  }).pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        Mtls.layer(options).pipe(Layer.provide(ClientDocuments.layer)),
        ClientCredentialsGrant.layer,
      ).pipe(
        Layer.provideMerge(
          Provider.layer({ registry: Clients, scopes: { ...standardScopes, jobs: [] } }),
        ),
      ),
    ),
  )

const ask = (by: Visitor, client_id: string, certificate: string) =>
  by.post("/token", { grant_type: "client_credentials", client_id }, { [HEADER]: certificate })

const refused = { error: "invalid_client" }

const verifying = { trust: "VerifiedByProxy" } as const

layer(siteWith(verifying, HEADER))("a certificate the proxy verified", (it) => {
  it.effect.each(Object.keys(named))(
    "proves an app named by %s",
    Effect.fn(function* (client) {
      const worker = yield* visitor
      const reply = yield* ask(worker, client, Certificates.worker)
      const stranger = yield* ask(worker, client, Certificates.odd)

      assert.strictEqual(reply.status, 200)
      assert.include(stranger.json, refused)
    }),
  )

  it.effect.each(Object.keys(strangers))(
    "does not prove the app %s",
    Effect.fn(function* (client) {
      const worker = yield* visitor
      const reply = yield* ask(worker, client, Certificates.worker)

      assert.include(reply.json, refused)
    }),
  )

  it.effect.each([
    ["base64", Certificates.worker],
    ["RFC 9440", `:${Certificates.worker}:`],
    ["PEM, escaped", encodeURIComponent(Certificates.pem(Certificates.worker))],
    ["a chain", `${Certificates.worker},${Certificates.odd}`],
  ] as const)(
    "is read as %s",
    Effect.fn(function* ([, header]) {
      const worker = yield* visitor
      const reply = yield* ask(worker, "dns", header)

      assert.strictEqual(reply.status, 200)
    }),
  )

  it.effect.each(["", "%", "!", "AAAA", "MAA=", "MAIwAA=="])(
    "that is %o is no certificate",
    Effect.fn(function* (header) {
      const worker = yield* visitor
      const reply = yield* ask(worker, "dns", header)

      assert.include(reply.json, refused)
    }),
  )

  it.effect("does not prove an app that signs in another way, and leaves it be", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const certificate = { [HEADER]: Certificates.worker }
      const bySecret = yield* signIn(ada)
      const answered = yield* exchange(
        ada,
        codeIn(bySecret),
        { client_id: "web" },
        { ...basic("web", secret), ...certificate },
      )
      const posted = yield* ada.post(
        "/token",
        { grant_type: "magic", client_id: "web", client_secret: secret },
        certificate,
      )
      const alone = yield* ask(ada, "web", Certificates.worker)
      const unsigned = yield* ada.post(
        "/token",
        { grant_type: "magic", client_id: "public" },
        certificate,
      )
      const nameless = yield* ada.post("/token", { grant_type: "magic" }, certificate)

      assert.strictEqual(answered.status, 200)
      assert.include(posted.json, refused)
      assert.include(alone.json, refused)
      assert.include(unsigned.json, { error: "unsupported_grant_type" })
      assert.include(nameless.json, refused)
    }),
  )

  it.effect("does not prove an app that shows its certificate itself", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const reply = yield* ask(worker, "by-certificate", Certificates.worker)

      assert.include(reply.json, refused)
    }),
  )

  describe("binds a token", () => {
    it.effect("of an app that asks for it", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const credentials = basic("bound", secret)
        const withCertificate = { ...credentials, [HEADER]: Certificates.worker }
        const reply = yield* signIn(ada, { client_id: "bound" })
        const none = yield* exchange(ada, codeIn(reply), {}, credentials)
        const empty = yield* exchange(ada, codeIn(reply), {}, { ...credentials, [HEADER]: "" })
        const muddled = yield* exchange(ada, codeIn(reply), {}, { ...credentials, [HEADER]: "x" })
        const guessed = yield* exchange(ada, "no such code", {}, credentials)
        const answered = yield* exchange(ada, codeIn(reply), {}, withCertificate)
        const { access_token } = yield* tokensIn(answered.json)
        const token = bearer(access_token)
        const info = yield* ada.get("/userinfo", { ...token, [HEADER]: Certificates.worker })
        const bare = yield* ada.get("/userinfo", token)
        const stolen = yield* ada.get("/userinfo", { ...token, [HEADER]: Certificates.odd })
        const described = yield* ada.post("/introspect", { token: access_token }, credentials)

        const refusals = [none, empty, muddled, guessed].map(({ json }) => json)

        assert.deepStrictEqual(
          refusals,
          refusals.map(() => ({
            error: "invalid_request",
            error_description: "a client certificate is required",
          })),
        )
        assert.include(info.json, { sub: "ada" })
        assert.strictEqual(bare.status, 401)
        assert.strictEqual(stolen.status, 401)
        assert.deepInclude(described.json, {
          token_type: "Bearer",
          cnf: { "x5t#S256": Certificates.workerThumbprint },
        })
      }),
    )

    it.effect("and gives none that asks for it in the front channel", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada, {
          client_id: "front",
          response_type: "id_token token",
          nonce: "n",
        })

        assert.include(reply.location.hash, "error=invalid_request")
      }),
    )

    it.effect("of no other app", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* signIn(ada)
        const answered = yield* exchange(
          ada,
          codeIn(reply),
          {},
          { ...basic("web", secret), [HEADER]: Certificates.worker },
        )
        const { access_token } = yield* tokensIn(answered.json)
        const info = yield* ada.get("/userinfo", bearer(access_token))

        assert.strictEqual(info.status, 200)
      }),
    )
  })

  it.effect("is announced", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { json } = yield* ada.get("/.well-known/openid-configuration")

      assert.deepInclude(json, { tls_client_certificate_bound_access_tokens: true })
      assert.notProperty(json, "mtls_endpoint_aliases")
    }),
  )
})

const aliases = { token_endpoint: "https://mtls.op.example/token" }

layer(siteWith({ trust: "AnyCertificate", aliases }, HEADER))("any certificate", (it) => {
  it.effect.each(["by-certificate", "by-thumbprint"])(
    "proves the app that registered it, %s",
    Effect.fn(function* (client) {
      const worker = yield* visitor
      const reply = yield* ask(worker, client, Certificates.worker)
      const stranger = yield* ask(worker, client, Certificates.odd)

      assert.strictEqual(reply.status, 200)
      assert.include(stranger.json, refused)
    }),
  )

  it.effect("proves the app that publishes it", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      yield* publish(keysAt, JSON.stringify({ keys: [{ x5c: [Certificates.worker] }] }))
      const reply = yield* ask(worker, "by-address", Certificates.worker)

      assert.strictEqual(reply.status, 200)
    }),
  )

  it.effect.each(["by-nothing", "by-muddle", "by-other", "by-missing"])(
    "does not prove the app %s",
    Effect.fn(function* (client) {
      const worker = yield* visitor
      const reply = yield* ask(worker, client, Certificates.worker)

      assert.include(reply.json, refused)
    }),
  )

  it.effect("is never taken by its names, which nobody checked", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const reply = yield* ask(worker, "dns", Certificates.worker)
      const { json } = yield* worker.get("/.well-known/openid-configuration")

      assert.include(reply.json, refused)
      assert.deepInclude(json, { mtls_endpoint_aliases: aliases })
    }),
  )
})

layer(siteWith(verifying))("a certificate header nobody named", (it) => {
  it.effect("is not believed", () =>
    Effect.gen(function* () {
      const worker = yield* visitor
      const reply = yield* ask(worker, "dns", Certificates.worker)

      assert.include(reply.json, refused)
    }),
  )
})

const readFrom = Effect.fnUntraced(function* (text: string) {
  const bytes = yield* Effect.fromOption(Certificate.bytesIn(text))

  return yield* Certificate.read(bytes)
})

const attribute = (oid: ReadonlyArray<number>, value: string): Uint8Array =>
  Ber.sequence(Ber.octets(Uint8Array.from(oid), 0x06), Ber.text(value, 0x0c))

const set = (...parts: ReadonlyArray<Uint8Array>): Uint8Array => Ber.element(Ber.tags.set, ...parts)

const signedBy = (subject: Uint8Array): Uint8Array =>
  Ber.sequence(
    Ber.sequence(
      Ber.integer(1),
      Ber.sequence(),
      Ber.sequence(),
      Ber.sequence(),
      subject,
      Ber.element(
        0xa3,
        Ber.sequence(
          Ber.sequence(Ber.octets(Uint8Array.from([0x55]), 0x06)),
          Ber.sequence(
            Ber.octets(Uint8Array.from([0x55, 0x1d, 0x11]), 0x06),
            Ber.octets(Ber.sequence(Ber.text("other", 0x88), Ber.text("a.example", 0x82))),
          ),
        ),
      ),
    ),
  )

describe("a certificate", () => {
  plain.effect("is read as OpenSSL reads it", () =>
    Effect.gen(function* () {
      const worker = yield* readFrom(Certificates.worker)
      const odd = yield* readFrom(Certificates.odd)

      assert.deepStrictEqual(worker, {
        der: Certificates.worker,
        thumbprint: Certificates.workerThumbprint,
        subject: "CN=worker one,O=Example\\, Inc,C=CA",
        alternativeNames: [
          { kind: "dns", value: "Worker.example" },
          { kind: "uri", value: "spiffe://example/worker" },
          { kind: "email", value: "worker@example.com" },
          { kind: "ip", value: "192.0.2.1" },
          { kind: "ip", value: "[2001:db8::1]" },
        ],
      })
      assert.strictEqual(odd.subject, "CN=\\ #odd")
      assert.deepStrictEqual(odd.alternativeNames, [])
    }).pipe(Effect.provide(BunCrypto.layer)),
  )

  plain.effect("of an old version, with odd names, is read too", () =>
    Effect.gen(function* () {
      const der = signedBy(
        Ber.sequence(
          set(attribute([0x55, 0x04, 0x03], "a+b "), attribute([0x2a], "x")),
          set(attribute([0x55, 0x04, 0x06], "CA")),
        ),
      )
      const read = yield* Certificate.read(der)

      assert.strictEqual(read.subject, "C=CA,CN=a\\+b\\ +2a=x")
      assert.deepStrictEqual(read.alternativeNames, [{ kind: "dns", value: "a.example" }])
    }).pipe(Effect.provide(BunCrypto.layer)),
  )

  plain("keeps escaped marks apart from the ones that divide", () => {
    assert.strictEqual(Certificate.spaceless("CN = a\\, b , O=c"), "CN=a\\, b,O=c")
  })

  plain("with an address nobody can read has only itself", () => {
    assert.isFalse(Certificate.sameAddress("x y", "192.0.2.1"))
    assert.isTrue(Option.isNone(Certificate.bytesIn("")))
  })
})
