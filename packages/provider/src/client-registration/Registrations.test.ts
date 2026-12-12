import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import { TestClock } from "effect/testing"
import { ResponseTypes, type ResponseType } from "../authorization/ResponseType.ts"
import { Authentication, Client } from "../client/Client.ts"
import { AuthenticationMethods, ClientAuthentication } from "../client/ClientAuthentication.ts"
import { ClientDocuments } from "../client-documents/ClientDocuments.ts"
import { Endpoints, Reply, type Call } from "../endpoint/Endpoint.ts"
import { InvalidClientMetadata, InvalidGrant } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import { ClientId } from "../identifier/Ids.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import * as Receiver from "../testing/Receiver.ts"
import { callWith, callback, issuer, scopesNamed } from "../testing/Samples.ts"
import { GrantTypes } from "../token/TokenEndpoint.ts"
import { Access, RegistrationEndpoint } from "./RegistrationEndpoint.ts"
import { RegistrationChecks, Registrations } from "./Registrations.ts"

const response: ResponseType = {
  defaultMode: "query",
  carriesTokens: false,
  needsNonce: false,
  issuesCode: true,
  respond: () => Effect.succeed({}),
}

const refusing = () => new InvalidGrant({ description: "never" })

const Extra = Layer.effectDiscard(
  Features.add([
    GrantTypes.entry("authorization_code", refusing),
    GrantTypes.entry("refresh_token", refusing),
    ResponseTypes.entry("code", response),
    ResponseTypes.entry("id_token token", response),
    AuthenticationMethods.entry("private_key_jwt", { claim: () => Option.none() }),
    RegistrationChecks.entry("polite", ({ known, redirectUris }) =>
      known.client_name === "Rude" && redirectUris.length === 1
        ? new InvalidClientMetadata({ description: "be polite" })
        : Effect.void,
    ),
  ]),
)

const live = (access: Access, pkce: "Optional" | "Required" = "Optional") =>
  RegistrationEndpoint.layer({ access }).pipe(
    Layer.provideMerge(Registrations.layer({ pkce })),
    Layer.provide(ClientDocuments.layer),
    Layer.provide(ClientAuthentication.layer),
    Layer.provideMerge(Extra),
    Layer.provideMerge(Receiver.layer),
    Layer.provideMerge(Foundation.layer({ algorithms: ["ES256", "EdDSA"] })),
    Layer.provide(BunCrypto.layer),
  )

const open = Access.Open()

const Registered = Schema.Struct({
  client_id: Schema.String,
  client_id_issued_at: Schema.Int,
  client_secret: Schema.optionalKey(Schema.String),
  client_secret_expires_at: Schema.optionalKey(Schema.Int),
  registration_access_token: Schema.String,
  registration_client_uri: Schema.String,
})

const decodeRegistered = Schema.decodeUnknownEffect(Registered)

const fine = { redirect_uris: [callback] }

const sent = (body: Schema.Json | undefined, changes: Partial<Call> = {}) =>
  Installed.replyOf(
    "registration",
    callWith({}, { ...(body === undefined ? {} : { body }), ...changes }),
  )

const registered = Effect.fnUntraced(function* (metadata: Schema.JsonObject = fine) {
  const reply = yield* sent(metadata)
  const body = Reply.guards.Created(reply) ? reply.body : reply

  return { body, ...(yield* decodeRegistered(body)) }
})

const clientOf = Effect.fnUntraced(function* (id: string) {
  const table = yield* Table.make("clients", Client)

  return Option.getOrThrow(yield* table.find(id))
})

const madeOf = Effect.fnUntraced(function* (changes: Schema.JsonObject) {
  const { client_id } = yield* registered(
    Object.fromEntries([...Object.entries(fine), ...Object.entries(changes)]),
  )

  return yield* clientOf(client_id)
})

layer(live(open))("an app that registers itself", (it) => {
  it.effect("is told who it is and how to prove it, and is known from then on", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const { body: _, ...told } = yield* registered()
      const client = yield* clientOf(told.client_id)
      const secret = yield* secrets.hash(told.client_secret ?? "")

      assert.deepInclude(told, {
        client_id_issued_at: 0,
        client_secret_expires_at: 0,
        registration_client_uri: `${issuer}/register/client?client_id=${told.client_id}`,
      })
      assert.deepStrictEqual(client, {
        id: ClientId.make(told.client_id),
        name: "app.example",
        application: "Web",
        authentication: Authentication.cases.Confidential.make({
          method: "client_secret_basic",
          secrets: [secret],
        }),
        redirectUris: [callback],
        grantTypes: ["authorization_code"],
        responseTypes: ["code"],
        scopes: scopesNamed("openid profile email address phone offline_access"),
        consent: "Required",
        pkce: "Optional",
        idTokenAlgorithm: "RS256",
        metadata: fine,
      })
    }),
  )

  it.effect("is told when that was, in seconds", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(5_900)
      const { client_id_issued_at } = yield* registered()
      yield* TestClock.setTime(0)

      assert.strictEqual(client_id_issued_at, 5)
    }),
  )

  it.effect("is as it says it is", () =>
    Effect.gen(function* () {
      const client = yield* madeOf({
        client_name: "Jobs",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code", "token id_token"],
        scope: "email openid unknown",
        id_token_signed_response_alg: "EdDSA",
        token_endpoint_auth_method: "client_secret_post",
        extra: "kept",
      })

      assert.deepInclude(client, {
        name: "Jobs",
        grantTypes: ["authorization_code", "refresh_token"],
        responseTypes: ["code", "token id_token"],
        scopes: scopesNamed("openid email"),
        idTokenAlgorithm: "EdDSA",
      })
      assert.deepInclude(client.metadata, { extra: "kept" })
      assert.strictEqual(
        Authentication.guards.Confidential(client.authentication)
          ? client.authentication.method
          : "",
        "client_secret_post",
      )
    }),
  )

  it.effect(
    "has no secret when it does not use one, and needs a challenge when it has no proof",
    () =>
      Effect.gen(function* () {
        const jwks = { keys: [] }
        const signing = yield* registered({
          ...fine,
          token_endpoint_auth_method: "private_key_jwt",
          jwks,
        })
        const none = yield* registered({ ...fine, token_endpoint_auth_method: "none" })
        const signed = yield* clientOf(signing.client_id)
        const bare = yield* clientOf(none.client_id)

        assert.notProperty(signing, "client_secret")
        assert.notProperty(none, "client_secret")
        assert.deepStrictEqual(
          signed.authentication,
          Authentication.cases.Confidential.make({
            method: "private_key_jwt",
            secrets: [],
          }),
        )
        assert.deepStrictEqual([bare.authentication._tag, bare.pkce], ["Public", "Required"])
        assert.strictEqual(signed.pkce, "Optional")
      }),
  )

  it.effect("on a device needs a challenge, and may be called by its id", () =>
    Effect.gen(function* () {
      const client = yield* madeOf({
        application_type: "native",
        redirect_uris: ["com.example.app:/cb"],
      })

      assert.deepInclude(client, { application: "Native", pkce: "Required" })
      assert.strictEqual(client.name, client.id)
    }),
  )

  describe("is refused", () => {
    it.effect.each([
      ["with no address", {}, "invalid_redirect_uri"],
      ["with an address that is none", { redirect_uris: ["nowhere"] }, "invalid_redirect_uri"],
      ["with a list of nothing it knows", { redirect_uris: [1] }, "invalid_client_metadata"],
      ["that is no object", ["x"], "invalid_client_metadata"],
      [
        "with a method nobody has",
        { ...fine, token_endpoint_auth_method: "magic" },
        "invalid_client_metadata",
      ],
      ["with a grant nobody has", { ...fine, grant_types: ["magic"] }, "invalid_client_metadata"],
      [
        "with a response nobody has",
        { ...fine, response_types: ["magic"] },
        "invalid_client_metadata",
      ],
      [
        "with an algorithm nobody has",
        { ...fine, id_token_signed_response_alg: "RS512" },
        "invalid_client_metadata",
      ],
      [
        "with user info in one",
        { ...fine, userinfo_signed_response_alg: "RS512" },
        "invalid_client_metadata",
      ],
      [
        "with answers in one",
        { ...fine, authorization_signed_response_alg: "RS512" },
        "invalid_client_metadata",
      ],
      [
        "with two sets of keys",
        { ...fine, jwks: { keys: [] }, jwks_uri: "https://a.example" },
        "invalid_client_metadata",
      ],
      [
        "with no keys to prove itself",
        { ...fine, token_endpoint_auth_method: "private_key_jwt" },
        "invalid_client_metadata",
      ],
      ["with an age that is no age", { ...fine, default_max_age: -1 }, "invalid_client_metadata"],
      ["by a check", { ...fine, client_name: "Rude" }, "invalid_client_metadata"],
      ["with no name", { ...fine, client_name: "" }, "invalid_client_metadata"],
    ] as const)(
      "%s",
      Effect.fn(function* ([, metadata, code]) {
        const reply = yield* sent(Result.getOrThrow(decodeJson(metadata)))

        assert.strictEqual(reply._tag, "Failed")
        assert.deepInclude(reply, { code })
      }),
    )

    it.effect.each([
      "backchannel_client_notification_endpoint",
      "backchannel_logout_uri",
      "jwks_uri",
      "request_uris",
      "sector_identifier_uri",
    ])(
      "with %s that leads inside, or nowhere",
      Effect.fn(function* (name) {
        const inside = "https://192.168.0.1/x"
        const replies = yield* Effect.forEach([inside, [inside], "nowhere", 1], (value) =>
          sent(Object.fromEntries([...Object.entries(fine), [name, value]])),
        )
        const isGood = yield* sent(
          Object.fromEntries([...Object.entries(fine), [name, "https://app.example/x"]]),
        )

        replies.map((reply) => assert.deepInclude(reply, { code: "invalid_client_metadata" }))
        assert.strictEqual(isGood._tag, "Created")
      }),
    )

    it.effect("without any metadata", () =>
      Effect.gen(function* () {
        assert.deepInclude(yield* sent(undefined), { code: "invalid_request", scheme: "Bearer" })
      }),
    )

    it.effect("in words that are safe to repeat", () =>
      Effect.gen(function* () {
        const reply = yield* sent({ ...fine, client_name: ['"\\é'.repeat(200)] })
        const description = Reply.guards.Failed(reply) ? reply.description : ""

        assert.notMatch(description, / {4}/)
        assert.match(description, /^[\x20-\x21\x23-\x5b\x5d-\x7e]{1,300}$/)
      }),
    )

    it.effect("while the records are down", () =>
      Effect.gen(function* () {
        const replies = yield* Effect.all([
          Failing.during("insert clients", sent(fine)),
          Failing.during("insert registrations", sent(fine)),
        ])

        replies.map((reply) => assert.deepInclude(reply, { code: "server_error" }))
      }),
    )
  })

  it.effect("finds where to do so in the discovery document", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoints, "registration")
      const management = yield* Installed.entry(Endpoints, "registration_management")

      assert.deepInclude(endpoint, { path: "/register", methods: ["POST"] })
      assert.deepInclude(management, {
        path: "/register/client",
        methods: ["GET", "PUT", "DELETE"],
      })
      assert.deepStrictEqual(yield* Installed.announced("registration"), {
        registration_endpoint: `${issuer}/register`,
      })
    }),
  )
})

const decodeJson = Schema.decodeUnknownResult(Schema.Json)

const managed = (
  { client_id, registration_access_token }: typeof Registered.Type,
  changes: Partial<Call> = {},
  token = registration_access_token,
) =>
  Installed.replyOf(
    "registration_management",
    callWith({ client_id }, { method: "GET", authorization: `Bearer ${token}`, ...changes }),
  )

layer(live(open))("an app that registered itself", (it) => {
  it.effect("can read what it registered, and no secret", () =>
    Effect.gen(function* () {
      const app = yield* registered({ ...fine, client_name: "Jobs" })
      const reply = yield* managed(app)

      assert.deepStrictEqual(
        reply,
        Reply.cases.Document.make({
          caching: "Never",
          body: {
            ...fine,
            client_name: "Jobs",
            client_id: app.client_id,
            client_id_issued_at: 0,
            registration_client_uri: app.registration_client_uri,
          },
        }),
      )
    }),
  )

  it.effect("can change it, and gets a new secret and token", () =>
    Effect.gen(function* () {
      const app = yield* registered()
      const reply = yield* managed(app, { method: "PUT", body: { ...fine, client_name: "New" } })
      const next = yield* decodeRegistered(Reply.guards.Document(reply) ? reply.body : reply)
      const client = yield* clientOf(app.client_id)
      const old = yield* managed(app)
      const fresh = yield* managed(next)

      assert.strictEqual(next.client_id, app.client_id)
      assert.notStrictEqual(next.client_secret, app.client_secret)
      assert.strictEqual(client.name, "New")
      assert.deepInclude(old, { code: "invalid_token" })
      assert.strictEqual(fresh._tag, "Document")
    }),
  )

  it.effect("cannot change it to what it could not have registered", () =>
    Effect.gen(function* () {
      const app = yield* registered()
      const wrong = yield* managed(app, { method: "PUT", body: {} })
      const none = yield* managed(app, { method: "PUT" })

      assert.deepInclude(wrong, { code: "invalid_redirect_uri" })
      assert.deepInclude(none, { code: "invalid_request" })
    }),
  )

  it.effect("can be gone again", () =>
    Effect.gen(function* () {
      const app = yield* registered()
      const reply = yield* managed(app, { method: "DELETE" })
      const table = yield* Table.make("clients", Client)

      assert.deepStrictEqual(reply, Reply.cases.Deleted.make({}))
      assert.deepStrictEqual(yield* table.find(app.client_id), Option.none())
      assert.deepInclude(yield* managed(app), { code: "invalid_token" })
    }),
  )

  it.effect("must show its own token", () =>
    Effect.gen(function* () {
      const app = yield* registered()
      const other = yield* registered()
      const replies = yield* Effect.all([
        managed(app, {}, other.registration_access_token),
        managed(app, {}, "x"),
        managed(app, {}, `${app.registration_access_token} x`),
        Installed.replyOf(
          "registration_management",
          callWith(
            { client_id: app.client_id },
            { authorization: `x Bearer ${app.registration_access_token}` },
          ),
        ),
        managed({ ...app, client_id: "unknown" }),
        managed({ ...app, client_id: "" }),
        Installed.replyOf("registration_management", callWith({ client_id: app.client_id })),
      ])

      replies.map((reply) => assert.deepInclude(reply, { code: "invalid_token", scheme: "Bearer" }))
    }),
  )

  it.effect("has to wait while the records are down", () =>
    Effect.gen(function* () {
      const app = yield* registered()
      const reply = yield* Failing.during("find registrations", managed(app))

      assert.deepInclude(reply, { code: "server_error" })
    }),
  )
})

layer(live(Access.Token({ token: Redacted.make("let-me") }), "Required"))(
  "where a token is needed to register",
  (it) => {
    it.effect("no app does without it", () =>
      Effect.gen(function* () {
        const replies = yield* Effect.all([
          sent(fine),
          sent(fine, { authorization: "Bearer wrong" }),
          sent(fine, { authorization: "Basic let-me" }),
        ])
        const reply = yield* sent(fine, { authorization: "bearer let-me" })

        replies.map((each) => assert.deepInclude(each, { code: "invalid_token" }))
        assert.strictEqual(reply._tag, "Created")
      }),
    )

    it.effect("and a challenge too, none may do without it", () =>
      Effect.gen(function* () {
        const reply = yield* sent(fine, { authorization: "Bearer let-me" })
        const { client_id } = yield* decodeRegistered(
          Reply.guards.Created(reply) ? reply.body : reply,
        )

        assert.strictEqual((yield* clientOf(client_id)).pkce, "Required")
      }),
    )
  },
)
