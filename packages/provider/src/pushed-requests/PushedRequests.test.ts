import { BunCrypto } from "@effect/platform-bun"
import { assert, layer } from "@effect/vitest"
import { Context, DateTime, Duration, Effect, Layer, Option, Ref, Schema } from "effect"
import { TestClock } from "effect/testing"
import { AuthorizationCompletions } from "../authorization/Authorization.ts"
import { AuthorizationEndpoint } from "../authorization/AuthorizationEndpoint.ts"
import { ExtensionKinds } from "../authorization/RequestExtensions.ts"
import { RequestProofs } from "../authorization/RequestProofs.ts"
import { RequestResolution } from "../authorization/RequestResolution.ts"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import { Endpoints, Reply } from "../endpoint/Endpoint.ts"
import { InvalidClient, InvalidDpopProof, InvalidScope } from "../endpoint/OAuthError.ts"
import { Parameters } from "../endpoint/Parameters.ts"
import * as Features from "../feature/Features.ts"
import { ClientId, SecretHash } from "../identifier/Ids.ts"
import { Records } from "../storage/Records.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import {
  ada,
  aSession,
  callWith,
  callback,
  clientWith,
  issuer,
  withParameters,
} from "../testing/Samples.ts"
import { PushedRequests, type Options } from "./PushedRequests.ts"

const URN = "urn:ietf:params:oauth:request_uri:"

const HOUR = Duration.hours(1)

const REFERENCE = "effect-oidc:pushed"

const session = {
  id: aSession,
  token: SecretHash.make("t".repeat(43)),
  signIn: { account: ada.id, at: DateTime.makeUnsafe(0) },
  expiresAt: DateTime.makeUnsafe(1),
}

const web = clientWith()

const careful = clientWith({
  id: ClientId.make("careful"),
  metadata: { require_pushed_authorization_requests: true },
})

const clients = [web, careful]

const Authenticated = Layer.mock(ClientAuthentication, {
  authenticate: ({ parameters }) =>
    Effect.mapError(
      Effect.fromOption(
        Option.fromUndefinedOr(clients.find(({ id }) => id === parameters["client_id"])),
      ),
      () => new InvalidClient({ description: "who?" }),
    ),
})

class Validated extends Context.Service<Validated, Ref.Ref<Readonly<Record<string, string>>>>()(
  "@effect-oidc/provider/pushed-requests/test/Validated",
) {
  static readonly layer = Layer.effect(Validated, Ref.make<Readonly<Record<string, string>>>({}))
}

const Validating = Layer.unwrap(
  Effect.map(Validated, (validated) =>
    Layer.mock(AuthorizationEndpoint, {
      validate: (_, parameters) =>
        parameters["scope"] === "refused"
          ? new InvalidScope({ description: "refused" })
          : Ref.set(validated, { ...parameters }),
    }),
  ),
)

const Extra = Layer.effectDiscard(
  Features.add([
    RequestResolution.entry("request_object", (_, parameters) =>
      Effect.succeed(
        parameters["request"] === undefined
          ? parameters
          : withParameters(parameters, { scope: "signed", client_secret: "smuggled" }),
      ),
    ),
    RequestProofs.entry("key", ({ call, parameters, url }) =>
      call.proofs["key"] === "bad"
        ? new InvalidDpopProof({ description: "bad" })
        : Effect.succeed(
            withParameters(parameters, { proof: `${call.proofs["key"] ?? ""} ${url}` }),
          ),
    ),
  ]),
)

const live = (options?: Options) =>
  PushedRequests.layer(options).pipe(
    Layer.provideMerge(
      Layer.mergeAll(Authenticated, Validating, Extra).pipe(Layer.provideMerge(Validated.layer)),
    ),
    Layer.provideMerge(Foundation.layer({ clients, lifetimes: { interaction: HOUR } })),
    Layer.provide(BunCrypto.layer),
  )

const basic = { client_id: "web", response_type: "code", redirect_uri: callback }

const pushed = (parameters: Readonly<Record<string, string>> = {}, proofs = {}) =>
  Installed.replyOf(
    "pushed_authorization_request",
    callWith({ ...basic, ...parameters }, { proofs }),
  )

const decodeCreated = Schema.decodeUnknownEffect(
  Schema.Struct({ request_uri: Schema.String, expires_in: Schema.Int }),
)

const uriOf = Effect.fnUntraced(function* (parameters: Readonly<Record<string, string>> = {}) {
  const reply = yield* pushed(parameters)
  const { request_uri } = yield* decodeCreated(Reply.guards.Created(reply) ? reply.body : reply)

  return request_uri
})

const resolved = Effect.fnUntraced(function* (
  given: Readonly<Record<string, string>>,
  client = web,
) {
  const step = yield* Installed.entry(RequestResolution, "pushed")
  const parameters = Parameters.make({ ...given })
  const made = yield* step(client, parameters, parameters)
  const rest = Object.entries(made).filter(([name]) => name !== REFERENCE)

  return { reference: made[REFERENCE], rest: Object.fromEntries(rest) }
})

const refusedAs = (given: Readonly<Record<string, string>>, client = web) =>
  Effect.map(Effect.flip(resolved(given, client)), ({ _tag }) => _tag)

layer(live())("a request that is pushed", (it) => {
  it.effect("is kept for a minute, and stands for itself", () =>
    Effect.gen(function* () {
      const reply = yield* pushed({ state: "s" })
      const created = yield* decodeCreated(Reply.guards.Created(reply) ? reply.body : reply)
      const request_uri = created.request_uri
      const { reference, rest } = yield* resolved({ client_id: "web", request_uri })

      assert.match(request_uri, /^urn:ietf:params:oauth:request_uri:[A-Za-z0-9_-]{43}$/)
      assert.strictEqual(created.expires_in, 60)
      assert.match(reference ?? "", /^[A-Za-z0-9_-]{43}$/)
      assert.deepStrictEqual(rest, {
        ...basic,
        state: "s",
        proof: ` ${issuer}/par`,
      })
    }),
  )

  it.effect("is kept without what proved the app, whatever put it there", () =>
    Effect.gen(function* () {
      const validated = yield* Validated
      const request_uri = yield* uriOf({
        request: "x",
        client_secret: "secret",
        client_assertion: "a",
        client_assertion_type: "t",
        "effect-oidc:pushed": "forged",
      })
      const { reference, rest } = yield* resolved({ request_uri })
      const seen = yield* Ref.get(validated)

      assert.sameMembers(Object.keys(rest), [
        "client_id",
        "proof",
        "redirect_uri",
        "request",
        "response_type",
        "scope",
      ])
      assert.deepInclude(rest, { scope: "signed" })
      assert.notStrictEqual(reference, "forged")
      assert.deepStrictEqual(seen, rest)
    }),
  )

  it.effect("may be pushed by an app that must push", () =>
    Effect.gen(function* () {
      const request_uri = yield* uriOf({ client_id: "careful" })
      const { rest } = yield* resolved({ request_uri }, careful)

      assert.deepInclude(rest, { client_id: "careful" })
    }),
  )

  it.effect("is of the app that proved itself, whatever the body says", () =>
    Effect.gen(function* () {
      const request_uri = yield* uriOf()

      assert.strictEqual(yield* refusedAs({ request_uri }, careful), "InvalidRequestUri")
      assert.strictEqual((yield* resolved({ request_uri })).rest["client_id"], "web")
    }),
  )

  it.effect("runs out after a minute, and is kept as long as a sign-in may take", () =>
    Effect.gen(function* () {
      const records = yield* Records
      const request_uri = yield* uriOf()
      yield* TestClock.adjust("59 seconds")
      const isGood = yield* Effect.isSuccess(resolved({ request_uri }))
      yield* TestClock.adjust("1 second")
      const late = yield* refusedAs({ request_uri })
      const now = yield* DateTime.now
      const early = yield* records.purge(DateTime.add(now, { minutes: 59 }))

      assert.isTrue(isGood)
      assert.strictEqual(late, "InvalidRequestUri")
      assert.strictEqual(early, 0)
      assert.strictEqual(yield* refusedAs({ request_uri: `${URN}unknown` }), "InvalidRequestUri")
    }),
  )

  it.effect("is used up by the authorization it led to, once", () =>
    Effect.gen(function* () {
      const complete = yield* Installed.entry(AuthorizationCompletions, "pushed")
      const { read } = yield* Installed.entry(ExtensionKinds, "pushed")
      const request_uri = yield* uriOf()
      const { reference = "", rest } = yield* resolved({ request_uri })
      const parameters = withParameters(Parameters.make({ ...rest }), {
        "effect-oidc:pushed": reference,
      })
      const value = yield* read({ client: web, parameters, scopes: [] })
      const completing = (pushedAs: Option.Option<Schema.Json>) =>
        complete({
          client: web,
          request: {
            client: web.id,
            responseType: "code",
            target: { client: web.id, redirectUri: callback, mode: "query" },
            scopes: [],
            prompts: [],
            ...Option.match(pushedAs, {
              onNone: () => ({}),
              onSome: (each) => ({ extensions: { pushed: each } }),
            }),
          },
          session,
        })
      yield* completing(value)
      const again = yield* Effect.flip(completing(value))
      const broken = yield* Effect.flip(Failing.during("remove pushed-requests", completing(value)))
      yield* completing(Option.none())

      assert.deepStrictEqual(value, Option.some(reference))
      assert.strictEqual(again._tag, "InvalidRequestUri")
      assert.strictEqual(broken._tag, "ServerError")
    }),
  )

  it.effect("is asked no more about than any other", () =>
    Effect.gen(function* () {
      const kind = yield* Installed.entry(ExtensionKinds, "pushed")

      assert.isFalse(kind.asksEveryTime)
      assert.deepStrictEqual(kind.describe("x"), [])
    }),
  )

  it.effect.each([
    ["by nobody", { client_id: "nobody" }, {}, "invalid_client"],
    ["with another", { request_uri: "x" }, {}, "invalid_request"],
    ["that would be refused", { scope: "refused" }, {}, "invalid_scope"],
    ["with a bad proof", {}, { key: "bad" }, "invalid_dpop_proof"],
  ] as const)(
    "is not taken %s",
    Effect.fn(function* ([, parameters, proofs, code]) {
      const reply = yield* pushed(parameters, proofs)

      assert.strictEqual(reply._tag, "Failed")
      assert.deepInclude(reply, { code })
    }),
  )

  it.effect("is neither taken nor found while the records are down", () =>
    Effect.gen(function* () {
      const request_uri = yield* uriOf()
      const reply = yield* Failing.during("insert pushed-requests", pushed())
      const tag = yield* Failing.during("find pushed-requests", refusedAs({ request_uri }))

      assert.deepInclude(reply, { code: "server_error" })
      assert.strictEqual(tag, "ServerError")
    }),
  )

  it.effect("is not needed, but by an app that says so", () =>
    Effect.gen(function* () {
      const { reference, rest } = yield* resolved({ a: "1", "effect-oidc:pushed": "forged" })

      assert.deepStrictEqual([reference, rest], [undefined, { a: "1" }])
      assert.strictEqual(yield* refusedAs({ a: "1" }, careful), "InvalidRequest")
      assert.strictEqual(yield* refusedAs({ request_uri: "https://x" }, careful), "InvalidRequest")
    }),
  )

  it.effect("is announced", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoints, "pushed_authorization_request")

      assert.deepInclude(endpoint, { path: "/par", methods: ["POST"], crossOrigin: true })
      assert.deepStrictEqual(yield* Installed.announced("pushed_authorization_request"), {
        pushed_authorization_request_endpoint: `${issuer}/par`,
        require_pushed_authorization_requests: false,
      })
    }),
  )
})

layer(live({ required: true }))("where every request must be pushed", (it) => {
  it.effect("no other is taken", () =>
    Effect.gen(function* () {
      const told = yield* Installed.announced("pushed_authorization_request")

      assert.strictEqual(yield* refusedAs({ a: "1" }), "InvalidRequest")
      assert.deepInclude(told, { require_pushed_authorization_requests: true })
    }),
  )
})
