import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Predicate, Ref, Schema } from "effect"
import { Jwt } from "effect/jose"
import { TestClock } from "effect/testing"
import { Authorization, type Attempt } from "../authorization/Authorization.ts"
import { Continuations } from "../authorization/Continuations.ts"
import { ExtensionKinds } from "../authorization/RequestExtensions.ts"
import { RequestResolution } from "../authorization/RequestResolution.ts"
import type { Client } from "../client/Client.ts"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import { Endpoints, Reply, answer } from "../endpoint/Endpoint.ts"
import {
  AccessDenied,
  InvalidClient,
  InvalidDpopProof,
  InvalidRequestObject,
} from "../endpoint/OAuthError.ts"
import { Parameters as Given } from "../endpoint/Parameters.ts"
import * as Features from "../feature/Features.ts"
import { BrowserToken, ClientId, Subject } from "../identifier/Ids.ts"
import { RedirectUri } from "../identifier/Uris.ts"
import { nothingPerformed } from "../interaction/Interaction.ts"
import { Sessions } from "../session/Sessions.ts"
import * as Failing from "../testing/Failing.ts"
import * as Installed from "../testing/Installed.ts"
import * as Issuing from "../testing/Issuing.ts"
import { keyPair, signed } from "../testing/Keys.ts"
import * as Receiver from "../testing/Receiver.ts"
import { ada, callWith, clientWith, issuer, publicClient, scopesNamed } from "../testing/Samples.ts"
import * as Time from "../testing/Time.ts"
import { IdTokens } from "../token/IdTokens.ts"
import { TokenRules } from "../token/TokenRules.ts"
import { ApprovalGrant, type Options } from "./ApprovalGrant.ts"
import { Approvers, ApproversUnavailable, Hint } from "./Approvers.ts"
import { ApprovalGone, ApprovalId, Backchannel, GRANT_TYPE } from "./Backchannel.ts"
import { modeOf } from "./internal/Delivery.ts"
import { Pings } from "./internal/Pings.ts"

type Question = Parameters<Approvers["Service"]["ask"]>[0]

class Asked extends Context.Service<
  Asked,
  {
    readonly questions: Ref.Ref<ReadonlyArray<Question>>
    readonly hints: Ref.Ref<ReadonlyArray<Hint>>
    readonly attempts: Ref.Ref<ReadonlyArray<Attempt>>
    readonly isDown: Ref.Ref<boolean>
  }
>()("@effect-oidc/provider/approval/test/Asked") {
  static readonly layer = Layer.effect(
    Asked,
    Effect.gen(function* () {
      const questions = yield* Ref.make<ReadonlyArray<Question>>([])
      const hints = yield* Ref.make<ReadonlyArray<Hint>>([])
      const attempts = yield* Ref.make<ReadonlyArray<Attempt>>([])
      const isDown = yield* Ref.make(false)

      return Asked.of({ questions, hints, attempts, isDown })
    }),
  )
}

const People = Layer.effect(
  Approvers,
  Effect.map(Asked, ({ hints, isDown, questions }) =>
    Approvers.of({
      find: Effect.fnUntraced(function* (hint) {
        yield* Ref.update(hints, (all) => [...all, hint])
        if (yield* Ref.get(isDown)) return yield* new ApproversUnavailable({ cause: "down" })
        const name = Hint.$match(hint, {
          Login: ({ text }) => text,
          Subject: ({ subject }) => subject,
        })

        return name === "ada" ? Option.some(ada.id) : Option.none()
      }),
      ask: (question) => Ref.update(questions, (all) => [...all, question]),
    }),
  ),
)

const Recording = Layer.effect(
  Authorization,
  Effect.map(Asked, ({ attempts }) =>
    Authorization.of({
      advance: (attempt) =>
        Effect.as(
          Ref.update(attempts, (all) => [...all, attempt]),
          answer(Reply.cases.Redirect.make({ location: "/advanced" })),
        ),
      deny: () => Effect.succeed(answer(Reply.cases.Empty.make({}))),
    }),
  ),
)

const NOTIFY = "https://app.example/notify"

const asking = (id: string, metadata: Schema.JsonObject = {}): Client =>
  clientWith({
    id: ClientId.make(id),
    grantTypes: [GRANT_TYPE, "refresh_token"],
    scopes: scopesNamed("openid email offline_access unlisted"),
    metadata,
  })

const told = (mode: string) => ({
  backchannel_token_delivery_mode: mode,
  backchannel_client_notification_endpoint: NOTIFY,
})

const till = asking("till")

const pinged = asking("pinged", told("ping"))

const pushed = asking("pushed", told("push"))

const unlucky = asking("unlucky", told("push"))

const clients = [
  till,
  pinged,
  pushed,
  unlucky,
  asking("bound", { ...told("push"), dpop_bound_access_tokens: true }),
  clientWith({ ...till, id: ClientId.make("brief"), grantTypes: [GRANT_TYPE] }),
  publicClient({ id: ClientId.make("open"), grantTypes: [GRANT_TYPE] }),
  clientWith(),
]

const Authenticated = Layer.mock(ClientAuthentication, {
  authenticate: ({ parameters }) =>
    Effect.mapError(
      Effect.fromOption(
        Option.fromUndefinedOr(clients.find(({ id }) => id === parameters["client_id"])),
      ),
      () => new InvalidClient({ description: "who?" }),
    ),
})

const Signed = Layer.effectDiscard(
  Features.add([
    RequestResolution.entry("request_object", (_, parameters) => {
      if (parameters["request"] === undefined) return Effect.succeed(parameters)
      if (parameters["client_id"] !== "till")
        return new InvalidRequestObject({ description: "not signed" })

      return Effect.succeed(
        Given.make({ scope: "openid", login_hint: "ada", binding_message: "signed" }),
      )
    }),
  ]),
)

const Unlucky = Layer.effectDiscard(
  Features.add([
    TokenRules.entry("unlucky", ({ client }) =>
      client.id === "unlucky" ? new InvalidDpopProof({ description: "never" }) : Effect.succeed({}),
    ),
  ]),
)

const live = (options?: Options, Opening: typeof Signed | Layer.Layer<never> = Signed) =>
  ApprovalGrant.layer(options).pipe(
    Layer.provideMerge(
      Layer.mergeAll(People, Recording, Authenticated, Sessions.layer, Opening, Unlucky).pipe(
        Layer.provideMerge(Asked.layer),
      ),
    ),
    Layer.provideMerge(Receiver.layer),
    Layer.provideMerge(Issuing.layer({ clients })),
    Layer.provideMerge(BunCrypto.layer),
  )

const decodeStarted = Schema.decodeUnknownEffect(
  Schema.Struct({ auth_req_id: Schema.String, expires_in: Schema.Int, interval: Schema.Int }),
)

const replied = (parameters: Readonly<Record<string, string>> = {}) =>
  Installed.replyOf(
    "backchannel_authentication",
    callWith({ client_id: "till", scope: "openid email", login_hint: "ada", ...parameters }),
  )

const codeOf = (parameters: Readonly<Record<string, string>>) =>
  Effect.map(replied(parameters), (reply) => (Reply.guards.Failed(reply) ? reply.code : reply._tag))

const reset = Effect.gen(function* () {
  const { attempts, hints, isDown, questions } = yield* Asked
  const { received, statuses } = yield* Receiver.Receiver
  yield* Ref.set(questions, [])
  yield* Ref.set(hints, [])
  yield* Ref.set(attempts, [])
  yield* Ref.set(isDown, false)
  yield* Ref.set(received, [])
  yield* Ref.set(statuses, 200)
})

const started = Effect.fnUntraced(function* (parameters: Readonly<Record<string, string>> = {}) {
  yield* reset
  const { questions } = yield* Asked
  const reply = yield* replied(parameters)
  const body = yield* decodeStarted(Reply.guards.Document(reply) ? reply.body : reply)
  const [question] = yield* Ref.get(questions)
  const asked = Option.getOrThrow(Option.fromUndefinedOr(question))

  return {
    ...body,
    question: asked,
    approval: ApprovalId.make(asked.url.replace(`${issuer}/approve/`, "")),
  }
})

const verified = Effect.fnUntraced(function* (
  approval: ApprovalId,
  changes: Partial<Parameters<Backchannel["Service"]["verify"]>[0]> = {},
) {
  const backchannel = yield* Backchannel
  const { attempts } = yield* Asked
  yield* Ref.set(attempts, [])
  const answered = yield* backchannel.verify({
    approval,
    browser: Option.none(),
    session: Option.none(),
    ...changes,
  })
  const [attempt] = yield* Ref.get(attempts)

  return { answered, attempt: Option.getOrThrow(Option.fromUndefinedOr(attempt)) }
})

const keyOf = ({ request }: Attempt): string => request.target.continuation?.key ?? ""

const continued = Installed.entry(Continuations, "ciba")

const granted = Effect.fnUntraced(function* (
  approval: ApprovalId,
  client: Client = till,
  scopes = "openid email",
) {
  const { attempt } = yield* verified(approval)
  const { granted: proceed } = yield* continued
  const grant = yield* Issuing.opened(scopes, { client: client.id })

  return yield* proceed(keyOf(attempt), grant)
})

const refusedBy = Effect.fnUntraced(function* (approval: ApprovalId) {
  const { attempt } = yield* verified(approval)
  const { refused } = yield* continued

  return yield* refused(keyOf(attempt), new AccessDenied({ description: "no" }))
})

const refusal = (auth_req_id: string, client = till, proofs = {}) =>
  Issuing.refused(GRANT_TYPE, client, { auth_req_id }, proofs)

const received = Effect.gen(function* () {
  const { received: all } = yield* Receiver.Receiver

  return yield* Ref.get(all)
})

const decodeBody = Schema.decodeEffect(
  Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)),
)

const tellMe = { client_notification_token: "tell-me" }

layer(live({ push: true, requestAlgorithms: ["ES256"] }))("a request for approval", (test) => {
  test.effect("is answered with how to ask about it, and the person is asked", () =>
    Effect.gen(function* () {
      const { approval, question, ...body } = yield* started({ binding_message: "Till 5" })

      assert.match(body.auth_req_id, /^[A-Za-z0-9_-]{43}$/)
      assert.deepInclude(body, { expires_in: 600, interval: 5 })
      assert.deepStrictEqual(question, {
        account: ada.id,
        client: till,
        message: "Till 5",
        url: `${issuer}/approve/${approval}`,
      })
      assert.notStrictEqual(String(approval), body.auth_req_id)
    }),
  )

  test.effect("lasts as long as was asked, and ten minutes at most", () =>
    Effect.gen(function* () {
      const brief = yield* started({ requested_expiry: "60" })
      const long = yield* started({ requested_expiry: "6000" })

      assert.deepStrictEqual([brief.expires_in, long.expires_in], [60, 600])
    }),
  )

  test.effect("may mean the person by name or by an ID token of theirs", () =>
    Effect.gen(function* () {
      const idTokens = yield* IdTokens
      const { hints } = yield* Asked
      const grant = yield* Issuing.opened("openid", { client: till.id })
      const own = yield* idTokens.sign({ client: till, grant })
      const others = yield* idTokens.sign({ client: pinged, grant })
      const byToken = { login_hint: "", id_token_hint: own }
      yield* started(byToken)
      const asked = yield* Ref.get(hints)

      assert.deepStrictEqual(asked, [Hint.Subject({ subject: Subject.make("ada") })])
      assert.strictEqual(yield* codeOf({ ...byToken, id_token_hint: others }), "invalid_request")
      assert.strictEqual(yield* codeOf({ ...byToken, id_token_hint: "x" }), "invalid_request")
      yield* started()
      assert.deepStrictEqual(yield* Ref.get(hints), [Hint.Login({ text: "ada" })])
    }),
  )

  describe("is refused", () => {
    test.effect.each([
      ["by nobody", { client_id: "nobody" }, "invalid_client"],
      ["by an app that may not ask", { client_id: "web" }, "unauthorized_client"],
      ["by an app that proves nothing", { client_id: "open" }, "unauthorized_client"],
      [
        "by an app whose pushed tokens would be bound",
        { client_id: "bound", ...tellMe },
        "unauthorized_client",
      ],
      ["without a scope", { scope: "" }, "invalid_request"],
      ["without openid", { scope: "email" }, "invalid_scope"],
      ["without a hint", { login_hint: "" }, "invalid_request"],
      ["with two hints", { login_hint_token: "x" }, "invalid_request"],
      [
        "with a hint of a kind nobody reads",
        { login_hint: "", login_hint_token: "x" },
        "invalid_request",
      ],
      ["for somebody nobody knows", { login_hint: "eve" }, "unknown_user_id"],
      [
        "with a message that cannot be shown",
        { binding_message: "a\u0007b" },
        "invalid_binding_message",
      ],
      [
        "with a message that is too long",
        { binding_message: "x".repeat(129) },
        "invalid_binding_message",
      ],
      ["with a life that is none", { requested_expiry: "0" }, "invalid_request"],
      ["with no token to tell it by", { client_id: "pinged" }, "invalid_request"],
      [
        "with a token that is none",
        { client_id: "pinged", client_notification_token: "a b" },
        "invalid_request",
      ],
      ["at an address", { request_uri: "https://app.example" }, "invalid_request"],
    ] as const)(
      "%s",
      Effect.fn(function* ([, parameters, code]) {
        assert.strictEqual(yield* codeOf(parameters), code)
      }),
    )

    test.effect("while something behind it is down", () =>
      Effect.gen(function* () {
        const { isDown } = yield* Asked
        const replies = yield* Effect.all([
          Failing.during("insert ciba-requests", codeOf({})),
          Failing.during("insert ciba-approvals", codeOf({})),
          Failing.during("insert ciba-pushes", codeOf({ client_id: "pushed", ...tellMe })),
        ])
        yield* Ref.set(isDown, true)
        const unknown = yield* codeOf({})
        yield* Ref.set(isDown, false)

        ;[...replies, unknown].map((code) => assert.strictEqual(code, "server_error"))
      }),
    )
  })

  describe("that is signed", () => {
    const whole = {
      iss: "till",
      aud: issuer,
      exp: 60,
      iat: 0,
      nbf: 0,
      jti: "j",
    }

    const signing = Effect.fnUntraced(function* (
      claims: Schema.JsonObject,
      beside: Readonly<Record<string, string>> = {},
    ) {
      const { signing: key } = yield* keyPair("k")
      const request = yield* signed(key, claims)

      return { scope: "", login_hint: "", request, ...beside }
    })

    test.effect("says everything itself", () =>
      Effect.gen(function* () {
        const { question } = yield* started(yield* signing(whole))

        assert.strictEqual(question.message, "signed")
      }),
    )

    test.effect("is refused when it lacks a claim, when more is beside it or when it is not", () =>
      Effect.gen(function* () {
        const { jti, ...bare } = whole
        const codes = yield* Effect.all([
          Effect.flatMap(signing(bare), codeOf),
          Effect.flatMap(signing(whole, { login_hint: "ada" }), codeOf),
          Effect.flatMap(signing(whole, { client_id: "pinged" }), codeOf),
          codeOf({ scope: "", login_hint: "", request: "x" }),
        ])
        const proven = yield* Effect.flatMap(
          signing(whole, {
            client_secret: "s",
            client_assertion: "a",
            client_assertion_type: "t",
          }),
          codeOf,
        )

        assert.isString(jti)
        codes.map((code) => assert.strictEqual(code, "invalid_request"))
        assert.strictEqual(proven, "Document")
      }),
    )
  })

  test.effect("is announced, with what is offered", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoints, "backchannel_authentication")
      const message = yield* Installed.entry(ExtensionKinds, "binding_message")
      const read = yield* message.read({
        client: till,
        parameters: Given.make({ binding_message: "x" }),
        scopes: [],
      })

      assert.deepInclude(endpoint, { methods: ["POST"] })
      assert.deepStrictEqual(yield* Installed.announced("backchannel_authentication"), {
        backchannel_authentication_endpoint: `${issuer}/backchannel_authentication`,
        backchannel_token_delivery_modes_supported: ["poll", "ping", "push"],
        backchannel_user_code_parameter_supported: false,
        backchannel_authentication_request_signing_alg_values_supported: ["ES256"],
      })
      assert.isTrue(message.asksEveryTime)
      assert.deepStrictEqual(message.describe("Till 5"), ["Message: Till 5"])
      assert.deepStrictEqual(message.describe(1), [])
      assert.deepStrictEqual(read, Option.none())
    }),
  )
})

layer(live())("a person who is asked", (test) => {
  test.effect("answers as for any app, and as themselves", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const at = yield* DateTime.now
      const { session, token } = yield* sessions.start({ account: ada.id, at })
      const browser = BrowserToken.make("b".repeat(43))
      const { approval } = yield* started({ binding_message: "Till 5" })
      const { answered, attempt } = yield* verified(approval, {
        browser: Option.some(browser),
        session: Option.some(token),
      })

      assert.deepStrictEqual(attempt, {
        client: till,
        request: {
          client: till.id,
          responseType: GRANT_TYPE,
          target: {
            client: till.id,
            redirectUri: RedirectUri.make(`${issuer}/approve`),
            mode: "query",
            continuation: { name: "ciba", key: keyOf(attempt) },
          },
          scopes: scopesNamed("openid email"),
          prompts: ["consent"],
          subject: Subject.make("ada"),
          extensions: { binding_message: "Till 5" },
        },
        performed: nothingPerformed,
        browser,
        session: Option.some(session),
      })
      assert.strictEqual(answered.browser, browser)
    }),
  )

  test.effect("is asked for what the app may have, and is known here", () =>
    Effect.gen(function* () {
      const scope = "openid phone unlisted offline_access"
      const { approval } = yield* started({ scope })
      const { approval: other } = yield* started({ scope, client_id: "brief" })
      const { attempt } = yield* verified(approval)
      const { attempt: brief } = yield* verified(other)

      assert.deepStrictEqual(attempt.request.scopes, scopesNamed("openid offline_access"))
      assert.deepStrictEqual(brief.request.scopes, scopesNamed("openid"))
      assert.match(attempt.browser, /^[A-Za-z0-9_-]{43}$/)
    }),
  )

  test.effect("is told when it is over, answered or of an app that is gone", () =>
    Effect.gen(function* () {
      const open = yield* started()
      const answered = yield* started()
      yield* granted(answered.approval)
      const before = yield* Effect.all([
        Effect.flip(verified(ApprovalId.make("x".repeat(43)))),
        Effect.flip(verified(answered.approval)),
        Effect.flip(Failing.during("no clients", verified(open.approval))),
      ])
      yield* TestClock.adjust("10 minutes")
      const after = yield* Effect.flip(verified(open.approval))

      ;[...before, after].map(({ _tag }) => assert.strictEqual(_tag, "ApprovalGone"))
      assert.deepStrictEqual(new ApprovalGone().problemPage, { code: "approval_gone", status: 404 })
      assert.include(new ApprovalGone().message, "no longer open")
    }),
  )

  test.effect("has to wait while something behind it is down", () =>
    Effect.gen(function* () {
      const { approval } = yield* started()
      const errors = yield* Effect.all([
        Effect.flip(Failing.during("find ciba-approvals", verified(approval))),
        Effect.flip(Failing.during("clients", verified(approval))),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "BackchannelUnavailable"))
    }),
  )

  test.effect("ends on a page that says what became of it", () =>
    Effect.gen(function* () {
      const one = yield* started()
      const allowed = yield* granted(one.approval)
      const raced = yield* started()
      const { attempt } = yield* verified(raced.approval)
      const { granted: proceed, refused } = yield* continued
      const grant = yield* Issuing.opened("openid", { client: till.id })
      yield* proceed(keyOf(attempt), grant)
      const late = yield* proceed(keyOf(attempt), grant)
      const two = yield* started()
      const denied = yield* refusedBy(two.approval)
      const no = new AccessDenied({ description: "no" })
      const unheard = yield* Failing.during("find ciba-requests", refused(keyOf(attempt), no))
      const broken = yield* Effect.flip(
        Failing.during("find ciba-requests", proceed(keyOf(attempt), grant)),
      )

      assert.deepStrictEqual(
        [allowed, late, denied, unheard].map((reply) =>
          Reply.guards.Redirect(reply) ? reply.location : "",
        ),
        ["allowed", "late", "denied", "denied"].map((end) => `${issuer}/approve/done/${end}`),
      )
      assert.strictEqual(broken._tag, "ServerError")
    }),
  )
})

layer(live({ push: true }))("an app that asks", (test) => {
  test.effect("waits until the person agrees, and then has its tokens, once", () =>
    Effect.gen(function* () {
      const { approval, auth_req_id } = yield* started()
      const waiting = yield* refusal(auth_req_id)
      yield* granted(approval)
      yield* TestClock.adjust("30 seconds")
      const response = yield* Issuing.exchanged(GRANT_TYPE, till, { auth_req_id })
      const again = yield* refusal(auth_req_id)

      assert.deepStrictEqual([waiting, again], ["AuthorizationPending", "InvalidGrant"])
      assert.deepStrictEqual(response.scope, scopesNamed("openid email"))
    }),
  )

  test.effect("is told when the person does not agree", () =>
    Effect.gen(function* () {
      const { approval, auth_req_id } = yield* started()
      yield* refusedBy(approval)

      assert.strictEqual(yield* refusal(auth_req_id), "AccessDenied")
    }),
  )

  test.effect("must be the one that started, with the id it was given, and not pushed to", () =>
    Effect.gen(function* () {
      const { approval, auth_req_id } = yield* started()
      yield* granted(approval)
      const tags = yield* Effect.all([
        refusal(auth_req_id, pinged),
        refusal("x"),
        refusal(auth_req_id, pushed),
        Issuing.refused(GRANT_TYPE, till, {}),
        Failing.during("find ciba-requests", refusal(auth_req_id)),
      ])

      assert.deepStrictEqual(tags, [
        "InvalidGrant",
        "InvalidGrant",
        "UnauthorizedClient",
        "InvalidRequest",
        "ServerError",
      ])
    }),
  )
})

layer(live({ push: true }))("an app that is told", (test) => {
  test.effect("has a notice of either answer, with its own token", () =>
    Effect.gen(function* () {
      const yes = yield* started({ client_id: "pinged", ...tellMe })
      yield* granted(yes.approval, pinged)
      yield* Time.soon
      const first = yield* received
      const no = yield* started({ client_id: "pinged", ...tellMe })
      yield* refusedBy(no.approval)
      yield* Time.soon
      const second = yield* received
      const [notice] = first

      assert.strictEqual(first.length, 1)
      assert.deepInclude(notice, { url: NOTIFY, authorization: "Bearer tell-me" })
      assert.deepStrictEqual(yield* decodeBody(notice?.body ?? ""), {
        auth_req_id: yes.auth_req_id,
      })
      assert.strictEqual(second.length, 1)
      const response = yield* Issuing.exchanged(GRANT_TYPE, pinged, {
        auth_req_id: yes.auth_req_id,
      })
      assert.property(response, "access_token")
    }),
  )

  test.effect("is told again when it could not be, but not when it refused", () =>
    Effect.gen(function* () {
      const count = Effect.fnUntraced(function* (status: number) {
        const { approval } = yield* started({ client_id: "pinged", ...tellMe })
        const { statuses } = yield* Receiver.Receiver
        yield* Ref.set(statuses, status)
        yield* granted(approval, pinged)
        yield* Time.soon
        yield* Ref.set(statuses, 200)
        yield* Time.passed(2)

        return (yield* received).length
      })
      const counts = yield* Effect.forEach([500, 429, 408, 425, 400, 302], count)

      assert.deepStrictEqual(counts, [2, 2, 2, 2, 1, 1])
    }),
  )

  test.effect("is told nothing when it is gone, or no longer wants to be", () =>
    Effect.gen(function* () {
      yield* reset
      const pings = yield* Pings
      yield* pings.add(
        [ClientId.make("gone"), till.id, pushed.id].map((client) => ({
          client,
          id: "a",
          token: "b",
        })),
      )
      yield* pings.drain

      assert.deepStrictEqual(yield* received, [])
    }).pipe(Effect.provide(Pings.layer)),
  )
})

layer(live({ push: true }))("an app that is pushed to", (test) => {
  const start = started({ client_id: "pushed", ...tellMe, scope: "openid offline_access" })

  const lastBody = Effect.gen(function* () {
    const all = yield* received
    const body = yield* decodeBody(all.at(-1)?.body ?? "{}")

    return { body, count: all.length }
  })

  test.effect("has its tokens, with an ID token about them and the request", () =>
    Effect.gen(function* () {
      const { approval, auth_req_id } = yield* start
      yield* granted(approval, pushed, "openid offline_access")
      yield* Time.soon
      const { body, count } = yield* lastBody
      const { claims } = yield* Jwt.decodeUnverified(
        Predicate.isString(body["id_token"]) ? body["id_token"] : "",
      )

      assert.strictEqual(count, 1)
      assert.deepInclude(body, {
        auth_req_id,
        token_type: "Bearer",
        scope: "openid offline_access",
      })
      assert.property(body, "access_token")
      assert.property(body, "refresh_token")
      assert.deepInclude(claims, { "urn:openid:params:jwt:claim:auth_req_id": auth_req_id })
      assert.property(claims, "urn:openid:params:jwt:claim:rt_hash")
      assert.property(claims, "at_hash")
      yield* Time.passed(12)
      assert.strictEqual((yield* lastBody).count, 1)
    }),
  )

  test.effect("is told when the person did not agree", () =>
    Effect.gen(function* () {
      const { approval, auth_req_id } = yield* start
      yield* refusedBy(approval)
      yield* Time.soon
      const { body } = yield* lastBody

      assert.deepStrictEqual(body, { auth_req_id, error: "access_denied" })
    }),
  )

  test.effect("is told when nobody answered", () =>
    Effect.gen(function* () {
      const { auth_req_id } = yield* start
      yield* Time.passed(9)
      const early = yield* received
      yield* Time.passed(2)
      const { body, count } = yield* lastBody

      assert.deepStrictEqual(early, [])
      assert.deepStrictEqual(body, { auth_req_id, error: "expired_token" })
      assert.strictEqual(count, 1)
    }),
  )

  test.effect("is told when its tokens cannot be made", () =>
    Effect.gen(function* () {
      const { approval, auth_req_id } = yield* started({ client_id: "unlucky", ...tellMe })
      yield* granted(approval, unlucky, "openid")
      yield* Time.soon
      const { body } = yield* lastBody

      assert.deepStrictEqual(body, { auth_req_id, error: "transaction_failed" })
    }),
  )

  test.effect.each(["account gone", "no clients"])(
    "is told nothing when the person or the app is gone meanwhile: %s",
    Effect.fn(function* (fault) {
      const { approval } = yield* start
      const { attempt } = yield* verified(approval)
      const { granted: proceed } = yield* continued
      const grant = yield* Issuing.opened("openid", { client: pushed.id })
      yield* Failing.during(fault, Effect.andThen(proceed(keyOf(attempt), grant), Time.soon))
      const gone = yield* received

      assert.deepStrictEqual(gone, [])
    }),
  )

  test.effect("is told again when the tokens could not be made yet, or not be taken", () =>
    Effect.gen(function* () {
      const { approval } = yield* start
      yield* Failing.during(
        "find grants",
        Effect.andThen(granted(approval, pushed, "openid"), Time.soon),
      ).pipe(Effect.exit)
      yield* Time.passed(2)
      const { approval: other } = yield* start
      const { statuses } = yield* Receiver.Receiver
      yield* Ref.set(statuses, 500)
      yield* granted(other, pushed, "openid")
      yield* Time.soon
      yield* Ref.set(statuses, 200)
      yield* Time.passed(1)
      const { body, count } = yield* lastBody

      assert.property(body, "access_token")
      assert.isAtLeast(count, 2)
    }),
  )
})

layer(live({}, Layer.empty))("a provider without signed requests or pushing", (test) => {
  test.effect("takes neither, and says so", () =>
    Effect.gen(function* () {
      const { signing } = yield* keyPair("k")
      const request = yield* signed(signing, {
        iss: "till",
        aud: issuer,
        exp: 60,
        iat: 0,
        nbf: 0,
        jti: "j",
      })
      const announced = yield* Installed.announced("backchannel_authentication")

      assert.strictEqual(yield* codeOf({ client_id: "pushed", ...tellMe }), "unauthorized_client")
      assert.strictEqual(yield* codeOf({ scope: "", login_hint: "", request }), "invalid_request")
      assert.strictEqual(yield* codeOf({}), "Document")
      assert.deepInclude(announced, {
        backchannel_token_delivery_modes_supported: ["poll", "ping"],
      })
      assert.notProperty(
        announced,
        "backchannel_authentication_request_signing_alg_values_supported",
      )
    }),
  )
})

describe("how an app is told", () => {
  it("is by asking, unless it says otherwise", () => {
    assert.deepStrictEqual(
      [till, pinged, pushed, asking("odd", told("odd")), asking("poll", told("poll"))].map(modeOf),
      ["poll", "ping", "push", "poll", "poll"],
    )
  })
})
