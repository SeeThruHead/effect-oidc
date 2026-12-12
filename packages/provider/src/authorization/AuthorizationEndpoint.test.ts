import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Ref } from "effect"
import { Scopes } from "../account/Scopes.ts"
import { Endpoints, Reply, SessionChange, answer, type Call } from "../endpoint/Endpoint.ts"
import { InvalidRequest, InvalidRequestObject, type OAuthError } from "../endpoint/OAuthError.ts"
import { Parameters } from "../endpoint/Parameters.ts"
import * as Features from "../feature/Features.ts"
import { BrowserToken, ClientId, SessionToken, Subject } from "../identifier/Ids.ts"
import { nothingPerformed } from "../interaction/Interaction.ts"
import { Sessions } from "../session/Sessions.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import * as Installed from "../testing/Installed.ts"
import {
  ada,
  callWith,
  callback,
  clientWith,
  issuer,
  publicClient,
  scopesNamed,
} from "../testing/Samples.ts"
import { Found, SignInHolders, type Taken } from "../interaction/SignInHolders.ts"
import { IdTokens } from "../token/IdTokens.ts"
import { Authorization, type Attempt } from "./Authorization.ts"
import { AuthorizationEndpoint } from "./AuthorizationEndpoint.ts"
import { RequestExtensions, extensionEntry } from "./RequestExtensions.ts"
import { RequestResolution } from "./RequestResolution.ts"
import { StandardModes, type Target } from "./ResponseMode.ts"
import { ResponseTypes, type ResponseType } from "./ResponseType.ts"

type Denial = { readonly target: Target; readonly error: OAuthError }

class Asked extends Context.Service<
  Asked,
  {
    readonly attempts: Ref.Ref<ReadonlyArray<Attempt>>
    readonly denials: Ref.Ref<ReadonlyArray<Denial>>
  }
>()("@effect-oidc/provider/authorization/test/Asked") {
  static readonly layer = Layer.effect(
    Asked,
    Effect.gen(function* () {
      const attempts = yield* Ref.make<ReadonlyArray<Attempt>>([])
      const denials = yield* Ref.make<ReadonlyArray<Denial>>([])

      return Asked.of({ attempts, denials })
    }),
  )
}

const Recording = Layer.effect(
  Authorization,
  Effect.map(Asked, ({ attempts, denials }) =>
    Authorization.of({
      advance: (attempt) =>
        Effect.as(
          Ref.update(attempts, (all) => [...all, attempt]),
          answer(Reply.cases.Redirect.make({ location: "/advanced" })),
        ),
      deny: (target, error) =>
        Effect.as(
          Ref.update(denials, (all) => [...all, { target, error }]),
          answer(Reply.cases.Redirect.make({ location: "/denied" })),
        ),
    }),
  ),
)

const Hints = Layer.mock(IdTokens, {
  verifyHint: (hint) =>
    hint === "ada's"
      ? Effect.succeed({
          subject: Subject.make("ada"),
          client: ClientId.make("web"),
          session: Option.none(),
        })
      : new InvalidRequest({ description: "whose?" }),
})

const code: ResponseType = {
  defaultMode: "query",
  carriesTokens: false,
  needsNonce: false,
  issuesCode: true,
  respond: () => Effect.succeed({}),
}

const asOf = (began: number) => ({ account: ada.id, at: DateTime.makeUnsafe(0), asOf: began })

const heldBy: Readonly<Record<string, Taken>> = {
  own: Found.Taken({ isItsOwn: true, signIn: asOf(0), confirm: () => Effect.succeed(true) }),
  another: Found.Taken({ isItsOwn: false, signIn: asOf(0), confirm: () => Effect.succeed(true) }),
  ended: Found.Taken({ isItsOwn: true, signIn: asOf(-1), confirm: () => Effect.succeed(true) }),
  left: Found.Taken({ isItsOwn: true, signIn: asOf(0), confirm: () => Effect.succeed(false) }),
}

const Extra = Layer.effectDiscard(
  Features.add([
    ResponseTypes.entry("code", code),
    ResponseTypes.entry("token", { ...code, defaultMode: "fragment", carriesTokens: true }),
    SignInHolders.entry("by nonce", {
      hold: () => Effect.void,
      drop: () => Effect.succeedNone,
      take: ({ request: { nonce } }) =>
        Effect.succeed(
          nonce === "contested" ? Found.Contested() : (heldBy[nonce ?? ""] ?? Found.Nothing()),
        ),
    }),
    RequestResolution.entry("request_object", (_, parameters) =>
      parameters["request"] === "broken"
        ? new InvalidRequestObject({ description: "broken" })
        : Effect.succeed(
            parameters["request"] === undefined
              ? parameters
              : Parameters.make({
                  ...Object.fromEntries(
                    Object.entries(parameters).filter(([name]) => name !== "request"),
                  ),
                  scope: "openid email",
                }),
          ),
    ),
    extensionEntry({
      name: "amount",
      asksEveryTime: true,
      describe: () => [],
      read: ({ parameters }) => Effect.succeed(Option.fromUndefinedOr(parameters["amount"])),
    }),
  ]),
)

const clients = [
  clientWith({ responseTypes: ["code", "token"] }),
  publicClient(),
  clientWith({
    id: ClientId.make("signed"),
    metadata: { require_signed_request_object: true },
  }),
  clientWith({
    id: ClientId.make("pushed"),
    metadata: { require_pushed_authorization_requests: true },
  }),
]

const Live = AuthorizationEndpoint.layer.pipe(
  Layer.provideMerge(
    Layer.mergeAll(
      Recording,
      Hints,
      Extra,
      StandardModes.layer,
      RequestExtensions.layer,
      Scopes.layer,
      Sessions.layer,
    ).pipe(Layer.provideMerge(Asked.layer)),
  ),
  Layer.provideMerge(Foundation.layer({ clients })),
  Layer.provide(BunCrypto.layer),
)

const noSession = SessionToken.make("s".repeat(43))

const basic = {
  client_id: "web",
  response_type: "code",
  redirect_uri: callback,
  scope: "openid",
}

const asking = Effect.fnUntraced(function* (
  parameters: Readonly<Record<string, string>> = {},
  changes: Partial<Call> = {},
) {
  const { attempts, denials } = yield* Asked
  yield* Ref.set(attempts, [])
  yield* Ref.set(denials, [])
  const answered = yield* Installed.answerOf(
    "authorization",
    callWith({ ...basic, ...parameters }, { method: "GET", ...changes }),
  )
  const [attempt] = yield* Ref.get(attempts)
  const [denial] = yield* Ref.get(denials)

  return { answered, attempt, denial }
})

const refusedWith = Effect.fnUntraced(function* (parameters: Readonly<Record<string, string>>) {
  const { answered, denial } = yield* asking(parameters)

  return denial?.error._tag ?? answered.reply._tag
})

layer(Live)("the authorization endpoint", (it) => {
  it.effect("starts an authorization of what was asked", () =>
    Effect.gen(function* () {
      const { answered, attempt } = yield* asking({
        state: "s",
        amount: "5",
        id_token_hint: "ada's",
      })
      const { browser, ...rest } = Option.getOrThrow(Option.fromUndefinedOr(attempt))

      assert.deepStrictEqual(rest, {
        client: clients[0] ?? clientWith(),
        request: {
          client: ClientId.make("web"),
          responseType: "code",
          target: {
            client: ClientId.make("web"),
            redirectUri: callback,
            mode: "query",
            state: "s",
          },
          scopes: scopesNamed("openid"),
          prompts: [],
          subject: Subject.make("ada"),
          extensions: { amount: "5" },
        },
        performed: nothingPerformed,
        session: Option.none(),
      })
      assert.deepInclude(answered.reply, { location: "/advanced" })
      assert.strictEqual(answered.browser, browser)
    }),
  )

  it.effect("knows the browser and the session it was asked from", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const browser = BrowserToken.make("b".repeat(43))
      const at = yield* DateTime.now
      const { session, token } = yield* sessions.start({ account: ada.id, at })
      const { attempt } = yield* asking({}, { browser, session: token })
      const { attempt: first } = yield* asking()
      const { attempt: second } = yield* asking()

      assert.strictEqual(attempt?.browser, browser)
      assert.deepStrictEqual(attempt?.session, Option.some(session))
      assert.notStrictEqual(first?.browser, second?.browser)
      assert.notProperty(first?.request, "extensions")
    }),
  )

  it.effect("starts the session of a sign-in that was held, unless it has ended", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const own = yield* asking({ nonce: "own" })
      const another = yield* asking({ nonce: "another" })
      const ended = yield* asking({ nonce: "ended" })
      const before = yield* sessions.ofAccount(ada.id)
      const left = yield* asking({ nonce: "left" })
      const after = yield* sessions.ofAccount(ada.id)
      const started = SessionChange.guards.Start(own.answered.session)
        ? [own.answered.session.session]
        : []
      const found = yield* Effect.forEach(started, sessions.find)

      assert.deepStrictEqual(found, [own.attempt?.session ?? Option.none()])
      assert.isTrue(Option.isSome(own.attempt?.session ?? Option.none()))
      assert.deepStrictEqual(own.attempt?.performed, { ...nothingPerformed, login: true })
      assert.strictEqual(another.answered.session._tag, "Start")
      assert.deepStrictEqual(another.attempt?.performed, nothingPerformed)
      assert.strictEqual(ended.answered.session._tag, "Keep")
      assert.deepStrictEqual(ended.attempt?.session, Option.none())
      assert.deepStrictEqual(left.attempt?.session, Option.none())
      assert.strictEqual(after.length, before.length)
    }),
  )

  it.effect("ends the session that a held sign-in takes the place of", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const at = yield* DateTime.now
      const { token } = yield* sessions.start({ account: ada.id, at })
      yield* asking({ nonce: "own" }, { session: token })

      assert.deepStrictEqual(yield* sessions.find(token), Option.none())
    }),
  )

  it.effect("asks for a sign-in where another is waiting", () =>
    Effect.gen(function* () {
      const { denial } = yield* asking({ nonce: "contested", prompt: "none" })

      assert.strictEqual(denial?.error._tag, "LoginRequired")
    }),
  )

  describe("refuses on its own page", () => {
    it.effect.each([
      ["an app nobody knows", { client_id: "nobody" }, "invalid_request"],
      ["an app with no name", { client_id: "" }, "invalid_request"],
      [
        "an address that is not the app's",
        { redirect_uri: "https://evil.example" },
        "invalid_request",
      ],
      ["no address", { redirect_uri: "" }, "invalid_request"],
      ["an app that wants its requests pushed", { client_id: "pushed" }, "server_error"],
    ] as const)(
      "%s",
      Effect.fn(function* ([, parameters, expected]) {
        const { answered, attempt, denial } = yield* asking(parameters)

        assert.strictEqual(answered.reply._tag, "Refused")
        assert.deepInclude(answered.reply, { code: expected })
        assert.deepStrictEqual([attempt, denial], [undefined, undefined])
      }),
    )

    it.effect("a parameter that is there twice", () =>
      Effect.gen(function* () {
        const { answered } = yield* asking(
          {},
          { parameters: [...Object.entries(basic), ["client_id", "web"]] },
        )

        assert.strictEqual(answered.reply._tag, "Refused")
      }),
    )

    it.effect("anything while the registry is down", () =>
      Effect.gen(function* () {
        const { answered } = yield* Failing.during("clients", asking())

        assert.strictEqual(answered.reply._tag, "Refused")
        assert.deepInclude(answered.reply, { code: "server_error" })
      }),
    )
  })

  describe("refuses at the app", () => {
    it.effect.each([
      ["a mode nobody has", { response_mode: "magic" }, "InvalidRequest"],
      ["tokens in the query", { response_type: "token", response_mode: "query" }, "InvalidRequest"],
      ["a response nobody has", { response_type: "magic" }, "UnsupportedResponseType"],
      ["no response", { response_type: "" }, "InvalidRequest"],
      ["a hint of nobody", { id_token_hint: "x" }, "InvalidRequest"],
      ["an object that is broken", { request: "broken" }, "InvalidRequestObject"],
      ["a request without a challenge", { client_id: "native" }, "InvalidRequest"],
    ] as const)(
      "%s",
      Effect.fn(function* ([, parameters, expected]) {
        assert.strictEqual(yield* refusedWith(parameters), expected)
      }),
    )

    it.effect("a request it cannot see through", () =>
      Effect.gen(function* () {
        const { denial } = yield* Failing.during(
          "find sessions",
          asking({}, { session: noSession }),
        )

        assert.strictEqual(denial?.error._tag, "ServerError")
      }),
    )

    it.effect("the way that was asked, or else the way of the response", () =>
      Effect.gen(function* () {
        const prompt = "maybe"
        const modes = yield* Effect.all([
          asking({ prompt }),
          asking({ prompt, response_mode: "form_post" }),
          asking({ prompt, response_type: "token" }),
          asking({ prompt, response_type: "magic" }),
          asking({ prompt, response_mode: "magic" }),
        ])

        assert.deepStrictEqual(
          modes.map(({ denial }) => denial?.target.mode),
          ["query", "form_post", "fragment", "query", "query"],
        )
      }),
    )
  })

  it.effect("takes tokens in the fragment, and in a form", () =>
    Effect.gen(function* () {
      const fragment = yield* asking({ response_type: "token" })
      const posted = yield* asking({ response_type: "token", response_mode: "form_post" })

      assert.strictEqual(fragment.attempt?.request.target.mode, "fragment")
      assert.strictEqual(posted.attempt?.request.target.mode, "form_post")
    }),
  )

  it.effect("takes what the steps make of a request", () =>
    Effect.gen(function* () {
      const { attempt } = yield* asking({ client_id: "signed", request: "fine" })

      assert.deepStrictEqual(attempt?.request.scopes, scopesNamed("openid email"))
    }),
  )

  it.effect("can say whether a request would do", () =>
    Effect.gen(function* () {
      const endpoint = yield* AuthorizationEndpoint
      const web = clients[0] ?? clientWith()
      yield* endpoint.validate(web, Parameters.make(basic))
      const errors = yield* Effect.all([
        Effect.flip(endpoint.validate(web, Parameters.make({ ...basic, response_mode: "magic" }))),
        Effect.flip(endpoint.validate(web, Parameters.make({ response_type: "code" }))),
      ])

      assert.deepStrictEqual(
        errors.map(({ description }) => description),
        ["response_mode is not supported", "redirect_uri is required"],
      )
    }),
  )

  it.effect("is announced with the responses there are", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoints, "authorization")

      assert.deepInclude(endpoint, { path: "/authorize", methods: ["GET", "POST"] })
      assert.notProperty(endpoint, "crossOrigin")
      assert.deepStrictEqual(yield* Installed.announced("authorization"), {
        authorization_endpoint: `${issuer}/authorize`,
        response_types_supported: ["code", "token"],
        code_challenge_methods_supported: ["S256"],
      })
    }),
  )
})
