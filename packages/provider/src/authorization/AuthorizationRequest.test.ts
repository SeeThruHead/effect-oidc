import { assert, describe, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import { codeOf, InvalidRequest } from "../endpoint/OAuthError.ts"
import { Parameters } from "../endpoint/Parameters.ts"
import * as Features from "../feature/Features.ts"
import { ClientId, CodeChallenge, Subject } from "../identifier/Ids.ts"
import {
  callback,
  clientWith,
  publicClient,
  scopesNamed,
  type ClientFields,
} from "../testing/Samples.ts"
import { parse, redirectUriOf } from "./AuthorizationRequest.ts"
import { ResponseTypes, type ResponseType } from "./ResponseType.ts"

const code: ResponseType = {
  defaultMode: "query",
  carriesTokens: false,
  needsNonce: false,
  issuesCode: true,
  respond: () => Effect.succeed({}),
}

const Types = Layer.effectDiscard(
  Features.add([
    ResponseTypes.entry("code", code),
    ResponseTypes.entry("id_token token", { ...code, needsNonce: true, issuesCode: false }),
  ]),
).pipe(Layer.provideMerge(Features.Features.layer))

const target = { client: ClientId.make("web"), redirectUri: callback, mode: "query" }

const challenge = CodeChallenge.make("c".repeat(43))

const S256 = { code_challenge: challenge, code_challenge_method: "S256" }

const parsed = Effect.fnUntraced(function* (
  parameters: Readonly<Record<string, string>>,
  client = clientWith(),
) {
  const types = yield* Features.view(ResponseTypes)

  return yield* parse({
    client,
    target,
    parameters: Parameters.make({ response_type: "code", ...parameters }),
    scopes: scopesNamed("openid email profile offline_access"),
    types,
    subjectOf: (hint) =>
      hint === "ada's"
        ? Effect.succeed(Subject.make("ada"))
        : new InvalidRequest({ description: "whose?" }),
  })
})

const refusal = (parameters: Readonly<Record<string, string>>, client = clientWith()) =>
  Effect.map(Effect.flip(parsed(parameters, client)), codeOf)

const scopesOf = Effect.fnUntraced(function* (
  scope: string,
  client: Partial<ClientFields> = {},
  parameters: Readonly<Record<string, string>> = {},
) {
  const { scopes } = yield* parsed({ scope, ...parameters }, clientWith(client))

  return scopes
})

const going = (parameters: Readonly<Record<string, string>>) =>
  redirectUriOf(clientWith(), Parameters.make({ ...parameters }), (uri) => uri === callback)

layer(Types)("an authorization request", (it) => {
  it.effect("needs little", () =>
    Effect.gen(function* () {
      const request = yield* parsed({})

      assert.deepStrictEqual(request, {
        client: ClientId.make("web"),
        responseType: "code",
        target,
        scopes: [],
        prompts: [],
      })
    }),
  )

  it.effect("keeps all it says", () =>
    Effect.gen(function* () {
      const request = yield* parsed({
        ...S256,
        scope: "openid email",
        prompt: "login consent",
        nonce: "n",
        max_age: "60",
        login_hint: "ada",
        ui_locales: "fr en",
        acr_values: "1 2",
        display: "popup",
        id_token_hint: "ada's",
        claims: '{"userinfo":{"name":null}}',
        state: "elsewhere",
      })

      assert.deepStrictEqual(request, {
        client: ClientId.make("web"),
        responseType: "code",
        target,
        scopes: scopesNamed("openid email"),
        prompts: ["login", "consent"],
        nonce: "n",
        maxAge: 60,
        loginHint: "ada",
        uiLocales: "fr en",
        acrValues: "1 2",
        display: "popup",
        subject: Subject.make("ada"),
        claims: { userinfo: { name: null } },
        challenge,
      })
    }),
  )

  it.effect("may ask that nothing is asked", () =>
    Effect.gen(function* () {
      const { prompts } = yield* parsed({ prompt: "none" })

      assert.deepStrictEqual(prompts, ["none"])
    }),
  )

  describe("is refused", () => {
    it.effect.each([
      ["with a request object", { request: "x" }, "request_not_supported"],
      ["with a request URI", { request_uri: "x" }, "request_uri_not_supported"],
      ["with a registration", { registration: "x" }, "registration_not_supported"],
      ["for a response nobody has", { response_type: "magic" }, "unsupported_response_type"],
      [
        "for a response the client may not have",
        { response_type: "token id_token" },
        "unauthorized_client",
      ],
      ["with a prompt that is none", { prompt: "maybe" }, "invalid_request"],
      ["with no prompt and another", { prompt: "none login" }, "invalid_request"],
      ["with an age below nothing", { max_age: "-1" }, "invalid_request"],
      ["with an age that is no number", { max_age: "old" }, "invalid_request"],
      ["with half a second", { max_age: "1.5" }, "invalid_request"],
      ["with claims that are no JSON", { claims: "{" }, "invalid_request"],
      ["with a hint of nobody", { id_token_hint: "x" }, "invalid_request"],
      ["with a challenge that is none", { ...S256, code_challenge: "short" }, "invalid_request"],
      ["with a plain challenge", { ...S256, code_challenge_method: "plain" }, "invalid_request"],
      ["with a challenge of no method", { code_challenge: challenge }, "invalid_request"],
      ["with a method of no challenge", { code_challenge_method: "S256" }, "invalid_request"],
    ] as const)(
      "%s",
      Effect.fn(function* ([, parameters, expected]) {
        assert.strictEqual(yield* refusal(parameters), expected)
      }),
    )

    it.effect("without a response type", () =>
      Effect.gen(function* () {
        const types = yield* Features.view(ResponseTypes)
        const error = yield* Effect.flip(
          parse({
            client: clientWith(),
            target,
            parameters: Parameters.make({}),
            scopes: [],
            types,
            subjectOf: () => Effect.succeed(Subject.make("ada")),
          }),
        )

        assert.deepInclude(error, { description: "response_type is required" })
      }),
    )

    it.effect("without a nonce when an ID token comes with it", () =>
      Effect.gen(function* () {
        const client = publicClient({ responseTypes: ["id_token token"] })
        const response_type = "token id_token"
        const without = yield* refusal({ response_type }, client)
        const { responseType } = yield* parsed({ response_type, nonce: "n" }, client)

        assert.strictEqual(without, "invalid_request")
        assert.strictEqual(responseType, "id_token token")
      }),
    )

    it.effect("without a challenge when the client needs one for a code", () =>
      Effect.gen(function* () {
        const without = yield* refusal({}, publicClient())
        const request = yield* parsed(S256, publicClient())

        assert.strictEqual(without, "invalid_request")
        assert.strictEqual(request.challenge, challenge)
      }),
    )
  })

  describe("is granted", () => {
    it.effect("only scopes that are known, and the client may have", () =>
      Effect.gen(function* () {
        const usual = yield* scopesOf('openid email unknown phone "')
        const narrow = yield* scopesOf("openid email", { scopes: scopesNamed("email phone") })

        assert.deepStrictEqual(usual, scopesNamed("openid email"))
        assert.deepStrictEqual(narrow, scopesNamed("email"))
      }),
    )

    it.effect("no work offline unless the person is asked, or the app is on their device", () =>
      Effect.gen(function* () {
        const scope = "openid offline_access"
        const unasked = yield* scopesOf(scope)
        const asked = yield* scopesOf(scope, {}, { prompt: "consent" })
        const unable = yield* scopesOf(
          scope,
          { grantTypes: ["authorization_code"] },
          { prompt: "consent" },
        )
        const native = yield* parsed({ scope, ...S256 }, publicClient())

        assert.deepStrictEqual(unasked, scopesNamed("openid"))
        assert.deepStrictEqual(asked, scopesNamed(scope))
        assert.deepStrictEqual(unable, scopesNamed("openid"))
        assert.deepStrictEqual(native.scopes, scopesNamed(scope))
      }),
    )
  })

  it.effect("goes back only where the client may be", () =>
    Effect.gen(function* () {
      const uri = yield* going({ redirect_uri: callback })
      const errors = yield* Effect.all([
        Effect.flip(going({})),
        Effect.flip(going({ redirect_uri: "https://evil.example" })),
        Effect.flip(going({ redirect_uri: "not a uri" })),
      ])

      assert.strictEqual(uri, callback)
      assert.deepStrictEqual(
        errors.map(({ description }) => description),
        [
          "redirect_uri is required",
          "redirect_uri is not registered for The web app",
          "redirect_uri is not registered for The web app",
        ],
      )
    }),
  )
})
