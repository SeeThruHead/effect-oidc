import { Client } from "@effect-oidc/provider/client/Client"
import {
  AuthorizationCode,
  CodeChallenge,
  CodeVerifier,
  Scope,
} from "@effect-oidc/provider/identifier/Ids"
import * as Parameters from "@effect-oidc/provider/endpoint/Parameters"
import { decide } from "@effect-oidc/provider/rule/Rule"
import {
  Issuer,
  RedirectUri,
  WebUrl,
  matchesRedirectUri,
} from "@effect-oidc/provider/identifier/Uris"
import { signIn } from "@effect-oidc/provider/interaction/SignInPolicy"
import { assert, describe, it } from "@effect/vitest"
import { Effect, Exit, Schema } from "effect"

const accepts = (schema: Schema.ConstraintDecoder<unknown>, value: unknown): boolean =>
  Exit.isSuccess(Schema.decodeUnknownExit(schema)(value))

const urlSafe = (length: number) =>
  Schema.String.check(Schema.isPattern(new RegExp(`^[A-Za-z0-9_-]{${length}}$`)))

const within = (minimum: number, maximum: number) =>
  Schema.Int.check(Schema.isBetween({ minimum, maximum }))

describe("constructors", () => {
  it.prop(
    "a secret is exactly 43 URL-safe characters",
    [urlSafe(43), urlSafe(42)],
    ([full, short]) => {
      assert.isTrue(accepts(AuthorizationCode, full))
      assert.isTrue(accepts(CodeChallenge, full))
      assert.isFalse(accepts(AuthorizationCode, short))
      assert.isFalse(accepts(AuthorizationCode, `${full}a`))
    },
  )

  it.prop("a verifier is 43 to 128 unreserved characters", [within(0, 200)], ([length]) => {
    assert.strictEqual(accepts(CodeVerifier, "~".repeat(length)), length >= 43 && length <= 128)
  })

  it.prop("a scope has no space, quote or backslash", [Schema.NonEmptyString], ([text]) => {
    const valid = /^[\x21\x23-\x5b\x5d-\x7e]+$/.test(text)

    assert.strictEqual(accepts(Scope, text), valid)
  })

  it.prop("no redirect URI carries a fragment", [urlSafe(5), urlSafe(5)], ([path, fragment]) => {
    assert.isTrue(accepts(RedirectUri, `https://app.example/${path}`))
    assert.isFalse(accepts(RedirectUri, `https://app.example/${path}#${fragment}`))
  })

  it.each([
    "https://app.example/cb",
    "http://localhost:3000/cb",
    "http://127.0.0.1/cb",
    "http://[::1]:8080/cb",
    "com.example.app:/cb",
  ])("%s is a redirect URI", (uri) => {
    assert.isTrue(accepts(RedirectUri, uri))
  })

  it.each([
    "",
    "/cb",
    "http://app.example/cb",
    "https://user:pass@app.example/cb",
    "https://user@app.example/cb",
    "https://app.example/c b",
    "javascript:alert(1)",
    "data:text/html,x",
    "myapp:/cb",
    "https://app.example/é",
    "https://:pass@app.example/cb",
  ])("%s is not a redirect URI", (uri) => {
    assert.isFalse(accepts(RedirectUri, uri))
  })

  it.each([
    ["https://op.example", true],
    ["https://op.example/tenant", true],
    ["http://localhost:8080", true],
    ["http://op.example", false],
    ["https://op.example/", false],
    ["https://op.example?x=1", false],
    ["https://op.example#x", false],
    ["op.example", false],
  ] as const)("issuer %s is %s", (value, valid) => {
    assert.strictEqual(accepts(Issuer, value), valid)
  })

  it("a web URL is https", () => {
    assert.isTrue(accepts(WebUrl, "https://app.example/logo.png"))
    assert.isFalse(accepts(WebUrl, "ftp://app.example"))
  })

  it("only a confidential web client may waive PKCE", () => {
    const client = {
      id: "x",
      name: "X",
      redirectUris: [],
      grantTypes: [],
      responseTypes: [],
      scopes: [],
      consent: "Required",
      idTokenAlgorithm: "RS256",
      metadata: {},
    }
    const confidential = { _tag: "Confidential", method: "client_secret_basic", secrets: [] }
    const allowed = (application: string, authentication: object, pkce: string) =>
      accepts(Client, { ...client, application, authentication, pkce })

    assert.isTrue(allowed("Web", confidential, "Optional"))
    assert.isTrue(allowed("Native", { _tag: "Public" }, "Required"))
    assert.isFalse(allowed("Web", { _tag: "Public" }, "Optional"))
    assert.isFalse(allowed("Native", confidential, "Optional"))
  })
})

describe("redirect matching", () => {
  const port = within(1024, 65_535)

  it.prop("a native loopback address matches on any port", [port, port], ([one, two]) => {
    const registered = RedirectUri.make(`http://127.0.0.1:${one}/cb?a=1`)
    const requested = RedirectUri.make(`http://127.0.0.1:${two}/cb?a=1`)
    const matches = (native: boolean) => matchesRedirectUri({ registered, requested, native })

    assert.isTrue(matches(true))
    assert.strictEqual(matches(false), one === two)
  })

  it.prop("https never matches on another port", [port, port], ([one, two]) => {
    const registered = RedirectUri.make(`https://127.0.0.1:${one}/cb`)
    const requested = RedirectUri.make(`https://127.0.0.1:${two}/cb`)

    assert.strictEqual(matchesRedirectUri({ registered, requested, native: true }), one === two)
  })
})

describe("parameters", () => {
  const pairs = Schema.Array(Schema.Tuple([urlSafe(1), Schema.String]))

  it.effect.prop(
    "a set is refused exactly when a name repeats, and empty values are dropped",
    [pairs],
    Effect.fnUntraced(function* ([given]) {
      const exit = yield* Effect.exit(Parameters.fromPairs(given))
      const repeats = new Set(given.map(([key]) => key)).size < given.length

      assert.strictEqual(Exit.isFailure(exit), repeats)
      if (Exit.isSuccess(exit))
        assert.sameMembers(
          Object.keys(exit.value),
          given.filter(([, value]) => value !== "").map(([key]) => key),
        )
    }),
  )

  it.effect.prop(
    "a description never carries a character OAuth forbids",
    [Schema.String],
    Effect.fnUntraced(function* ([text]) {
      const parameters = yield* Parameters.fromPairs([["n", `x${text}`]])
      const error = yield* Effect.flip(
        Parameters.decode(Schema.Struct({ n: Schema.Literal("never") }))(parameters),
      )

      assert.match(error.description, /^[\x20-\x21\x23-\x5b\x5d-\x7e]*$/)
    }),
  )
})

describe("sign-in policy", () => {
  it.prop(
    "prompt=none never asks, and nobody proceeds without a session and consent",
    [
      Schema.Struct({
        signedIn: Schema.Boolean,
        tooOld: Schema.Boolean,
        otherSubject: Schema.Boolean,
        promptNone: Schema.Boolean,
        promptLogin: Schema.Boolean,
        promptSelect: Schema.Boolean,
        promptConsent: Schema.Boolean,
        loginDone: Schema.Boolean,
        selectDone: Schema.Boolean,
        consentDone: Schema.Boolean,
        consentCovers: Schema.Boolean,
      }),
    ],
    ([facts]) => {
      const { outcome } = decide(signIn, facts)

      if (facts.promptNone && !facts.promptSelect) assert.notInclude(outcome, "Ask")
      if (outcome !== "Proceed") return
      assert.isTrue(facts.signedIn && facts.consentCovers && !facts.otherSubject)
      assert.isTrue(facts.loginDone || !(facts.promptLogin || facts.tooOld))
    },
  )
})
