import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Context, DateTime, Effect, Layer, Option, Ref, Schema } from "effect"
import { TestClock } from "effect/testing"
import { Authorization, type Attempt } from "../authorization/Authorization.ts"
import { Continuations } from "../authorization/Continuations.ts"
import { extensionEntry } from "../authorization/RequestExtensions.ts"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import { Endpoints, Reply, answer } from "../endpoint/Endpoint.ts"
import { AccessDenied, InvalidClient, InvalidScope } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import { BrowserToken, ClientId } from "../identifier/Ids.ts"
import { RedirectUri } from "../identifier/Uris.ts"
import { nothingPerformed } from "../interaction/Interaction.ts"
import { Sessions } from "../session/Sessions.ts"
import * as Failing from "../testing/Failing.ts"
import * as Installed from "../testing/Installed.ts"
import * as Issuing from "../testing/Issuing.ts"
import { ada, callWith, clientWith, issuer, scopesNamed } from "../testing/Samples.ts"
import { DeviceGrant } from "./DeviceGrant.ts"
import { DeviceCodeUnknown, Devices, GRANT_TYPE, shownCode, userCodeFrom } from "./Devices.ts"

class Asked extends Context.Service<Asked, Ref.Ref<ReadonlyArray<Attempt>>>()(
  "@effect-oidc/provider/device/test/Asked",
) {
  static readonly layer = Layer.effect(Asked, Ref.make<ReadonlyArray<Attempt>>([]))
}

const Recording = Layer.effect(
  Authorization,
  Effect.map(Asked, (attempts) =>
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

const tv = clientWith({
  id: ClientId.make("tv"),
  grantTypes: [GRANT_TYPE, "refresh_token"],
  scopes: scopesNamed("openid email offline_access unlisted"),
})

const brief = clientWith({ ...tv, id: ClientId.make("brief"), grantTypes: [GRANT_TYPE] })

const clients = [tv, brief, clientWith()]

const Authenticated = Layer.mock(ClientAuthentication, {
  authenticate: ({ parameters }) =>
    Effect.mapError(
      Effect.fromOption(
        Option.fromUndefinedOr(clients.find(({ id }) => id === parameters["client_id"])),
      ),
      () => new InvalidClient({ description: "who?" }),
    ),
})

const Extra = Layer.effectDiscard(
  Features.add([
    extensionEntry({
      name: "amount",
      asksEveryTime: true,
      describe: () => [],
      read: ({ parameters }) =>
        parameters["amount"] === "refused"
          ? new InvalidScope({ description: "too much" })
          : Effect.succeed(Option.fromUndefinedOr(parameters["amount"])),
    }),
  ]),
)

const Live = DeviceGrant.layer.pipe(
  Layer.provideMerge(
    Layer.mergeAll(Recording, Authenticated, Sessions.layer, Extra).pipe(
      Layer.provideMerge(Asked.layer),
    ),
  ),
  Layer.provideMerge(Issuing.layer({ clients })),
  Layer.provide(BunCrypto.layer),
)

const Started = Schema.Struct({
  device_code: Schema.String,
  user_code: Schema.String,
  verification_uri: Schema.String,
  verification_uri_complete: Schema.String,
  expires_in: Schema.Int,
  interval: Schema.Int,
})

const decodeStarted = Schema.decodeUnknownEffect(Started)

const replied = (parameters: Readonly<Record<string, string>>) =>
  Installed.replyOf("device_authorization", callWith({ client_id: "tv", ...parameters }))

const started = Effect.fnUntraced(function* (parameters: Readonly<Record<string, string>> = {}) {
  const reply = yield* replied({ scope: "openid email", ...parameters })

  return yield* decodeStarted(Reply.guards.Document(reply) ? reply.body : reply)
})

const verified = Effect.fnUntraced(function* (
  code: string,
  changes: Partial<Parameters<Devices["Service"]["verify"]>[0]> = {},
) {
  const devices = yield* Devices
  const attempts = yield* Asked
  yield* Ref.set(attempts, [])
  const answered = yield* devices.verify({
    code: userCodeFrom(code),
    browser: Option.none(),
    session: Option.none(),
    ...changes,
  })
  const [attempt] = yield* Ref.get(attempts)

  return { answered, attempt: Option.getOrThrow(Option.fromUndefinedOr(attempt)) }
})

const keyOf = ({ request }: Attempt): string => request.target.continuation?.key ?? ""

const continued = Installed.entry(Continuations, "device")

const granted = Effect.fnUntraced(function* (code: string) {
  const { attempt } = yield* verified(code)
  const { granted: proceed } = yield* continued
  const grant = yield* Issuing.opened("openid email", { client: tv.id })

  return yield* proceed(keyOf(attempt), grant)
})

const polled = (device_code: string, client = tv) =>
  Issuing.exchanged(GRANT_TYPE, client, { device_code })

const refusal = (device_code: string, client = tv) =>
  Issuing.refused(GRANT_TYPE, client, { device_code })

layer(Live)("a device", (test) => {
  test.effect("is told what to show, where to send the person and how often to ask", () =>
    Effect.gen(function* () {
      const reply = yield* started()

      assert.match(reply.device_code, /^[A-Za-z0-9_-]{43}$/)
      assert.match(reply.user_code, /^[B-DF-HJ-NP-TV-XZ]{4}-[B-DF-HJ-NP-TV-XZ]{4}$/)
      assert.deepInclude(reply, {
        verification_uri: `${issuer}/device`,
        verification_uri_complete: `${issuer}/device?user_code=${reply.user_code}`,
        expires_in: 600,
        interval: 5,
      })
    }),
  )

  test.effect("is never told the same twice", () =>
    Effect.gen(function* () {
      const replies = yield* Effect.forEach(Array.from({ length: 20 }), () => started())
      const codes = replies.flatMap(({ device_code, user_code }) => [device_code, user_code])

      assert.strictEqual(new Set(codes).size, 40)
    }),
  )

  test.effect("asks for what its app may have, and is known here", () =>
    Effect.gen(function* () {
      const scopes = Effect.fnUntraced(function* (parameters: Readonly<Record<string, string>>) {
        const { user_code } = yield* started(parameters)
        const { attempt } = yield* verified(user_code)

        return attempt.request.scopes
      })
      const scope = "openid phone unlisted offline_access"

      assert.deepStrictEqual(yield* scopes({ scope }), scopesNamed("openid offline_access"))
      assert.deepStrictEqual(yield* scopes({ scope, client_id: "brief" }), scopesNamed("openid"))
      assert.deepStrictEqual(yield* scopes({ scope: "" }), [])
    }),
  )

  test.effect.each([
    ["by nobody", { client_id: "nobody" }, "invalid_client"],
    ["by an app that may not use one", { client_id: "web" }, "unauthorized_client"],
    ["with something that is refused", { amount: "refused" }, "invalid_scope"],
  ] as const)(
    "is not started %s",
    Effect.fn(function* ([, parameters, code]) {
      const reply = yield* replied(parameters)

      assert.strictEqual(reply._tag, "Failed")
      assert.deepInclude(reply, { code, scheme: "Basic" })
    }),
  )

  test.effect("is not started while the records are down", () =>
    Effect.gen(function* () {
      const reply = yield* Failing.during("insert devices", replied({}))

      assert.deepInclude(reply, { code: "server_error" })
    }),
  )

  test.effect("is announced", () =>
    Effect.gen(function* () {
      const endpoint = yield* Installed.entry(Endpoints, "device_authorization")

      assert.deepInclude(endpoint, { methods: ["POST"], crossOrigin: true })
      assert.deepStrictEqual(yield* Installed.announced("device_authorization"), {
        device_authorization_endpoint: `${issuer}/device_authorization`,
      })
    }),
  )
})

layer(Live)("a person with a device's code", (test) => {
  test.effect("is asked to agree, as for any app", () =>
    Effect.gen(function* () {
      const sessions = yield* Sessions
      const at = yield* DateTime.now
      const { session, token } = yield* sessions.start({ account: ada.id, at })
      const browser = BrowserToken.make("b".repeat(43))
      const { user_code } = yield* started({ amount: "5" })
      const { answered, attempt } = yield* verified(user_code, {
        browser: Option.some(browser),
        session: Option.some(token),
      })

      assert.deepStrictEqual(attempt, {
        client: tv,
        request: {
          client: tv.id,
          responseType: GRANT_TYPE,
          target: {
            client: tv.id,
            redirectUri: RedirectUri.make(`${issuer}/device`),
            mode: "query",
            continuation: { name: "device", key: keyOf(attempt) },
          },
          scopes: scopesNamed("openid email"),
          prompts: ["consent"],
          extensions: { amount: "5" },
        },
        performed: nothingPerformed,
        browser,
        session: Option.some(session),
      })
      assert.strictEqual(answered.browser, browser)
      assert.deepInclude(answered.reply, { location: "/advanced" })
    }),
  )

  test.effect("has a browser that is known from then on", () =>
    Effect.gen(function* () {
      const { user_code } = yield* started()
      const { answered, attempt } = yield* verified(user_code)

      assert.match(attempt.browser, /^[A-Za-z0-9_-]{43}$/)
      assert.strictEqual(answered.browser, attempt.browser)
      assert.deepStrictEqual(attempt.session, Option.none())
    }),
  )

  test.effect("is told when the code is not right, was answered or has run out", () =>
    Effect.gen(function* () {
      const fresh = yield* started()
      const answeredOne = yield* started()
      yield* granted(answeredOne.user_code)
      const before = yield* Effect.all([
        Effect.flip(verified("BBBB-BBBB")),
        Effect.flip(verified("not a code")),
        Effect.flip(verified(answeredOne.user_code)),
      ])
      yield* TestClock.adjust("10 minutes")
      const after = yield* Effect.flip(verified(fresh.user_code))

      ;[...before, after].map(({ _tag }) => assert.strictEqual(_tag, "DeviceCodeUnknown"))
      assert.include(new DeviceCodeUnknown().message, "try again")
    }),
  )

  test.effect("is told when the app is gone", () =>
    Effect.gen(function* () {
      const { user_code } = yield* started()
      const gone = yield* Effect.flip(Failing.during("no clients", verified(user_code)))

      assert.strictEqual(gone._tag, "DeviceCodeUnknown")
    }),
  )

  test.effect("has to wait while the records are down", () =>
    Effect.gen(function* () {
      const { user_code } = yield* started()
      const errors = yield* Effect.all([
        Effect.flip(Failing.during("find device-user-codes", verified(user_code))),
        Effect.flip(Failing.during("clients", verified(user_code))),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "DevicesUnavailable"))
    }),
  )

  test.effect("ends on a page that says what became of it", () =>
    Effect.gen(function* () {
      const { device_code, user_code } = yield* started()
      const other = yield* started()
      const { attempt } = yield* verified(user_code)
      const { attempt: otherAttempt } = yield* verified(other.user_code)
      const { granted: proceed, refused } = yield* continued
      const grant = yield* Issuing.opened("openid", { client: tv.id })
      const allowed = yield* proceed(keyOf(attempt), grant)
      const late = yield* proceed(keyOf(attempt), grant)
      const no = new AccessDenied({ description: "no" })
      const denied = yield* refused(keyOf(otherAttempt), no)
      const unheard = yield* Failing.during("find devices", refused(keyOf(otherAttempt), no))
      const broken = yield* Effect.flip(
        Failing.during("find devices", proceed(keyOf(attempt), grant)),
      )

      assert.deepStrictEqual(
        [allowed, late, denied, unheard].map((reply) =>
          Reply.guards.Redirect(reply) ? reply.location : "",
        ),
        ["allowed", "late", "denied", "denied"].map((end) => `${issuer}/device/${end}`),
      )
      assert.strictEqual(broken._tag, "ServerError")
      assert.strictEqual(yield* refusal(other.device_code), "AccessDenied")
      assert.isString(device_code)
    }),
  )
})

layer(Live)("a device that asks", (test) => {
  test.effect("waits until somebody agrees, and then has its tokens, once", () =>
    Effect.gen(function* () {
      const { device_code, user_code } = yield* started()
      const waiting = yield* refusal(device_code)
      const tooSoon = yield* refusal(device_code)
      yield* granted(user_code)
      yield* TestClock.adjust("30 seconds")
      const response = yield* polled(device_code)
      const again = yield* refusal(device_code)

      assert.deepStrictEqual(
        [waiting, tooSoon, again],
        ["AuthorizationPending", "SlowDown", "InvalidGrant"],
      )
      assert.deepStrictEqual(response.scope, scopesNamed("openid email"))
    }),
  )

  test.effect("must be of the app that started", () =>
    Effect.gen(function* () {
      const { device_code, user_code } = yield* started()
      yield* granted(user_code)

      assert.strictEqual(yield* refusal(device_code, brief), "InvalidGrant")
      assert.strictEqual(yield* refusal("x"), "InvalidGrant")
      assert.strictEqual(yield* refusal(`${device_code}x`), "InvalidGrant")
      assert.strictEqual(yield* refusal(`x${device_code}`), "InvalidGrant")
      assert.strictEqual(yield* Issuing.refused(GRANT_TYPE, tv, {}), "InvalidRequest")
    }),
  )

  test.effect("has to wait while the records are down", () =>
    Effect.gen(function* () {
      const { device_code } = yield* started()
      const tag = yield* Failing.during("find devices", refusal(device_code))

      assert.strictEqual(tag, "ServerError")
    }),
  )
})

describe("a code as a person types it", () => {
  it.each(["bcdf-ghjk", "BCDFGHJK", " b c d f g h j k ", "BCDF GHJK"])("%o is a code", (typed) => {
    const code = userCodeFrom(typed)

    assert.deepStrictEqual(Option.map(code, shownCode), Option.some("BCDF-GHJK"))
  })

  it.each(["", "BCDF", "ABCD-EFGH", "BCDFGHJKL"])("%o is none", (typed) => {
    assert.deepStrictEqual(userCodeFrom(typed), Option.none())
  })
})
