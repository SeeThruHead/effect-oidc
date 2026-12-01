import * as Features from "@effect-oidc/provider/feature/Features"
import { Approvers, ApproversUnavailable } from "@effect-oidc/provider/approval/Approvers"
import { ApprovalGrant } from "@effect-oidc/provider/approval/ApprovalGrant"
import { GRANT_TYPE } from "@effect-oidc/provider/approval/Backchannel"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Pings } from "@effect-oidc/provider/approval/Pings"
import { AccountId, ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Records } from "@effect-oidc/provider/storage/Records"
import * as CoreProvider from "@effect-oidc/provider/Provider"
import { RequestExtensions } from "@effect-oidc/provider/authorization/RequestExtensions"
import { InvalidDpopProof } from "@effect-oidc/provider/endpoint/OAuthError"
import { TokenRules } from "@effect-oidc/provider/token/TokenRules"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { AuthorizationCodeGrant } from "@effect-oidc/provider/authorization-code/AuthorizationCodeGrant"
import * as HttpEndpoints from "@effect-oidc/provider/http/HttpEndpoints"
import { SignedRequests } from "@effect-oidc/provider/signed-requests/SignedRequests"
import { ClientDocuments } from "@effect-oidc/provider/client-documents/ClientDocuments"
import { ClientKeys } from "@effect-oidc/provider/client-documents/ClientKeys"
import * as ApprovalRoutes from "@effect-oidc/provider/pages/ApprovalRoutes"
import { Authenticator } from "@effect-oidc/provider/pages/Authenticator"
import * as InteractionRoutes from "@effect-oidc/provider/pages/InteractionRoutes"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import {
  Context,
  DateTime,
  Effect,
  Layer,
  Option,
  Predicate,
  Redacted,
  Ref,
  Schema,
  Struct,
} from "effect"
import { Digest } from "effect/crypto"
import { Jwk } from "effect/jose"
import { TestClock } from "effect/testing"
import { Site, visitor, type Visitor } from "../support/Browser.ts"
import * as Failing from "@effect-oidc/provider/testing/Failing"
import {
  basic,
  bearer,
  claimsOf,
  interactionOf,
  passTime,
  signIn,
  tokensIn,
  exchange,
  codeIn,
} from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"
import * as Receiver from "@effect-oidc/provider/testing/Receiver"
import { signed } from "../support/Registered.ts"

const { during } = Failing

const { secret, webClient } = Provider

const NOTIFY = "https://till.example/notify"

type Question = { readonly url: string; readonly message: string | undefined }

class Asked extends Context.Service<
  Asked,
  {
    readonly questions: Ref.Ref<ReadonlyArray<Question>>
    readonly signing: Jwk.PrivateKey
    readonly jwk: Schema.Json
  }
>()("@effect-oidc/end-to-end/Asked") {
  static readonly layer = Layer.effect(
    Asked,
    Effect.gen(function* () {
      const pair = yield* Jwk.generateKeyPair({ algorithm: "ES256", kid: "k" })

      return Asked.of({
        questions: yield* Ref.make<ReadonlyArray<Question>>([]),
        signing: yield* Jwk.importPrivate(pair.privateKey, "ES256"),
        jwk: yield* Schema.encodeEffect(Schema.toCodecJson(Jwk.PublicJwk))(pair.publicKey),
      })
    }),
  )
}

const TestApprovers = Layer.effect(
  Approvers,
  Effect.map(Asked, ({ questions }) =>
    Approvers.of({
      find: (hint) => {
        const name = hint._tag === "Login" ? hint.text : hint.subject
        if (name === "broken") return Effect.fail(new ApproversUnavailable({ cause: "down" }))

        return Effect.succeed(
          ["ada", "grace"].includes(name) ? Option.some(AccountId.make(name)) : Option.none(),
        )
      },
      ask: ({ message, url }) => Ref.update(questions, (all) => [...all, { message, url }]),
    }),
  ),
)

const till: Partial<Provider.ClientFields> = { grantTypes: [GRANT_TYPE, "refresh_token"] }

const pushing = {
  backchannel_token_delivery_mode: "push",
  backchannel_client_notification_endpoint: NOTIFY,
}

const Unlucky = Layer.effectDiscard(
  Features.add([
    TokenRules.entry("unlucky", ({ client }) =>
      client.id === "unlucky"
        ? Effect.fail(new InvalidDpopProof({ description: "never" }))
        : Effect.succeed({}),
    ),
  ]),
)

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    const { jwk } = yield* Asked

    return ClientRegistry.layerStatic([
      yield* webClient("till", secret, { ...till, metadata: { jwks: { keys: [jwk] } } }),
      yield* webClient("brief", secret, { grantTypes: [GRANT_TYPE] }),
      yield* webClient("pinged", secret, {
        ...till,
        metadata: {
          backchannel_token_delivery_mode: "ping",
          backchannel_client_notification_endpoint: NOTIFY,
        },
      }),
      yield* webClient("pushed", secret, { ...till, metadata: pushing }),
      yield* webClient("unlucky", secret, { ...till, metadata: pushing }),
      yield* webClient("bound", secret, {
        ...till,
        metadata: { ...pushing, dpop_bound_access_tokens: true },
      }),
      yield* webClient("web", secret),
      yield* webClient("open", secret, {
        ...till,
        authentication: { _tag: "Public" },
        pkce: "Required",
      }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer))

const Passwords = Layer.succeed(
  Authenticator,
  Authenticator.of({
    check: ({ password, username }) =>
      Effect.succeed(
        Redacted.value(password) === "right"
          ? Option.some({ account: AccountId.make(username) })
          : Option.none(),
      ),
  }),
)

const featuresWith = (full: boolean) =>
  Layer.unwrap(
    Effect.gen(function* () {
      const faults = Layer.succeed(Failing.Faults, yield* Failing.Faults)
      const asked = Layer.succeed(Asked, yield* Asked)
      const registry = Clients.pipe(Layer.provide(asked), Layer.provide(BunCrypto.layer))

      return Layer.mergeAll(
        AuthorizationCodeGrant.layer,
        (full
          ? ApprovalGrant.layer({ push: true, requestAlgorithms: ["ES256"] })
          : ApprovalGrant.layer()
        ).pipe(Layer.provide(TestApprovers), Layer.provide(asked)),
        full ? SignedRequests.layer() : Layer.empty,
        Unlucky,
      ).pipe(
        Layer.provide(ClientKeys.layer),
        Layer.provide(ClientDocuments.layer),
        Layer.provideMerge(Receiver.layer),
        Layer.provideMerge(CoreProvider.layer),
        Layer.provideMerge(
          Provider.Foundation({
            records: Failing.records.pipe(Layer.provide(faults)),
            registry: Failing.clients(registry).pipe(Layer.provide(faults)),
          }),
        ),
      )
    }),
  ).pipe(
    Layer.provideMerge(Failing.Faults.layer),
    Layer.provideMerge(Asked.layer),
    Layer.provide(BunCrypto.layer),
  )

const siteWith = (full: boolean) => {
  const features = featuresWith(full)
  type Served = Layer.Success<typeof features>

  return Layer.unwrap(
    Effect.map(Effect.context<Pages | Served>(), (context) =>
      Site.serving(
        Layer.mergeAll(HttpEndpoints.layer, InteractionRoutes.layer, ApprovalRoutes.layer).pipe(
          Layer.provide(InteractionRoutes.layerOptions({ stateCookie: false })),
          Layer.provide(Passwords),
          Layer.provide(Layer.succeedContext(context)),
        ),
      ),
    ),
  ).pipe(Layer.provide(Pages.layer), Layer.provideMerge(features))
}

const decodeStarted = Schema.decodeUnknownEffect(
  Schema.Struct({ auth_req_id: Schema.String, expires_in: Schema.Int, interval: Schema.Int }),
)

const decodeTold = Schema.decodeEffect(Schema.fromJsonString(Schema.JsonObject))

const ask = (by: Visitor, changes: Readonly<Record<string, string>> = {}, client = "till") =>
  by.post(
    "/backchannel_authentication",
    { scope: "openid email", login_hint: "ada", ...changes },
    basic(client, secret),
  )

const started = Effect.fnUntraced(function* (
  by: Visitor,
  changes: Readonly<Record<string, string>> = {},
  client = "till",
) {
  const reply = yield* ask(by, changes, client)

  return yield* decodeStarted(reply.json)
})

const lastQuestion = Effect.gen(function* () {
  const { questions } = yield* Asked
  const all = yield* Ref.get(questions)

  return yield* Effect.fromOption(Option.fromUndefinedOr(all.at(-1)))
})

const opened = Effect.fnUntraced(function* (by: Visitor) {
  const { url } = yield* lastQuestion

  return yield* by.get(new URL(url).pathname)
})

const signedIn = Effect.fnUntraced(function* (by: Visitor, username = "ada") {
  const page = yield* opened(by)

  return yield* by.post(`${interactionOf(page)}/sign-in`, { username, password: "right" })
})

const allowed = Effect.fnUntraced(function* (by: Visitor) {
  const page = yield* signedIn(by)

  return yield* by.send(`${interactionOf(page)}/consent`, {
    method: "POST",
    body: new URLSearchParams([
      ["scope", "openid"],
      ["scope", "email"],
      ["scope", "offline_access"],
    ]),
  })
})

const poll = (by: Visitor, auth_req_id: string, client = "till") =>
  by.post("/token", { grant_type: GRANT_TYPE, auth_req_id }, basic(client, secret))

const requestClaims = Effect.map(DateTime.now, (now) => {
  const seconds = DateTime.toEpochMillis(now) / 1000

  return {
    iss: "till",
    aud: Provider.issuer,
    iat: seconds,
    nbf: seconds,
    exp: seconds + 60,
    jti: "one",
    scope: "openid",
    login_hint: "grace",
  }
})

const wait = TestClock.adjust("6 seconds")

layer(siteWith(true))("a request answered on the person's own device", (it) => {
  it.effect("gives the app its tokens once, after the person allows it", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const ada = yield* visitor
      const { auth_req_id, expires_in, interval } = yield* started(shop, {
        scope: "openid email offline_access",
        binding_message: "Order <7>",
      })
      const before = yield* poll(shop, auth_req_id)
      const hasty = yield* poll(shop, auth_req_id)
      const question = yield* lastQuestion
      const page = yield* signedIn(ada)
      const shown = yield* ada.get(interactionOf(page))
      const done = yield* ada.send(`${interactionOf(page)}/consent`, {
        method: "POST",
        body: new URLSearchParams([
          ["scope", "openid"],
          ["scope", "email"],
          ["scope", "offline_access"],
        ]),
      })
      const thanks = yield* ada.get(done.location.pathname)
      yield* TestClock.adjust("20 seconds")
      const reply = yield* poll(shop, auth_req_id)
      const tokens = yield* tokensIn(reply.json)
      const info = yield* shop.get("/userinfo", bearer(tokens.access_token))
      yield* TestClock.adjust("20 seconds")
      const again = yield* poll(shop, auth_req_id)

      assert.deepStrictEqual([expires_in, interval], [600, 5])
      assert.include(before.json, { error: "authorization_pending" })
      assert.include(hasty.json, { error: "slow_down" })
      assert.strictEqual(question.message, "Order <7>")
      assert.include(shown.body, "Message: Order &#60;7&#62;")
      assert.include(thanks.body, "You allowed it")
      assert.include(info.json, { email: "ada@example.com" })
      assert.isString(tokens.id_token)
      assert.isString(tokens.refresh_token)
      assert.include(again.json, { error: "invalid_grant" })
    }),
  )

  it.effect("gives nothing to another app, or before anybody answers", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const ada = yield* visitor
      const { auth_req_id } = yield* started(shop)
      yield* allowed(ada)
      yield* wait
      const other = yield* poll(shop, auth_req_id, "brief")
      const unknown = yield* poll(shop, "a".repeat(43))
      const short = yield* poll(shop, "short")
      const own = yield* poll(shop, auth_req_id)

      assert.include(other.json, { error: "invalid_grant" })
      assert.include(unknown.json, { error: "invalid_grant" })
      assert.include(short.json, { error: "invalid_grant" })
      assert.strictEqual(own.status, 200)
    }),
  )

  it.effect("is refused when the person says no", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const ada = yield* visitor
      const { auth_req_id } = yield* started(shop)
      const page = yield* signedIn(ada)
      const done = yield* ada.post(`${interactionOf(page)}/deny`, {})
      const shown = yield* ada.get(done.location.pathname)
      yield* wait
      const reply = yield* poll(shop, auth_req_id)
      const again = yield* opened(ada)

      assert.include(shown.body, "You did not allow it")
      assert.include(reply.json, { error: "access_denied" })
      assert.strictEqual(again.status, 404)
    }),
  )

  it.effect("is answered once, however often it is opened", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const ada = yield* visitor
      const { auth_req_id } = yield* started(shop)
      const first = yield* signedIn(ada)
      const second = yield* opened(ada)
      yield* ada.post(`${interactionOf(first)}/consent`, { scope: "openid" })
      yield* ada.post(`${interactionOf(second)}/deny`, {})
      yield* wait
      const reply = yield* poll(shop, auth_req_id)

      assert.strictEqual(reply.status, 200)
    }),
  )

  it.effect("is only for the person it is about", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const grace = yield* visitor
      const { auth_req_id } = yield* started(shop)
      const page = yield* signedIn(grace, "grace")
      yield* wait
      const reply = yield* poll(shop, auth_req_id)

      assert.include(page.location.pathname, "/approve/done/denied")
      assert.include(reply.json, { error: "access_denied" })
    }),
  )

  it.effect("runs out, sooner when the app asks for that, and never later than ours", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const ada = yield* visitor
      const long = yield* started(shop, { requested_expiry: "9999" })
      const short = yield* started(shop, { requested_expiry: "30" })
      const page = yield* signedIn(ada)
      yield* TestClock.adjust("31 seconds")
      const late = yield* ada.post(`${interactionOf(page)}/consent`, { scope: "openid" })
      const shown = yield* ada.get(late.location.pathname)
      const reply = yield* poll(shop, short.auth_req_id)
      const gone = yield* opened(ada)

      assert.strictEqual(long.expires_in, 600)
      assert.strictEqual(short.expires_in, 30)
      assert.include(shown.body, "That took too long")
      assert.include(reply.json, { error: "expired_token" })
      assert.strictEqual(gone.status, 404)
    }),
  )

  it.effect("can name the person with an ID token of the app's", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const ada = yield* visitor
      const { auth_req_id } = yield* started(shop)
      yield* allowed(ada)
      yield* wait
      const reply = yield* poll(shop, auth_req_id)
      const { id_token = "" } = yield* tokensIn(reply.json)
      const byToken = { login_hint: "", id_token_hint: id_token }
      const again = yield* ask(shop, byToken)
      const other = yield* ask(shop, byToken, "brief")

      assert.strictEqual(again.status, 200)
      assert.include(other.json, { error: "invalid_request" })
    }),
  )

  it.effect("can be signed", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const { signing } = yield* Asked
      const claims = yield* requestClaims
      const send = (form: Readonly<Record<string, string>>) =>
        shop.post("/backchannel_authentication", form, basic("till", secret))
      const request = yield* signed(signing, claims)
      const lasting = yield* signed(signing, Struct.omit(claims, ["exp"]))
      const misaddressed = yield* signed(signing, { ...claims, aud: "https://other.example" })
      const reply = yield* send({ request })
      const refused = yield* Effect.all([
        send({ request, scope: "openid" }),
        send({ request: lasting }),
        send({ request: misaddressed }),
        send({ request: "a.b.c" }),
        send({ request_uri: "https://app.example/request" }),
      ])

      assert.strictEqual(reply.status, 200)
      assert.deepStrictEqual(
        refused.map(({ json }) => Predicate.hasProperty(json, "error") && json.error),
        refused.map(() => "invalid_request"),
      )
    }),
  )

  it.effect.each([
    [{ scope: "email" }, "invalid_scope"],
    [{ scope: "" }, "invalid_request"],
    [{ login_hint: "" }, "invalid_request"],
    [{ login_hint: "nobody" }, "unknown_user_id"],
    [{ login_hint: "broken" }, "server_error"],
    [{ id_token_hint: "x" }, "invalid_request"],
    [{ login_hint: "", id_token_hint: "x" }, "invalid_request"],
    [{ login_hint: "", login_hint_token: "x" }, "invalid_request"],
    [{ binding_message: "a\nb" }, "invalid_binding_message"],
    [{ binding_message: "a".repeat(129) }, "invalid_binding_message"],
    [{ requested_expiry: "0" }, "invalid_request"],
  ] as const)(
    "with %o is refused as %s",
    Effect.fn(function* ([changes, code]) {
      const shop = yield* visitor
      const reply = yield* ask(shop, changes)

      assert.include(reply.json, { error: code })
    }),
  )

  it.effect("is not for an app that may not ask this way, or cannot prove who it is", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const web = yield* ask(shop, {}, "web")
      const open = yield* shop.post("/backchannel_authentication", {
        client_id: "open",
        scope: "openid",
        login_hint: "ada",
      })

      assert.include(web.json, { error: "unauthorized_client" })
      assert.include(open.json, { error: "unauthorized_client" })
    }),
  )

  it.effect("is not renewed for an app without refresh tokens", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const ada = yield* visitor
      const { auth_req_id } = yield* started(shop, { scope: "openid offline_access" }, "brief")
      yield* allowed(ada)
      yield* wait
      const reply = yield* poll(shop, auth_req_id, "brief")

      assert.notProperty(reply.json, "refresh_token")
    }),
  )

  it.effect("answered by someone already signed in still asks", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const ada = yield* visitor
      yield* signIn(ada)
      yield* started(shop)
      const page = yield* opened(ada)
      const shown = yield* ada.get(interactionOf(page))

      assert.include(shown.body, "Allow The")
    }),
  )

  describe("of an app that wants to be told", () => {
    const token = { client_notification_token: "tell-me" }

    it.effect("needs a token to be told with", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const bare = yield* ask(shop, {}, "pinged")
        const muddled = yield* ask(shop, { client_notification_token: "a b" }, "pinged")

        assert.include(bare.json, { error: "invalid_request" })
        assert.include(muddled.json, { error: "invalid_request" })
      }),
    )

    it.effect.each([
      [401, 1],
      [302, 1],
      [429, 4],
      [503, 4],
    ] as const)(
      "that answers %s is told %s times in five minutes",
      Effect.fn(function* ([status, times]) {
        const shop = yield* visitor
        const ada = yield* visitor
        const { received, statuses } = yield* Receiver.Receiver
        const { auth_req_id } = yield* started(shop, token, "pinged")
        yield* Ref.set(statuses, status)
        yield* allowed(ada)
        yield* passTime(5)
        const all = yield* Ref.get(received)
        yield* Ref.set(statuses, 200)
        yield* passTime(20)
        yield* Ref.set(received, [])

        assert.lengthOf(
          all.filter(({ body }) => body.includes(auth_req_id)),
          times,
        )
      }),
    )

    it.effect("tells it, whatever the answer, and an app that polls is not told", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const ada = yield* visitor
        const { received } = yield* Receiver.Receiver
        const first = yield* started(shop, token, "pinged")
        const early = yield* poll(shop, first.auth_req_id, "pinged")
        yield* allowed(ada)
        const second = yield* started(shop, token, "pinged")
        yield* poll(shop, second.auth_req_id, "pinged")
        const page = yield* opened(ada)
        yield* ada.post(`${interactionOf(page)}/deny`, {})
        const refused = yield* poll(shop, second.auth_req_id, "pinged")
        const reply = yield* poll(shop, first.auth_req_id, "pinged")
        yield* started(shop, token)
        const other = yield* opened(ada)
        yield* ada.post(`${interactionOf(other)}/deny`, {})
        yield* passTime(1)
        const all = yield* Ref.get(received)
        const told = all.filter(({ url }) => url === NOTIFY).map(({ body }) => body)

        assert.include(early.json, { error: "authorization_pending" })
        assert.include(refused.json, { error: "access_denied" })
        assert.sameMembers(told, [
          `{"auth_req_id":"${first.auth_req_id}"}`,
          `{"auth_req_id":"${second.auth_req_id}"}`,
        ])
        assert.strictEqual(reply.status, 200)
      }),
    )
  })

  describe("of an app its tokens are pushed to", () => {
    const token = { client_notification_token: "tell-me" }

    const wanted = { scope: "openid email offline_access", ...token }

    const toldOf = Effect.fnUntraced(function* (id: string) {
      const { received } = yield* Receiver.Receiver
      const all = yield* Ref.get(received)

      return yield* Effect.forEach(
        all.filter(({ body, url }) => url === NOTIFY && body.includes(id)),
        ({ body }) => decodeTold(body),
      )
    })

    it.effect("pushes them once, with an ID token that ties them together", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const ada = yield* visitor
        const secrets = yield* Secrets
        const { auth_req_id } = yield* started(shop, wanted, "pushed")
        yield* allowed(ada)
        yield* passTime(20)
        const told = yield* toldOf(auth_req_id)
        const [pushed = {}] = told
        const tokens = yield* tokensIn(pushed)
        const claims = yield* claimsOf(tokens.id_token)
        const info = yield* shop.get("/userinfo", bearer(tokens.access_token))
        const hashes = yield* Effect.forEach(
          [tokens.access_token, tokens.refresh_token ?? ""],
          (text) => secrets.halfHash(Digest.sha256, text),
        )
        const polled = yield* poll(shop, auth_req_id, "pushed")

        assert.lengthOf(told, 1)
        assert.include(pushed, { auth_req_id, token_type: "Bearer" })
        assert.include(info.json, { email: "ada@example.com" })
        assert.include(claims, {
          "urn:openid:params:jwt:claim:auth_req_id": auth_req_id,
          "urn:openid:params:jwt:claim:rt_hash": hashes[1],
          at_hash: hashes[0],
        })
        assert.include(polled.json, { error: "unauthorized_client" })
      }),
    )

    it.effect("pushes no hash of a refresh token it does not push", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const ada = yield* visitor
        const { auth_req_id } = yield* started(shop, token, "pushed")
        yield* allowed(ada)
        yield* passTime(1)
        const [pushed = {}] = yield* toldOf(auth_req_id)
        const tokens = yield* tokensIn(pushed)
        const claims = yield* claimsOf(tokens.id_token)

        assert.notProperty(claims, "urn:openid:params:jwt:claim:rt_hash")
        assert.notProperty(pushed, "refresh_token")
      }),
    )

    it.effect("says once that the person said no, or nothing", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const ada = yield* visitor
        const refused = yield* started(shop, wanted, "pushed")
        const page = yield* signedIn(ada)
        yield* ada.post(`${interactionOf(page)}/deny`, {})
        const ignored = yield* started(shop, wanted, "pushed")
        yield* passTime(20)
        const no = yield* toldOf(refused.auth_req_id)
        const nothing = yield* toldOf(ignored.auth_req_id)

        assert.deepStrictEqual(no, [{ auth_req_id: refused.auth_req_id, error: "access_denied" }])
        assert.deepStrictEqual(nothing, [
          { auth_req_id: ignored.auth_req_id, error: "expired_token" },
        ])
      }),
    )

    it.effect("says that tokens could not be made", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const ada = yield* visitor
        const { auth_req_id } = yield* started(shop, wanted, "unlucky")
        yield* allowed(ada)
        yield* passTime(20)
        const told = yield* toldOf(auth_req_id)

        assert.deepStrictEqual(told, [{ auth_req_id, error: "transaction_failed" }])
      }),
    )

    it.effect("tries the same tokens again for a moment, and never makes others", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const ada = yield* visitor
        const { statuses } = yield* Receiver.Receiver
        const { auth_req_id } = yield* started(shop, wanted, "pushed")
        yield* Ref.set(statuses, 500)
        yield* allowed(ada)
        yield* passTime(1)
        yield* passTime(5)
        yield* Ref.set(statuses, 200)
        yield* passTime(20)
        const told = yield* toldOf(auth_req_id)
        const made = new Set(told.map((body) => body["access_token"]))

        assert.lengthOf(told, 3)
        assert.strictEqual(made.size, 1)
      }),
    )

    it.effect("waits while storage is down", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const ada = yield* visitor
        const { auth_req_id } = yield* started(shop, wanted, "pushed")
        const page = yield* signedIn(ada)
        const agreed = ada.post(`${interactionOf(page)}/consent`, { scope: "openid" })
        const moment = TestClock.withLive(Effect.sleep("10 millis"))
        yield* during("find grants", Effect.andThen(agreed, moment))
        const before = yield* toldOf(auth_req_id)
        yield* passTime(5)
        const after = yield* toldOf(auth_req_id)

        assert.lengthOf(before, 0)
        assert.lengthOf(after, 1)
        assert.property(after[0], "access_token")
      }),
    )

    it.effect("is not for one that wants them bound to a key, or is gone by then", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const bound = yield* ask(shop, wanted, "bound")
        const { auth_req_id } = yield* started(shop, wanted, "pushed")
        yield* during("no clients", passTime(20))
        const told = yield* toldOf(auth_req_id)

        assert.include(bound.json, { error: "unauthorized_client" })
        assert.deepStrictEqual(told, [])
      }),
    )
  })

  describe("when storage is down", () => {
    it.effect("is not started, and cannot be answered or polled", () =>
      Effect.gen(function* () {
        const shop = yield* visitor
        const ada = yield* visitor
        const unstarted = yield* during("insert ciba-requests", ask(shop))
        const { auth_req_id } = yield* started(shop)
        const unopened = yield* during("find ciba-approvals", opened(ada))
        const page = yield* signedIn(ada)
        const unanswered = yield* during(
          "find ciba-requests",
          ada.post(`${interactionOf(page)}/deny`, {}),
        )
        const unpolled = yield* during("find ciba-requests", poll(shop, auth_req_id))

        assert.include(unstarted.json, { error: "server_error" })
        assert.strictEqual(unopened.status, 500)
        assert.include(unanswered.location.pathname, "/denied")
        assert.include(unpolled.json, { error: "server_error" })
      }),
    )
  })

  it.effect("has a message only when it is text", () =>
    Effect.gen(function* () {
      const extensions = yield* RequestExtensions
      const shown = yield* extensions.describe({ binding_message: 1 })

      assert.deepStrictEqual(shown, [])
    }),
  )

  it.effect("is announced, and an ordinary sign-in has nothing to do with it", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const discovery = yield* ada.get("/.well-known/openid-configuration")
      const reply = yield* signIn(ada, { binding_message: "hello" })
      const answered = yield* exchange(ada, codeIn(reply))

      assert.deepInclude(discovery.json, {
        backchannel_authentication_endpoint: `${Provider.issuer}/backchannel_authentication`,
        backchannel_authentication_request_signing_alg_values_supported: ["ES256"],
        backchannel_token_delivery_modes_supported: ["poll", "ping", "push"],
      })
      assert.strictEqual(answered.status, 200)
    }),
  )
})

const Unknown = Pings.layer.pipe(
  Layer.provide(ClientRegistry.layerStatic([])),
  Layer.provide(Secrets.layer),
  Layer.provideMerge(Receiver.layer),
  Layer.provide(Records.layerMemory),
  Layer.provide(BunCrypto.layer),
)

layer(Unknown)("a notice for an app that is gone", (it) => {
  it.effect("is dropped", () =>
    Effect.gen(function* () {
      const pings = yield* Pings
      const { received } = yield* Receiver.Receiver
      yield* pings.add([{ client: ClientId.make("gone"), id: "a", token: "b" }])
      yield* pings.drain
      const all = yield* Ref.get(received)

      assert.deepStrictEqual(all, [])
    }),
  )
})

layer(siteWith(false))("a provider without signed requests or pushing", (it) => {
  it.effect("refuses an app that wants either", () =>
    Effect.gen(function* () {
      const shop = yield* visitor
      const pushed = yield* ask(shop, { client_notification_token: "tell-me" }, "pushed")
      const discovery = yield* shop.get("/.well-known/openid-configuration")

      const { signing } = yield* Asked
      const claims = yield* requestClaims
      const request = yield* signed(signing, claims)
      const reply = yield* shop.post(
        "/backchannel_authentication",
        { request },
        basic("till", secret),
      )
      const plain = yield* ask(shop)

      assert.include(pushed.json, { error: "unauthorized_client" })
      assert.deepInclude(discovery.json, {
        backchannel_token_delivery_modes_supported: ["poll", "ping"],
      })
      assert.include(reply.json, { error: "invalid_request" })
      assert.strictEqual(plain.status, 200)
    }),
  )
})
