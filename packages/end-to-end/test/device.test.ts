import * as Features from "@effect-oidc/provider/feature/Features"
import {
  AuthorizationChecks,
  AuthorizationFields,
} from "@effect-oidc/provider/authorization/Authorization"
import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import { Grants } from "@effect-oidc/provider/grant/Grants"
import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { AccessDenied } from "@effect-oidc/provider/endpoint/OAuthError"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { DeviceGrant } from "@effect-oidc/provider/device/DeviceGrant"
import { GRANT_TYPE, userCodeFrom } from "@effect-oidc/provider/device/Devices"
import * as HttpEndpoints from "@effect-oidc/provider/http/HttpEndpoints"
import { Authenticator } from "@effect-oidc/provider/pages/Authenticator"
import * as DeviceRoutes from "@effect-oidc/provider/pages/DeviceRoutes"
import * as InteractionRoutes from "@effect-oidc/provider/pages/InteractionRoutes"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, it, layer } from "@effect/vitest"
import { Context, Effect, Layer, Option, Redacted, Ref, Schema } from "effect"
import { TestClock } from "effect/testing"
import { Site, visitor, type Reply, type Visitor } from "../support/Browser.ts"
import { authorizeUrl, basic, bearer, interactionOf, tokensIn } from "../support/Flow.ts"
import * as Failing from "@effect-oidc/provider/testing/Failing"
import * as Provider from "../support/Provider.ts"

const { during } = Failing

const { secret, webClient } = Provider

const televisionGrants = [GRANT_TYPE, "refresh_token"]

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    return ClientRegistry.layerStatic([
      yield* webClient("tv", secret, { grantTypes: televisionGrants }),
      yield* webClient("radio", secret, { grantTypes: [GRANT_TYPE] }),
      yield* webClient("web", secret),
      yield* webClient("closed", secret, { grantTypes: televisionGrants }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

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

const ClosedToAll = Layer.effectDiscard(
  Features.add([
    AuthorizationChecks.entry(
      "closed",
      Effect.fnUntraced(function* ({ client }) {
        if (client.id === "closed") return yield* new AccessDenied({ description: "closed" })
      }),
    ),
  ]),
)

class Seen extends Context.Service<Seen, Ref.Ref<ReadonlyArray<string>>>()(
  "@effect-oidc/end-to-end/Seen",
) {
  static readonly layer = Layer.effect(
    Seen,
    Effect.gen(function* () {
      const seen = yield* Ref.make<ReadonlyArray<string>>([])
      yield* Features.add([
        AuthorizationFields.entry("seen", ({ client }) =>
          Effect.as(
            Ref.update(seen, (all) => [...all, client.id]),
            {},
          ),
        ),
      ])

      return seen
    }),
  )
}

const features = Layer.unwrap(
  Effect.map(Failing.Faults, (faults) => {
    const provided = Layer.succeed(Failing.Faults, faults)

    return Layer.mergeAll(DeviceGrant.layer, ClosedToAll, Seen.layer).pipe(
      Layer.provideMerge(
        Provider.layer({
          records: Failing.records.pipe(Layer.provide(provided)),
          registry: Failing.clients(Clients).pipe(Layer.provide(provided)),
        }),
      ),
    )
  }),
).pipe(Layer.provideMerge(Failing.Faults.layer))

type Served = Layer.Success<typeof features>

const site = Layer.unwrap(
  Effect.map(Effect.context<Pages | Served>(), (context) =>
    Site.serving(
      Layer.mergeAll(HttpEndpoints.layer, InteractionRoutes.layer, DeviceRoutes.layer).pipe(
        Layer.provide(InteractionRoutes.layerOptions({ stateCookie: false })),
        Layer.provide(Passwords),
        Layer.provide(Layer.succeedContext(context)),
      ),
    ),
  ),
).pipe(Layer.provide(Pages.layer), Layer.provideMerge(features))

const decodeStarted = Schema.decodeUnknownEffect(
  Schema.Struct({
    device_code: Schema.String,
    user_code: Schema.String,
    verification_uri: Schema.String,
    verification_uri_complete: Schema.String,
    expires_in: Schema.Finite,
    interval: Schema.Finite,
  }),
)

const start = Effect.fnUntraced(function* (
  device: Visitor,
  scope = "openid email offline_access",
  client = "tv",
) {
  const reply = yield* device.post("/device_authorization", { scope }, basic(client, secret))

  return yield* decodeStarted(reply.json)
})

const poll = (device: Visitor, code: string, client = "tv") =>
  device.post("/token", { grant_type: GRANT_TYPE, device_code: code }, basic(client, secret))

const errorOf = (reply: Pick<Reply, "json">) =>
  Schema.decodeUnknownEffect(Schema.Struct({ error: Schema.String }))(reply.json).pipe(
    Effect.map(({ error }) => error),
  )

const enter = (by: Visitor, code: string) => by.post("/device", { user_code: code })

const signIn = Effect.fnUntraced(function* (by: Visitor, code: string) {
  const asked = yield* enter(by, code)

  return yield* by.post(`${interactionOf(asked)}/sign-in`, { username: "ada", password: "right" })
})

const allow = Effect.fnUntraced(function* (by: Visitor, code: string) {
  const consent = yield* signIn(by, code)

  return yield* by.send(`${interactionOf(consent)}/consent`, {
    method: "POST",
    body: new URLSearchParams([
      ["scope", "openid"],
      ["scope", "email"],
      ["scope", "offline_access"],
    ]),
  })
})

const wait = TestClock.adjust("6 seconds")

layer(site)("a device", (test) => {
  test.effect("gets its tokens once, after the person allows it on another screen", () =>
    Effect.gen(function* () {
      const device = yield* visitor
      const ada = yield* visitor
      const started = yield* start(device)
      const before = yield* poll(device, started.device_code)
      const page = yield* ada.get(`/device?user_code=${started.user_code}`)
      const done = yield* allow(ada, started.user_code.toLowerCase())
      const shown = yield* ada.get(done.location.pathname)
      yield* wait
      const reply = yield* poll(device, started.device_code)
      const tokens = yield* tokensIn(reply.json)
      const info = yield* device.get("/userinfo", bearer(tokens.access_token))
      yield* wait
      const again = yield* poll(device, started.device_code)

      assert.strictEqual(yield* errorOf(before), "authorization_pending")
      assert.match(started.user_code, /^[B-DF-HJ-NP-TV-XZ]{4}-[B-DF-HJ-NP-TV-XZ]{4}$/)
      assert.include(started, {
        verification_uri: `${Provider.issuer}/device`,
        verification_uri_complete: `${Provider.issuer}/device?user_code=${started.user_code}`,
        expires_in: 600,
        interval: 5,
      })
      assert.include(page.body, `value="${started.user_code}"`)
      assert.include(shown.body, "Your device is connected")
      assert.deepInclude(info.json, { email: "ada@example.com" })
      assert.isString(tokens.refresh_token)
      assert.isString(tokens.id_token)
      assert.strictEqual(yield* errorOf(again), "invalid_grant")
    }),
  )

  test.effect("asks every time, even someone already signed in to an app that never asks", () =>
    Effect.gen(function* () {
      const device = yield* visitor
      const ada = yield* visitor
      const first = yield* start(device)
      yield* allow(ada, first.user_code)
      const second = yield* start(device)
      const asked = yield* enter(ada, second.user_code)
      const page = yield* ada.get(asked.location.pathname)

      assert.match(interactionOf(asked), /^\/interaction\//)
      assert.include(page.body, "Allow The")
    }),
  )

  test.effect("is told when the person says no, and no cannot be taken back", () =>
    Effect.gen(function* () {
      const device = yield* visitor
      const ada = yield* visitor
      const { device_code, user_code } = yield* start(device)
      const other = yield* signIn(ada, user_code)
      const consent = yield* enter(ada, user_code)
      const denied = yield* ada.post(`${interactionOf(consent)}/deny`, {})
      const shown = yield* ada.get(denied.location.pathname)
      const late = yield* ada.post(`${interactionOf(other)}/consent`, { scope: "openid" })
      const reply = yield* poll(device, device_code)
      const again = yield* enter(ada, user_code)

      assert.include(shown.body, "was not connected")
      assert.strictEqual(late.location.pathname, "/device/late")
      assert.strictEqual(yield* errorOf(reply), "access_denied")
      assert.strictEqual(again.status, 404)
    }),
  )

  test.effect("that is answered too late gets nothing, and the grant is revoked", () =>
    Effect.gen(function* () {
      const device = yield* visitor
      const ada = yield* visitor
      const grants = yield* Grants
      const account = AccountId.make("ada")
      const { device_code, user_code } = yield* start(device)
      const consent = yield* signIn(ada, user_code)
      yield* TestClock.adjust("10 minutes")
      const before = yield* grants.ofAccount(account)
      const done = yield* ada.post(`${interactionOf(consent)}/consent`, { scope: "openid" })
      const shown = yield* ada.get(done.location.pathname)
      const after = yield* grants.ofAccount(account)
      const reply = yield* poll(device, device_code)
      const unknown = yield* enter(ada, user_code)
      const opened = after.filter(({ id }) => !before.some((known) => known.id === id))

      assert.include(shown.body, "That took too long")
      assert.deepStrictEqual(
        opened.map(({ status }) => status),
        ["Revoked"],
      )
      assert.strictEqual(yield* errorOf(reply), "expired_token")
      assert.strictEqual(unknown.status, 404)
    }),
  )

  test.effect("is told to slow down when it asks too often", () =>
    Effect.gen(function* () {
      const device = yield* visitor
      const { device_code } = yield* start(device)
      yield* poll(device, device_code)
      const early = yield* poll(device, device_code)
      yield* TestClock.adjust("9 seconds")
      const stillEarly = yield* poll(device, device_code)
      yield* TestClock.adjust("30 seconds")
      const inTime = yield* poll(device, device_code)

      assert.deepStrictEqual(yield* Effect.forEach([early, stillEarly, inTime], errorOf), [
        "slow_down",
        "slow_down",
        "authorization_pending",
      ])
    }),
  )

  test.effect("code is worth nothing to another client, and neither is one made up", () =>
    Effect.gen(function* () {
      const device = yield* visitor
      const ada = yield* visitor
      const { device_code, user_code } = yield* start(device)
      yield* allow(ada, user_code)
      const others = yield* poll(device, device_code, "radio")
      const made = yield* poll(device, "a".repeat(43))
      const malformed = yield* poll(device, "x")
      const own = yield* poll(device, device_code)

      assert.deepStrictEqual(yield* Effect.forEach([others, made, malformed], errorOf), [
        "invalid_grant",
        "invalid_grant",
        "invalid_grant",
      ])
      assert.strictEqual(own.status, 200)
    }),
  )

  test.effect("loses its grant when the person signs out of it before it asks", () =>
    Effect.gen(function* () {
      const device = yield* visitor
      const ada = yield* visitor
      const grants = yield* Grants
      const { device_code, user_code } = yield* start(device)
      yield* allow(ada, user_code)
      const given = yield* grants.ofAccount(AccountId.make("ada"))
      yield* Effect.forEach(given, ({ id }) => grants.revoke(id))
      const reply = yield* poll(device, device_code)

      assert.strictEqual(yield* errorOf(reply), "invalid_grant")
    }),
  )

  test.effect("passes the same checks as any sign-in", () =>
    Effect.gen(function* () {
      const device = yield* visitor
      const ada = yield* visitor
      const seen = yield* Seen
      yield* Ref.set(seen, [])
      const closed = yield* start(device, "openid", "closed")
      const refused = yield* signIn(ada, closed.user_code)
      const reply = yield* poll(device, closed.device_code, "closed")
      const open = yield* start(device)
      const elsewhere = yield* visitor
      yield* allow(elsewhere, open.user_code)

      assert.strictEqual(refused.location.pathname, "/device/denied")
      assert.strictEqual(yield* errorOf(reply), "access_denied")
      assert.deepStrictEqual(yield* Ref.get(seen), ["tv"])
    }),
  )

  describe("starts", () => {
    test.effect("only for a client that may use one, with scopes it may have", () =>
      Effect.gen(function* () {
        const device = yield* visitor
        const ada = yield* visitor
        const web = yield* device.post("/device_authorization", {}, basic("web", secret))
        const nobody = yield* device.post("/device_authorization", {}, basic("tv", "wrong"))
        const bare = yield* device.post("/device_authorization", {}, basic("tv", secret))
        const radio = yield* start(device, "openid offline_access nonsense", "radio")
        yield* allow(ada, radio.user_code)
        const reply = yield* poll(device, radio.device_code, "radio")
        const tokens = yield* tokensIn(reply.json)

        assert.strictEqual(yield* errorOf(web), "unauthorized_client")
        assert.strictEqual(nobody.status, 401)
        assert.strictEqual(bare.status, 200)
        assert.strictEqual(tokens.scope, "openid")
        assert.isUndefined(tokens.refresh_token)
      }),
    )

    test.effect("nowhere else: an app's own request cannot reach a device", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const { user_code } = yield* start(ada)
        const reply = yield* ada.get(
          authorizeUrl({ response_type: GRANT_TYPE, continuation: "device", state: user_code }),
        )
        const discovery = yield* ada.get("/.well-known/openid-configuration")

        assert.strictEqual(reply.location.searchParams.get("error"), "unsupported_response_type")
        assert.deepInclude(discovery.json, {
          device_authorization_endpoint: `${Provider.issuer}/device_authorization`,
        })
      }),
    )
  })

  describe("with the store down", () => {
    test.effect("cannot start, ask or be looked up, and works again afterwards", () =>
      Effect.gen(function* () {
        const device = yield* visitor
        const ada = yield* visitor
        const form = { scope: "openid" }
        const unstarted = yield* during(
          "insert devices",
          device.post("/device_authorization", form, basic("tv", secret)),
        )
        const { device_code, user_code } = yield* start(device)
        const unasked = yield* during("find devices", poll(device, device_code))
        const unseen = yield* during("find device-user-codes", enter(ada, user_code))
        const clientless = yield* during("no clients", enter(ada, user_code))
        const done = yield* allow(ada, user_code)

        assert.deepStrictEqual(
          [unstarted.status, unasked.status, unseen.status, clientless.status],
          [500, 500, 500, 404],
        )
        assert.strictEqual(done.location.pathname, "/device/allowed")
      }),
    )

    test.effect("is never connected by an answer that was not kept", () =>
      Effect.gen(function* () {
        const device = yield* visitor
        const ada = yield* visitor
        const { device_code, user_code } = yield* start(device)
        const consent = yield* signIn(ada, user_code)
        const failed = yield* during(
          "find devices",
          ada.post(`${interactionOf(consent)}/consent`, { scope: "openid" }),
        )
        const reply = yield* poll(device, device_code)

        assert.strictEqual(failed.location.pathname, "/device/denied")
        assert.strictEqual(yield* errorOf(reply), "authorization_pending")
      }),
    )
  })

  test.effect("code typed wrong is asked for again", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const empty = yield* ada.get("/device")
      const wrong = yield* enter(ada, "nothing")
      const unknown = yield* enter(ada, "BCDF-GHJK")
      const blank = yield* ada.post("/device", {})

      assert.include(empty.body, "Connect a device")
      assert.deepStrictEqual([wrong.status, unknown.status, blank.status], [404, 404, 404])
      assert.include(wrong.body, "that code is not right")
      assert.include(wrong.body, 'value="nothing"')
    }),
  )
})

describe("a typed code", () => {
  it.each([
    ["bcdf-ghjk", "BCDFGHJK"],
    [" BCDF GHJK ", "BCDFGHJK"],
    ["ABCD-EFGH", undefined],
    ["", undefined],
  ] as const)("%j reads as %s", (typed, code) => {
    const read: string | undefined = Option.getOrUndefined(userCodeFrom(typed))

    assert.strictEqual(read, code)
  })
})
