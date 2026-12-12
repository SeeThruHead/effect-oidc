import { ClientRegistry } from "@effect-oidc/provider/client/ClientRegistry"
import * as Endpoint from "@effect-oidc/provider/endpoint/Endpoint"
import { Interactions } from "@effect-oidc/provider/interaction/Interactions"
import { InvalidAuthorizationDetails } from "@effect-oidc/provider/endpoint/OAuthError"
import { RequestExtensions } from "@effect-oidc/provider/authorization/RequestExtensions"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { DeviceGrant } from "@effect-oidc/provider/device/DeviceGrant"
import { Devices, GRANT_TYPE, userCodeFrom } from "@effect-oidc/provider/device/Devices"
import { RichRequests, type DetailType } from "@effect-oidc/provider/rich-requests/RichRequests"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Layer, Option, Schema } from "effect"
import { Site, visitor, type Reply, type Visitor } from "../support/Browser.ts"
import {
  authorizeUrl,
  basic,
  codeIn,
  exchange,
  interactionOf,
  refresh,
  signIn,
  tokensIn,
} from "../support/Flow.ts"
import * as Provider from "../support/Provider.ts"
import { keyPair, register, signed } from "../support/Registered.ts"

const { secret, webClient } = Provider

const encode = Schema.encodeSync(Schema.fromJsonString(Schema.Json))

const payment: DetailType = {
  type: "payment",
  read: Effect.fnUntraced(function* (detail) {
    if (detail["amount"] === undefined)
      return yield* new InvalidAuthorizationDetails({ description: "a payment has an amount" })

    return { ...detail, currency: "CAD" }
  }),
  describe: ({ amount }) => `Pay <${encode(amount ?? 0)}>`,
}

const statement: DetailType = {
  type: "statement",
  read: (detail) => Effect.succeed(detail),
  describe: () => "Read your statements",
}

const allowed = { authorization_details_types: ["payment"] }

const Clients = Layer.unwrap(
  Effect.gen(function* () {
    return ClientRegistry.layerStaticAndRecords([
      yield* webClient("shop", secret, { consent: "Required", metadata: allowed }),
      yield* webClient("web", secret),
      yield* webClient("tv", secret, { grantTypes: [GRANT_TYPE], metadata: allowed }),
    ])
  }),
).pipe(Layer.provide(Secrets.layer), Layer.provide(BunCrypto.layer))

const site = Site.layer.pipe(
  Layer.provideMerge(
    Layer.mergeAll(RichRequests.layer([payment, statement]), DeviceGrant.layer).pipe(
      Layer.provideMerge(Provider.layer({ registry: Clients })),
    ),
  ),
)

const one = { type: "payment", amount: 12 }

const two = { type: "payment", amount: 30 }

const asked = (details: ReadonlyArray<Schema.Json>) => ({
  client_id: "shop",
  scope: "openid offline_access",
  prompt: "consent",
  authorization_details: encode(details),
})

const shop = basic("shop", secret)

const read = (detail: object) => ({ ...detail, currency: "CAD" })

const allow = (by: Visitor, page: Reply) =>
  by.send(`${interactionOf(page)}/consent`, {
    method: "POST",
    body: new URLSearchParams([
      ["scope", "openid"],
      ["scope", "offline_access"],
    ]),
  })

const granted = Effect.fnUntraced(function* (by: Visitor, details: ReadonlyArray<Schema.Json>) {
  const page = yield* signIn(by, asked(details))

  return yield* allow(by, page)
})

const errorIn = (reply: Reply) => reply.location.searchParams.get("error")

const decodeStarted = Schema.decodeUnknownEffect(
  Schema.Struct({ device_code: Schema.String, user_code: Schema.String }),
)

const asking = ({ reply }: Endpoint.Answer) =>
  Effect.fromOption(
    Endpoint.Reply.guards.Interact(reply) ? Option.some(reply.interaction) : Option.none(),
  )

const sessionOf = ({ session }: Endpoint.Answer) =>
  Endpoint.SessionChange.guards.Start(session) ? Option.some(session.session) : Option.none()

layer(site)("rich authorization requests", (it) => {
  it.effect("are shown to the person, and come back with the token and its description", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const page = yield* signIn(ada, asked([one, two]))
      const shown = yield* ada.get(interactionOf(page))
      const reply = yield* allow(ada, page)
      const answered = yield* exchange(ada, codeIn(reply), {}, shop)
      const { access_token } = yield* tokensIn(answered.json)
      const described = yield* ada.post("/introspect", { token: access_token }, shop)
      const expected = { authorization_details: [read(one), read(two)] }

      assert.include(shown.body, "<li>Pay &#60;12&#62;</li><li>Pay &#60;30&#62;</li>")
      assert.deepInclude(answered.json, expected)
      assert.deepInclude(described.json, expected)
    }),
  )

  it.effect("are asked about every time, whatever was allowed before", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      yield* granted(ada, [one])
      const plain = yield* ada.get(authorizeUrl({ client_id: "shop", prompt: "none" }))
      const silent = yield* ada.get(authorizeUrl({ ...asked([one]), prompt: "none" }))

      assert.notStrictEqual(codeIn(plain), "")
      assert.strictEqual(errorIn(silent), "consent_required")
    }),
  )

  it.effect("can be narrowed to some of what was granted, and no further", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const reply = yield* granted(ada, [one, two])
      const beyond = yield* exchange(
        ada,
        codeIn(reply),
        { authorization_details: encode([{ type: "payment", amount: 99 }]) },
        shop,
      )
      const answered = yield* exchange(ada, codeIn(reply), {}, shop)
      const { refresh_token = "" } = yield* tokensIn(answered.json)
      const narrowed = yield* refresh(
        ada,
        refresh_token,
        { authorization_details: encode([two]) },
        shop,
      )

      assert.include(beyond.json, { error: "invalid_authorization_details" })
      assert.deepInclude(narrowed.json, { authorization_details: [read(two)] })
    }),
  )

  describe("are refused", () => {
    it.effect.each([
      ["that are not JSON", "{"],
      ["that are not a list", encode(one)],
      ["that are empty", "[]"],
      ["without a type", encode([{ amount: 1 }])],
      ["of a type nobody knows", encode([{ type: "magic" }])],
      ["of a type the app may not use", encode([{ type: "statement" }])],
      ["that the type refuses", encode([{ type: "payment" }])],
    ] as const)(
      "%s",
      Effect.fn(function* ([, authorization_details]) {
        const ada = yield* visitor
        const reply = yield* ada.get(authorizeUrl({ ...asked([]), authorization_details }))

        assert.strictEqual(errorIn(reply), "invalid_authorization_details")
      }),
    )

    it.effect("for an app without any", () =>
      Effect.gen(function* () {
        const ada = yield* visitor
        const reply = yield* ada.get(authorizeUrl({ ...asked([one]), client_id: "web" }))

        assert.strictEqual(errorIn(reply), "invalid_authorization_details")
      }),
    )
  })

  it.effect("can be in a signed request", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const { jwks, signing } = yield* keyPair("k1")
      const { client_id, client_secret = "" } = yield* register(ada, { jwks, ...allowed })
      const request = yield* signed(signing, { authorization_details: [one] })
      const page = yield* signIn(ada, { client_id, request })
      const reply = yield* ada.post(`${interactionOf(page)}/consent`, { scope: "openid" })
      const answered = yield* exchange(ada, codeIn(reply), {}, basic(client_id, client_secret))

      assert.deepInclude(answered.json, { authorization_details: [read(one)] })
    }),
  )

  it.effect("work for a device", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const devices = yield* Devices
      const interactions = yield* Interactions
      const television = basic("tv", secret)
      const started = yield* ada.post(
        "/device_authorization",
        { scope: "openid", authorization_details: encode([one]) },
        television,
      )
      const refused = yield* ada.post(
        "/device_authorization",
        { authorization_details: "{" },
        television,
      )
      const { device_code, user_code } = yield* decodeStarted(started.json)
      const opened = yield* devices.verify({
        code: userCodeFrom(user_code),
        browser: Option.none(),
        session: Option.none(),
      })
      const browser = Option.fromUndefinedOr(opened.browser)
      const login = { interaction: yield* asking(opened), browser, session: Option.none() }
      const signedIn = yield* interactions.signIn(login, { account: Provider.account.id })
      const visit = { interaction: yield* asking(signedIn), browser, session: sessionOf(signedIn) }
      const shown = yield* interactions.show(visit)
      yield* interactions.consent(visit, shown.request.scopes)
      const answered = yield* ada.post(
        "/token",
        { grant_type: GRANT_TYPE, device_code },
        television,
      )

      assert.include(refused.json, { error: "invalid_authorization_details" })
      assert.deepStrictEqual(shown.details, ["Pay <12>"])
      assert.deepInclude(answered.json, { authorization_details: [read(one)] })
    }),
  )

  it.effect("of a type that has gone are still shown, by its name", () =>
    Effect.gen(function* () {
      const extensions = yield* RequestExtensions
      const shown = yield* extensions.describe({ authorization_details: [{ type: "gone" }] })

      assert.deepStrictEqual(shown, ["gone"])
    }),
  )

  it.effect("are announced, and a plain request is not changed", () =>
    Effect.gen(function* () {
      const ada = yield* visitor
      const discovery = yield* ada.get("/.well-known/openid-configuration")
      const reply = yield* signIn(ada)
      const answered = yield* exchange(ada, codeIn(reply))

      assert.deepInclude(discovery.json, {
        authorization_details_types_supported: ["payment", "statement"],
      })
      assert.notProperty(answered.json, "authorization_details")
    }),
  )
})
