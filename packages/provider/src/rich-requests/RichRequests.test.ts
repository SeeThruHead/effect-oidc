import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Option, type Schema } from "effect"
import { ExtensionKinds } from "../authorization/RequestExtensions.ts"
import { InvalidAuthorizationDetails } from "../endpoint/OAuthError.ts"
import { Features } from "../feature/Features.ts"
import * as Installed from "../testing/Installed.ts"
import { clientWith, grantWith, presentedWith, scopesNamed } from "../testing/Samples.ts"
import { TokenRules } from "../token/TokenRules.ts"
import { RichRequests, type DetailType } from "./RichRequests.ts"

const payment: DetailType = {
  type: "payment",
  read: (detail, client) =>
    detail["amount"] === undefined
      ? new InvalidAuthorizationDetails({ description: "how much?" })
      : Effect.succeed({ ...detail, by: client.id }),
  describe: (detail) => `Pay ${JSON.stringify(detail["amount"])}`,
}

const other: DetailType = {
  type: "other",
  read: (detail) => Effect.succeed(detail),
  describe: () => "Something else",
}

const Live = RichRequests.layer([payment, other]).pipe(Layer.provideMerge(Features.layer))

const allowed = clientWith({ metadata: { authorization_details_types: ["payment"] } })

const text = (details: Schema.Json): string => JSON.stringify(details)

const read = Effect.fnUntraced(function* (authorization_details?: string, client = allowed) {
  const kind = yield* Installed.entry(ExtensionKinds, "authorization_details")
  const { parameters } = presentedWith(
    authorization_details === undefined ? {} : { authorization_details },
  )

  return yield* kind.read({ client, parameters, scopes: [] })
})

const five = { type: "payment", amount: 5, by: "web" }

const six = { type: "payment", amount: 6, by: "web" }

const ruled = Effect.fnUntraced(function* (stored: Schema.Json, asked?: Schema.Json) {
  const rule = yield* Installed.entry(TokenRules, "authorization_details")

  return yield* rule({
    client: allowed,
    grant: grantWith({ extensions: { authorization_details: stored } }),
    scopes: scopesNamed("openid"),
    presented: presentedWith(asked === undefined ? {} : { authorization_details: text(asked) }),
  })
})

layer(Live)("authorization details", (it) => {
  it.effect("are kept as their type reads them", () =>
    Effect.gen(function* () {
      const kept = yield* read(text([{ type: "payment", amount: 5 }]))

      assert.deepStrictEqual(kept, Option.some([five]))
      assert.deepStrictEqual(yield* read(), Option.none())
    }),
  )

  it.effect.each([
    ["that are no JSON", "{"],
    ["that are no list", text({ type: "payment", amount: 5 })],
    ["that are none", text([])],
    ["without a type", text([{ amount: 5 }])],
    ["of a type nobody knows", text([{ type: "unknown" }])],
    ["of a type the app may not ask for", text([{ type: "other" }])],
    ["their type refuses", text([{ type: "payment" }])],
    ["of which one is wrong", text([{ type: "payment", amount: 5 }, { type: "other" }])],
  ])(
    "%s are refused",
    Effect.fn(function* ([, details]) {
      const error = yield* Effect.flip(read(details))

      assert.strictEqual(error._tag, "InvalidAuthorizationDetails")
    }),
  )

  it.effect("are refused to an app that may ask for none", () =>
    Effect.gen(function* () {
      const details = text([{ type: "payment", amount: 5 }])
      const muddled = clientWith({ metadata: { authorization_details_types: "payment" } })
      const errors = yield* Effect.all([
        Effect.flip(read(details, clientWith())),
        Effect.flip(read(details, muddled)),
      ])

      errors.map(({ _tag }) => assert.strictEqual(_tag, "InvalidAuthorizationDetails"))
    }),
  )

  it.effect("are asked about every time, each in its own words", () =>
    Effect.gen(function* () {
      const kind = yield* Installed.entry(ExtensionKinds, "authorization_details")

      assert.isTrue(kind.asksEveryTime)
      assert.deepStrictEqual(kind.describe([five, { type: "gone" }]), ["Pay 5", "gone"])
      assert.deepStrictEqual(kind.describe("nonsense"), [])
    }),
  )

  it.effect("are in the token and beside it, all of them or those that are asked for", () =>
    Effect.gen(function* () {
      const all = yield* ruled([five, six])
      const some = yield* ruled([five, six], [{ type: "payment", amount: 6 }])
      const none = yield* ruled([])
      const odd = yield* ruled("nonsense")

      assert.deepStrictEqual(all, {
        claims: { authorization_details: [five, six] },
        response: { authorization_details: [five, six] },
      })
      assert.deepStrictEqual(some, {
        claims: { authorization_details: [six] },
        response: { authorization_details: [six] },
      })
      assert.deepStrictEqual([none, odd], [{}, {}])
    }),
  )

  it.effect("that were not granted are not given", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(ruled([five], [{ type: "payment", amount: 6 }]))

      assert.deepInclude(error, { description: "the authorization details were not granted" })
    }),
  )

  it.effect("are announced by type", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* Installed.announced("authorization_details"), {
        authorization_details_types_supported: ["payment", "other"],
      })
    }),
  )
})
