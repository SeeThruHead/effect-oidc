import { assert, describe, it, layer } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { InvalidRequest, InvalidTarget } from "../endpoint/OAuthError.ts"
import { Parameters } from "../endpoint/Parameters.ts"
import * as Features from "../feature/Features.ts"
import { callWith, clientWith, scopesNamed } from "../testing/Samples.ts"
import { RequestExtensions, extensionEntry } from "./RequestExtensions.ts"
import { proveWith, type RequestProof } from "./RequestProofs.ts"
import { resolveWith, type ResolutionStep } from "./RequestResolution.ts"

const given = Parameters.make({ a: "1" })

const marked =
  (name: string): ResolutionStep =>
  (client, parameters, first) =>
    Effect.succeed(
      Parameters.make({
        ...parameters,
        [name]: `${client.id} ${Object.keys(parameters).join()} ${Object.keys(first).join()}`,
      }),
    )

const refusing: ResolutionStep = () => new InvalidRequest({ description: "no" })

describe("the steps of a request", () => {
  it.effect("each see what the last one made of it, and what was given", () =>
    Effect.gen(function* () {
      const none = yield* resolveWith([], clientWith(), given)
      const both = yield* resolveWith([marked("b"), marked("c")], clientWith(), given)

      assert.deepStrictEqual({ ...none }, { a: "1" })
      assert.deepStrictEqual({ ...both }, { a: "1", b: "web a a", c: "web a,b a" })
    }),
  )

  it.effect("stop at one that refuses it", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(
        resolveWith([marked("b"), refusing, marked("c")], clientWith(), given),
      )

      assert.strictEqual(error.description, "no")
    }),
  )
})

const proving =
  (name: string): RequestProof =>
  ({ call, parameters, url }) =>
    Effect.succeed(Parameters.make({ ...parameters, [name]: `${call.method} ${url}` }))

describe("the proofs that come with a request", () => {
  it.effect("each add to it", () =>
    Effect.gen(function* () {
      const proven = { call: callWith(), url: "https://op.example/par", parameters: given }
      const parameters = yield* proveWith([proving("b"), proving("c")], proven)

      assert.deepStrictEqual(
        { ...parameters },
        { a: "1", b: "POST https://op.example/par", c: "POST https://op.example/par" },
      )
    }),
  )
})

const Kinds = Layer.effectDiscard(
  Features.add([
    extensionEntry({
      name: "amount",
      asksEveryTime: true,
      describe: (value) => [`Pay ${JSON.stringify(value)}`],
      read: ({ parameters }) => Effect.succeed(Option.fromUndefinedOr(parameters["amount"])),
    }),
    extensionEntry({
      name: "target",
      asksEveryTime: false,
      describe: (value) => [`At ${JSON.stringify(value)}`, "only"],
      read: ({ client, parameters, scopes }) =>
        parameters["target"] === "nowhere"
          ? new InvalidTarget({ description: "nowhere" })
          : Effect.succeed(
              Option.map(Option.fromUndefinedOr(parameters["target"]), (target) => [
                target,
                client.id,
                ...scopes,
              ]),
            ),
    }),
  ]),
)

layer(
  RequestExtensions.layer.pipe(Layer.provideMerge(Kinds), Layer.provide(Features.Features.layer)),
)("what a request asks besides", (test) => {
  const reading = Effect.fnUntraced(function* (parameters: Readonly<Record<string, string>>) {
    const extensions = yield* RequestExtensions

    return yield* extensions.read({
      client: clientWith(),
      parameters: Parameters.make({ ...parameters }),
      scopes: scopesNamed("openid"),
    })
  })

  test.effect("is kept under the name of each kind that reads it", () =>
    Effect.gen(function* () {
      const none = yield* reading({ other: "1" })
      const both = yield* reading({ amount: "5", target: "api" })

      assert.deepStrictEqual(none, {})
      assert.deepStrictEqual(both, { amount: "5", target: ["api", "web", "openid"] })
    }),
  )

  test.effect("is refused when a kind refuses it", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(reading({ target: "nowhere" }))

      assert.strictEqual(error._tag, "InvalidTarget")
    }),
  )

  test.effect("is asked for every time when a kind that is there says so", () =>
    Effect.gen(function* () {
      const extensions = yield* RequestExtensions
      const answers = yield* Effect.all([
        extensions.asksEveryTime({ amount: "5" }),
        extensions.asksEveryTime({ target: ["api"] }),
        extensions.asksEveryTime({ unknown: true }),
        extensions.asksEveryTime(undefined),
      ])

      assert.deepStrictEqual(answers, [true, false, false, false])
    }),
  )

  test.effect("is told to the person by each kind that is there", () =>
    Effect.gen(function* () {
      const extensions = yield* RequestExtensions
      const told = yield* extensions.describe({ target: "api", amount: 5, unknown: 1 })
      const nothing = yield* extensions.describe(undefined)

      assert.deepStrictEqual(told, ["Pay 5", 'At "api"', "only"])
      assert.deepStrictEqual(nothing, [])
    }),
  )
})
