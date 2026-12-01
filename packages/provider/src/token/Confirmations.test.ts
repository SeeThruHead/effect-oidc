import { assert, layer } from "@effect/vitest"
import { Effect, Layer } from "effect"
import * as Features from "../feature/Features.ts"
import { AccessToken } from "../identifier/Ids.ts"
import { callWith } from "../testing/Samples.ts"
import { ServerError } from "../endpoint/OAuthError.ts"
import { ConfirmationKinds, Confirmations, type Use } from "./Confirmations.ts"

const Kinds = Layer.effectDiscard(
  Features.add([
    ConfirmationKinds.entry("key", {
      scheme: "DPoP",
      confirms: (value, { call, url }) =>
        Effect.succeed(call.proofs["key"] === value && url === "https://api.example"),
    }),
    ConfirmationKinds.entry("certificate", {
      scheme: "Bearer",
      confirms: (value, { call }) => Effect.succeed(call.proofs["certificate"] === value),
    }),
    ConfirmationKinds.entry("broken", {
      scheme: "Bearer",
      confirms: () => new ServerError({ description: "broken" }),
    }),
  ]),
)

const Live = Confirmations.layer.pipe(
  Layer.provideMerge(Kinds),
  Layer.provide(Features.Features.layer),
)

const used = (scheme: Use["scheme"], proofs: Readonly<Record<string, string>>): Use => ({
  call: callWith({}, { proofs }),
  scheme,
  token: AccessToken.make("a".repeat(43)),
  url: "https://api.example",
})

const allowed = (cnf: object | undefined, use: Use) =>
  Effect.flatMap(Confirmations, (confirmations) =>
    confirmations.allow(cnf === undefined ? {} : { cnf: { ...cnf } }, use),
  )

layer(Live)("a token", (it) => {
  it.effect("that is bound to nothing is a bearer token", () =>
    Effect.gen(function* () {
      assert.isTrue(yield* allowed(undefined, used("Bearer", {})))
      assert.isFalse(yield* allowed(undefined, used("DPoP", { key: "k" })))
    }),
  )

  it.effect("that is bound needs its proof, in its scheme", () =>
    Effect.gen(function* () {
      const answers = yield* Effect.all([
        allowed({ key: "k" }, used("DPoP", { key: "k" })),
        allowed({ key: "k" }, used("DPoP", { key: "other" })),
        allowed({ key: "k" }, used("Bearer", { key: "k" })),
        allowed({ certificate: "c" }, used("Bearer", { certificate: "c" })),
        allowed({ certificate: "c" }, used("Bearer", {})),
      ])

      assert.deepStrictEqual(answers, [true, false, false, true, false])
    }),
  )

  it.effect("that is bound twice needs both proofs", () =>
    Effect.gen(function* () {
      const bound = { certificate: "c", key: "k" }
      const answers = yield* Effect.all([
        allowed(bound, used("DPoP", { certificate: "c", key: "k" })),
        allowed(bound, used("DPoP", { key: "k" })),
        allowed(bound, used("DPoP", { certificate: "c" })),
      ])

      assert.deepStrictEqual(answers, [true, false, false])
    }),
  )

  it.effect("that is bound in a way nobody knows is not allowed", () =>
    Effect.gen(function* () {
      assert.isFalse(yield* allowed({ unknown: "x" }, used("Bearer", {})))
    }),
  )

  it.effect("is bound to nothing when what it says cannot be read", () =>
    Effect.gen(function* () {
      assert.isTrue(yield* allowed({ key: 1 }, used("Bearer", {})))
    }),
  )

  it.effect("whose proof cannot be checked is neither", () =>
    Effect.gen(function* () {
      const error = yield* Effect.flip(allowed({ broken: "x" }, used("Bearer", {})))

      assert.strictEqual(error._tag, "ServerError")
    }),
  )

  it.effect("has a scheme, of what it is or will be bound to", () =>
    Effect.gen(function* () {
      const confirmations = yield* Confirmations
      const schemes = yield* Effect.all([
        confirmations.schemeOf({}),
        confirmations.schemeOf({ certificate: "c" }),
        confirmations.schemeOf({ certificate: "c", key: "k" }),
        confirmations.schemeOf({ unknown: "x" }),
        confirmations.schemeFor({ cnf: { key: "k" } }),
        confirmations.schemeFor({}),
      ])

      assert.deepStrictEqual(schemes, ["Bearer", "Bearer", "DPoP", "Bearer", "DPoP", "Bearer"])
    }),
  )
})
