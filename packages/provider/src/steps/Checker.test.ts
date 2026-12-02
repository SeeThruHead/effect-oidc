import { assert, layer } from "@effect/vitest"
import { Effect, Layer, Option, Redacted } from "effect"
import { Authenticator, AuthenticatorError } from "../pages/Authenticator.ts"
import { ada, clientWith } from "../testing/Samples.ts"
import { Checker, type Asking } from "./Checker.ts"

const Passwords = Layer.succeed(
  Authenticator,
  Authenticator.of({
    check: ({ password }) => {
      const given = Redacted.value(password)
      if (given === "broken") return Effect.fail(new AuthenticatorError({ cause: "down" }))

      return Effect.succeed(given === "right" ? Option.some({ account: ada.id }) : Option.none())
    },
  }),
)

const asking: Asking = {
  app: clientWith(),
  loginHint: Option.none(),
  address: Option.none(),
  agent: "",
}

const tried = (password: string) =>
  Effect.flatMap(Checker, (checker) =>
    checker.answer(asking, null, {
      _tag: "Password",
      username: "ada",
      password: Redacted.make(password),
    }),
  )

layer(Checker.layerAuthenticator.pipe(Layer.provide(Passwords)))("a checker of passwords", (it) => {
  it.effect("asks for a password", () =>
    Effect.gen(function* () {
      const checker = yield* Checker

      assert.deepStrictEqual(yield* checker.begin(asking), {
        _tag: "SignIn",
        methods: ["password"],
      })
    }),
  )

  it.effect("signs in by the right one, says when it is not, and takes nothing else", () =>
    Effect.gen(function* () {
      const checker = yield* Checker
      const right = yield* tried("right")
      const wrong = yield* tried("wrong")
      const other = yield* checker.answer(asking, null, { _tag: "PasskeyOptions" })
      const broken = yield* Effect.flip(tried("broken"))

      assert.deepStrictEqual(right, { _tag: "Checked", verified: { account: ada.id } })
      assert.deepStrictEqual(wrong, {
        _tag: "Pending",
        prompt: {
          _tag: "SignIn",
          methods: ["password"],
          problem: { code: "not_matched", words: "that username or password is not right" },
        },
        state: null,
      })
      assert.include(JSON.stringify(other), "not_allowed")
      assert.strictEqual(broken._tag, "CheckerError")
    }),
  )
})
