import { assert, layer } from "@effect/vitest"
import { Answer, Prompt } from "./Step.ts"
import { Effect, Layer, Option, Redacted } from "effect"
import { Authenticator, AuthenticatorError } from "../pages/Authenticator.ts"
import { ada, clientWith } from "../testing/Samples.ts"
import { Checked, Checker, type Asking } from "./Checker.ts"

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
    checker.answer(
      asking,
      null,
      Answer.cases.Password.make({
        username: "ada",
        password: Redacted.make(password),
      }),
    ),
  )

layer(Checker.layerAuthenticator.pipe(Layer.provide(Passwords)))("a checker of passwords", (it) => {
  it.effect("asks for a password", () =>
    Effect.gen(function* () {
      const checker = yield* Checker

      assert.deepStrictEqual(
        yield* checker.begin(asking),
        Prompt.cases.SignIn.make({
          methods: ["password"],
        }),
      )
    }),
  )

  it.effect("signs in by the right one, says when it is not, and takes nothing else", () =>
    Effect.gen(function* () {
      const checker = yield* Checker
      const right = yield* tried("right")
      const wrong = yield* tried("wrong")
      const other = yield* checker.answer(asking, null, Answer.cases.PasskeyOptions.make({}))
      const broken = yield* Effect.flip(tried("broken"))

      assert.deepStrictEqual(right, Checked.Checked({ verified: { account: ada.id } }))
      assert.deepStrictEqual(
        wrong,
        Checked.Pending({
          prompt: Prompt.cases.SignIn.make({
            methods: ["password"],
            problem: { code: "not_matched", words: "that username or password is not right" },
          }),
          state: null,
        }),
      )
      assert.include(JSON.stringify(other), "not_allowed")
      assert.strictEqual(broken._tag, "CheckerError")
    }),
  )
})
