import { Checker, CheckerError, type Checked } from "@effect-oidc/provider/steps/Checker"
import type { Method, Prompt } from "@effect-oidc/provider/steps/Step"
import { Effect, Layer, Option, Redacted } from "effect"
import { Passwords } from "../passwords/Passwords.ts"

const NO_MATCH = "That did not match. Check the username, password and code."

const pending = (prompt: Prompt): Checked => ({ _tag: "Pending", prompt, state: null })

const codeOf = (code: Redacted.Redacted | undefined): string =>
  code === undefined ? "" : Redacted.value(code)

export const layer = Layer.effect(
  Checker,
  Effect.gen(function* () {
    const passwords = yield* Passwords
    const methods: ReadonlyArray<Method> = passwords.isOn ? ["password", "code"] : []
    const signIn: Prompt = { _tag: "SignIn", methods }
    const elsewhere = pending({
      ...signIn,
      problem: { code: "not_allowed", words: "sign in another way" },
    })

    const answer = Effect.fn("StepChecker.answer")(
      function* (
        { address }: { readonly address: Option.Option<string> },
        _state: unknown,
        given: Parameters<Checker["Service"]["answer"]>[2],
      ) {
        if (given._tag !== "Password") return elsewhere
        const checked = yield* passwords.check({
          address,
          username: given.username,
          password: given.password,
          code: codeOf(given.code),
        })

        return Option.match(checked, {
          onNone: () => pending({ ...signIn, problem: { code: "not_matched", words: NO_MATCH } }),
          onSome: ({ amr, asOf, user }): Checked => ({
            _tag: "Checked",
            verified: { account: user.id, amr, asOf },
          }),
        })
      },
      Effect.mapError((cause) => new CheckerError({ cause })),
    )

    return Checker.of({ begin: () => Effect.succeed(signIn), answer })
  }),
)
