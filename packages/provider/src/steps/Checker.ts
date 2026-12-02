import { Context, Effect, Layer, Option, Schema } from "effect"
import type { Client } from "../client/Client.ts"
import { Authenticator, type Verified } from "../pages/Authenticator.ts"
import type { Answer, Prompt } from "./Step.ts"

export class CheckerError extends Schema.TaggedError<
  CheckerError,
  { readonly brand: unique symbol }
>()("CheckerError", { cause: Schema.Defect() }) {}

export type Asking = {
  readonly app: Client
  readonly loginHint: Option.Option<string>
  readonly address: Option.Option<string>
  readonly agent: string
}

export type Checked =
  | { readonly _tag: "Checked"; readonly verified: Verified & { readonly asOf?: number } }
  | { readonly _tag: "Pending"; readonly prompt: Prompt; readonly state: Schema.Json }

const refused = (prompt: Prompt): Checked => ({ _tag: "Pending", prompt, state: null })

export class Checker extends Context.Service<
  Checker,
  {
    readonly begin: (asking: Asking) => Effect.Effect<Prompt, CheckerError>
    readonly answer: (
      asking: Asking,
      state: Schema.Json,
      answer: Answer,
    ) => Effect.Effect<Checked, CheckerError>
  }
>()("@effect-oidc/provider/steps/Checker") {
  static readonly layerAuthenticator = Layer.effect(
    Checker,
    Effect.gen(function* () {
      const authenticator = yield* Authenticator
      const signIn: Prompt = { _tag: "SignIn", methods: ["password"] }

      const answer = Effect.fnUntraced(
        function* (asking: Asking, _state: Schema.Json, given: Answer) {
          if (given._tag !== "Password")
            return refused({
              ...signIn,
              problem: { code: "not_allowed", words: "sign in with a password" },
            })

          const verified = yield* authenticator.check({
            username: given.username,
            password: given.password,
            address: asking.address,
          })

          return Option.match(verified, {
            onNone: () =>
              refused({
                ...signIn,
                problem: { code: "not_matched", words: "that username or password is not right" },
              }),
            onSome: (found): Checked => ({ _tag: "Checked", verified: found }),
          })
        },
        Effect.mapError((cause) => new CheckerError({ cause })),
      )

      return Checker.of({ begin: () => Effect.succeed(signIn), answer })
    }),
  )
}
