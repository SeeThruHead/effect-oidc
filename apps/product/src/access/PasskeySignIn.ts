import { Passkeys, SignInAnswer } from "@effect-oidc/passkeys/Passkeys"
import { Context, Effect, Layer, Option, Schema } from "effect"
import { AuditLog, type Seen } from "../audit/AuditLog.ts"
import type { User } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { SignInLog } from "./SignInLog.ts"

const decodeAnswer = Schema.decodeUnknownEffect(Schema.fromJsonString(SignInAnswer))

export const USED_PASSKEY = ["hwk", "user"]

export const NOT_RECOGNISED = "That passkey was not recognised. Try another one."

export class PasskeySignInFailed extends Schema.TaggedError<
  PasskeySignInFailed,
  { readonly brand: unique symbol }
>()("PasskeySignInFailed", { cause: Schema.Defect() }) {}

export class PasskeySignIn extends Context.Service<
  PasskeySignIn,
  {
    readonly holderOf: (
      answer: string,
      seen: Seen,
    ) => Effect.Effect<Option.Option<User>, PasskeySignInFailed>
    readonly recordFor: (user: User, seen: Seen) => Effect.Effect<void, PasskeySignInFailed>
  }
>()("@effect-oidc/product/PasskeySignIn") {
  static readonly layer = Layer.effect(
    PasskeySignIn,
    Effect.gen(function* () {
      const audit = yield* AuditLog
      const passkeys = yield* Passkeys
      const signInLog = yield* SignInLog
      const users = yield* Users

      const find = Effect.fnUntraced(
        function* (text: string) {
          const answer = yield* decodeAnswer(text)
          const passkey = yield* passkeys.signIn(answer)
          const user = yield* users.find(passkey.account)

          return Option.filter(user, ({ disabled }) => !disabled)
        },
        Effect.catchTag(["CeremonyRefused", "SchemaError"], () => Effect.succeedNone),
      )

      const holderOf = Effect.fn("PasskeySignIn.holderOf")(
        function* (answer: string, seen: Seen) {
          const holder = yield* find(answer)
          if (Option.isNone(holder))
            yield* audit.append({ _tag: "SignInFailed", reason: "passkey" }, undefined, seen)

          return holder
        },
        Effect.mapError((cause) => new PasskeySignInFailed({ cause })),
      )

      const recordFor = Effect.fn("PasskeySignIn.recordFor")(
        function* (user: User, seen: Seen) {
          yield* signInLog.record({ _tag: "SignedIn", method: "passkey" }, user.id, seen)
        },
        Effect.mapError((cause) => new PasskeySignInFailed({ cause })),
      )

      return PasskeySignIn.of({ holderOf, recordFor })
    }),
  )
}
