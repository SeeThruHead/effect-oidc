import { Passkeys } from "@effect-oidc/passkeys/Passkeys"
import {
  Checker,
  CheckerError,
  type Asking,
  type Checked,
} from "@effect-oidc/provider/steps/Checker"
import type { Answer, Method, Prompt } from "@effect-oidc/provider/steps/Step"
import { Effect, Layer, Option, Redacted, Schema } from "effect"
import { AuditLog, type Seen } from "../audit/AuditLog.ts"
import { Settings } from "../app/Settings.ts"
import { LinkMail } from "../mail/LinkMail.ts"
import { Passwords } from "../passwords/Passwords.ts"
import { Newcomer, SignUps } from "../signup/SignUps.ts"
import { PasskeySignIn, USED_PASSKEY } from "./PasskeySignIn.ts"
import { SignInLog } from "./SignInLog.ts"

const NO_MATCH = "That did not match. Check the username, password and code."

const USED_SIGN_UP = ["otp"]

const decodeNewcomer = Schema.decodeUnknownOption(Newcomer)

const NOT_RECOGNISED = "That passkey was not recognised. Try another one."

const pending = (prompt: Prompt): Checked => ({ _tag: "Pending", prompt, state: null })

const signedIn = (
  verified: Extract<Checked, { readonly _tag: "Checked" }>["verified"],
): Checked => ({
  _tag: "Checked",
  verified,
})

const codeOf = (code: Redacted.Redacted | undefined): string =>
  code === undefined ? "" : Redacted.value(code)

const seenOf = ({ address, agent }: Asking): Seen => ({
  address: Option.getOrElse(address, () => ""),
  agent,
})

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json))

export const layer = Layer.effect(
  Checker,
  Effect.gen(function* () {
    const audit = yield* AuditLog
    const passkeys = yield* Passkeys
    const passwords = yield* Passwords
    const signIns = yield* PasskeySignIn
    const signInLog = yield* SignInLog
    const { emailSignIn } = yield* Settings
    const linkMail = yield* LinkMail
    const byEmail = emailSignIn && linkMail.isOn
    const signUps = yield* SignUps
    const methods: ReadonlyArray<Method> = [
      "passkey",
      ...(passwords.isOn ? (["password", "code"] as const) : []),
      ...(byEmail ? (["email_link"] as const) : []),
      ...(signUps.isOpen ? (["sign_up"] as const) : []),
    ]
    const signIn: Prompt = { _tag: "SignIn", methods }
    const refused = (code: "not_matched" | "not_allowed", words: string) =>
      pending({ ...signIn, problem: { code, words } })

    const withPassword = Effect.fnUntraced(function* (
      asking: Asking,
      given: Extract<Answer, { readonly _tag: "Password" }>,
    ) {
      const seen = seenOf(asking)
      const checked = yield* passwords.check({
        address: asking.address,
        username: given.username,
        password: given.password,
        code: codeOf(given.code),
      })
      if (Option.isNone(checked)) {
        yield* audit.append({ _tag: "SignInFailed", reason: "password" }, undefined, seen)

        return refused("not_matched", NO_MATCH)
      }

      const { amr, asOf, user } = checked.value
      yield* signInLog.record({ _tag: "SignedIn", method: "password" }, user.id, seen)

      return signedIn({ account: user.id, amr, asOf })
    })

    const withPasskey = Effect.fnUntraced(function* (asking: Asking, assertion: Schema.Json) {
      const seen = seenOf(asking)
      const holder = yield* signIns.holderOf(encodeJson(assertion), seen)
      if (Option.isNone(holder)) return refused("not_matched", NOT_RECOGNISED)

      const { asOf, user } = holder.value
      yield* signIns.recordFor(user, seen)

      return signedIn({ account: user.id, amr: USED_PASSKEY, asOf })
    })

    const signUp = Effect.fnUntraced(function* (
      asking: Asking,
      given: Extract<Answer, { readonly _tag: "SignUp" }>,
    ) {
      const newcomer = decodeNewcomer({
        username: given.username.trim().toLowerCase(),
        firstName: given.firstName.trim(),
        lastName: given.lastName.trim(),
      })
      if (Option.isNone(newcomer)) return refused("not_allowed", "check the username and name")
      return yield* signUps.openly(newcomer.value, seenOf(asking)).pipe(
        Effect.map(({ id }) => signedIn({ account: id, amr: USED_SIGN_UP })),
        Effect.catchTag("Refused", ({ reason }) => Effect.succeed(refused("not_allowed", reason))),
      )
    })

    const challenge = Effect.map(passkeys.startSignIn, (options): Checked =>
      pending({ _tag: "PasskeyChallenge", options }),
    )

    const answer = Effect.fn("StepChecker.answer")(
      function* (asking: Asking, _state: Schema.Json, given: Answer) {
        if (given._tag === "PasskeyOptions") return yield* challenge
        if (given._tag === "Passkey") return yield* withPasskey(asking, given.assertion)
        if (given._tag === "Password" && passwords.isOn) return yield* withPassword(asking, given)
        if (given._tag === "SignUp" && signUps.isOpen) return yield* signUp(asking, given)
        if (given._tag === "EmailLink" && byEmail) {
          yield* linkMail.ask(given.address, asking.address)

          return pending({ _tag: "LinkSent" })
        }

        return refused("not_allowed", "sign in another way")
      },
      Effect.mapError((cause) => new CheckerError({ cause })),
    )

    return Checker.of({ begin: () => Effect.succeed(signIn), answer })
  }),
)
