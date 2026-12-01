import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import * as Totp from "@effect-oidc/totp/Totp"
import { assert, layer } from "@effect/vitest"
import { Effect, Fiber, Option, Redacted, Schema } from "effect"
import { TestClock } from "effect/testing"
import { NewPassword, Passwords } from "../src/passwords/Passwords.ts"
import type { User } from "../src/users/User.ts"
import { Users } from "../src/users/Users.ts"
import { profile } from "./Domain.ts"
import * as Product from "./Product.ts"

const decodePassword = Schema.decodeEffect(NewPassword)

const right = "correct horse battery"

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

const unbase32 = (text: string): Uint8Array => {
  const bits = text
    .split("")
    .map((letter) => ALPHABET.indexOf(letter).toString(2).padStart(5, "0"))
    .join("")

  return Uint8Array.from((bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2)))
}

const withPassword = Effect.fnUntraced(function* (name: string) {
  const passwords = yield* Passwords
  const users = yield* Users
  const user = yield* users.create(profile(name))
  yield* passwords.set(user.id, yield* Effect.orDie(decodePassword(right)))

  return user
})

const signIn = Effect.fnUntraced(function* (
  username: string,
  password = right,
  code = "",
  address = "192.0.2.1",
) {
  const passwords = yield* Passwords
  const verified = yield* passwords.check({
    username,
    password: Redacted.make(password),
    code,
    address: Option.some(address),
  })

  return Option.getOrUndefined(Option.map(verified, ({ amr }) => amr.join(" ")))
})

const withCodes = Effect.fnUntraced(function* (user: User) {
  const passwords = yield* Passwords
  const { secret, uri } = yield* passwords.startCode(user)
  const key = Redacted.make(unbase32(Redacted.value(secret)))
  const code = yield* Totp.codeNow(key)
  const recovery = yield* passwords.confirmCode(user.id, code)

  return { code, key, uri, recovery: Option.getOrElse(recovery, () => []) }
})

const nextStep = TestClock.adjust("30 seconds")

layer(Product.layerWith({ OIDC_PASSWORDS: "true" }))("passwords", (it) => {
  it.effect("let in the right person with the right password only", () =>
    Effect.gen(function* () {
      const users = yield* Users
      const ada = yield* withPassword("pass-ada")
      yield* users.create(profile("pass-none"))
      const answers = yield* Effect.all([
        signIn("pass-ada"),
        signIn(" PASS-ADA "),
        signIn("pass-ada", "wrong"),
        signIn("pass-none"),
        signIn("nobody"),
        signIn("not a name"),
      ])
      yield* users.update(ada.id, { ...ada, disabled: true })
      const disabled = yield* signIn("pass-ada")

      assert.deepStrictEqual(answers, ["pwd", "pwd", undefined, undefined, undefined, undefined])
      assert.isUndefined(disabled)
    }),
  )

  it.effect("stop answering after ten tries in five minutes", () =>
    Effect.gen(function* () {
      yield* withPassword("pass-guess")
      yield* Effect.replicateEffect(signIn("pass-guess", "wrong"), 10)
      const locked = yield* signIn("pass-guess")
      const elsewhere = yield* signIn("pass-guess", right, "", "192.0.2.2")
      yield* TestClock.adjust("6 minutes")
      const later = yield* signIn("pass-guess")

      assert.deepStrictEqual([locked, elsewhere, later], [undefined, "pwd", "pwd"])
    }),
  )

  it.effect("can be changed, keeping the codes, and removed", () =>
    Effect.gen(function* () {
      const passwords = yield* Passwords
      const bob = yield* withPassword("pass-bob")
      yield* withCodes(bob)
      yield* passwords.set(bob.id, yield* Effect.orDie(decodePassword("another long one")))
      const status = yield* passwords.status(bob.id)
      yield* passwords.remove(bob.id)
      const gone = yield* passwords.status(bob.id)

      assert.deepStrictEqual(status, { isSet: true, recoveryLeft: Option.some(10) })
      assert.deepStrictEqual(gone, { isSet: false, recoveryLeft: Option.none() })
    }),
  )

  it.effect("with codes need one, and each code works once", () =>
    Effect.gen(function* () {
      const cat = yield* withPassword("pass-cat")
      const { code, key, uri } = yield* withCodes(cat)
      const reused = yield* signIn("pass-cat", right, code)
      yield* nextStep
      const fresh = yield* Totp.codeNow(key)
      const without = yield* signIn("pass-cat")
      const wrongPassword = yield* signIn("pass-cat", "wrong", fresh)
      const first = yield* signIn("pass-cat", right, `${fresh.slice(0, 3)} ${fresh.slice(3)}`)
      const again = yield* signIn("pass-cat", right, fresh)

      assert.include(Redacted.value(uri), "otpauth://totp/Sign%20in:pass-cat?secret=")
      assert.deepStrictEqual(
        [reused, without, wrongPassword, first, again],
        [undefined, undefined, undefined, "pwd otp mfa", undefined],
      )
    }),
  )

  it.effect("accept one of two racing sign-ins with the same code", () =>
    Effect.gen(function* () {
      const dan = yield* withPassword("pass-dan")
      const { key } = yield* withCodes(dan)
      yield* nextStep
      const code = yield* Totp.codeNow(key)
      const one = yield* Effect.forkChild(signIn("pass-dan", right, code))
      const two = yield* Effect.forkChild(signIn("pass-dan", right, code))
      const answers = yield* Effect.all([Fiber.join(one), Fiber.join(two)])

      assert.strictEqual(answers.filter((answer) => answer !== undefined).length, 1)
    }),
  )

  it.effect("take a recovery code once, and lose the codes when they are turned off", () =>
    Effect.gen(function* () {
      const passwords = yield* Passwords
      const eve = yield* withPassword("pass-eve")
      const { recovery } = yield* withCodes(eve)
      const [spare = ""] = recovery
      const used = yield* signIn("pass-eve", right, spare.toLowerCase())
      const again = yield* signIn("pass-eve", right, spare)
      const status = yield* passwords.status(eve.id)
      yield* passwords.removeCode(eve.id)
      const without = yield* signIn("pass-eve")

      assert.strictEqual(recovery.length, 10)
      assert.match(spare, /^[A-Z2-7]{16}$/)
      assert.deepStrictEqual([used, again, without], ["pwd otp mfa", undefined, "pwd"])
      assert.deepStrictEqual(status.recoveryLeft, Option.some(9))
    }),
  )

  it.effect("set up codes only with a matching one, in time, and with a password", () =>
    Effect.gen(function* () {
      const passwords = yield* Passwords
      const users = yield* Users
      const fay = yield* withPassword("pass-fay")
      const bare = yield* users.create(profile("pass-bare"))
      const unstarted = yield* passwords.confirmCode(fay.id, "000000")
      const { secret } = yield* passwords.startCode(fay)
      const key = Redacted.make(unbase32(Redacted.value(secret)))
      const wrong = yield* passwords.confirmCode(fay.id, "not it")
      yield* TestClock.adjust("16 minutes")
      const late = yield* passwords.confirmCode(fay.id, yield* Totp.codeNow(key))
      const { recovery } = yield* withCodes(bare)

      assert.deepStrictEqual(
        [unstarted, wrong, late],
        [Option.none(), Option.none(), Option.none()],
      )
      assert.deepStrictEqual(recovery, [])
    }),
  )

  it.effect("must be long enough", () =>
    Effect.gen(function* () {
      const isShortTaken = yield* Effect.isSuccess(decodePassword("eleven char"))
      const isLongTaken = yield* Effect.isSuccess(decodePassword("x".repeat(257)))

      assert.deepStrictEqual([isShortTaken, isLongTaken], [false, false])
    }),
  )
})

layer(Product.layer)("without passwords", (it) => {
  it.effect("nobody gets in with one", () =>
    Effect.gen(function* () {
      yield* withPassword("off-ada")
      const passwords = yield* Passwords
      const status = yield* passwords.status(AccountId.make("nobody"))

      assert.isUndefined(yield* signIn("off-ada"))
      assert.isFalse(status.isSet)
    }),
  )
})
