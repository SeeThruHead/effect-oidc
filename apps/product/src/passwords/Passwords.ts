import { Endings } from "@effect-oidc/provider/account/Endings"
import { AccountId, SecretHash } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import * as Totp from "@effect-oidc/totp/Totp"
import { Context, DateTime, Duration, Effect, Layer, Option, Redacted, Schema } from "effect"
import { Mac, Password, SecureRandom } from "effect/crypto"
import { RateLimiter } from "effect/persistence"
import { Settings } from "../app/Settings.ts"
import { Username, type User } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import { Sealed, SealedBytes } from "./Sealed.ts"

const ATTEMPTS = { window: "5 minutes", limit: 10 } as const

const SECRET_BYTES = 20

const RECOVERY_BYTES = 10

const RECOVERY_CODES = 10

const SETUP = Duration.minutes(15)

export const NewPassword = Schema.RedactedFromValue(
  Schema.String.check(Schema.isMinLength(12), Schema.isMaxLength(256)),
)
export type NewPassword = typeof NewPassword.Type

const Stored = Schema.Struct({
  account: AccountId,
  hash: Schema.String,
  code: Schema.optionalKey(
    Schema.Struct({
      secret: SealedBytes,
      lastCounter: Schema.Int,
      recovery: Schema.Array(SecretHash),
    }),
  ),
})
type Stored = typeof Stored.Type

type CodeSettings = NonNullable<Stored["code"]>

const Setup = Schema.Struct({ secret: SealedBytes, expiresAt: Schema.DateTimeUtc })

export type Status = { readonly isSet: boolean; readonly recoveryLeft: Option.Option<number> }

export type Enrolment = { readonly secret: Redacted.Redacted; readonly uri: Redacted.Redacted }

export type Verified = {
  readonly user: User
  readonly amr: ReadonlyArray<string>
  readonly asOf: number
}

export type Attempt = {
  readonly username: string
  readonly password: Redacted.Redacted
  readonly code: string
}

export class PasswordsUnavailable extends Schema.TaggedError<
  PasswordsUnavailable,
  { readonly brand: unique symbol }
>()("PasswordsUnavailable", { cause: Schema.Defect() }) {}

const unavailable = Effect.mapError((cause: unknown) => new PasswordsUnavailable({ cause }))

const nobody = { id: AccountId.make("nobody") }

const decodeUsername = Schema.decodeOption(Username)

const withoutSpaces = (code: string): string => code.replaceAll(/[\s-]/g, "").toUpperCase()

const statusOf = (stored: Option.Option<Stored>): Status => ({
  isSet: Option.isSome(stored),
  recoveryLeft: Option.flatMap(stored, ({ code }) =>
    Option.map(Option.fromUndefinedOr(code), ({ recovery }) => recovery.length),
  ),
})

const withoutCode = ({ account, hash }: Stored): Stored => ({ account, hash })

type Spending = (settings: CodeSettings) => Option.Option<CodeSettings>

const spendCounter =
  (counter: number): Spending =>
  (settings) =>
    settings.lastCounter < counter
      ? Option.some({ ...settings, lastCounter: counter })
      : Option.none()

const spendRecovery =
  (hash: SecretHash): Spending =>
  (settings) =>
    settings.recovery.includes(hash)
      ? Option.some({ ...settings, recovery: settings.recovery.filter((each) => each !== hash) })
      : Option.none()

const spending =
  (spend: Spending) =>
  (stored: Stored): Table.Change<Stored, boolean> =>
    Option.match(Option.flatMap(Option.fromUndefinedOr(stored.code), spend), {
      onNone: () => ({ value: stored, result: false }),
      onSome: (code) => ({ value: { ...stored, code }, result: true }),
    })

export class Passwords extends Context.Service<
  Passwords,
  {
    readonly isOn: boolean
    readonly status: (account: AccountId) => Effect.Effect<Status, PasswordsUnavailable>
    readonly set: (
      account: AccountId,
      password: NewPassword,
    ) => Effect.Effect<void, PasswordsUnavailable>
    readonly remove: (account: AccountId) => Effect.Effect<void, PasswordsUnavailable>
    readonly startCode: (user: User) => Effect.Effect<Enrolment, PasswordsUnavailable>
    readonly confirmCode: (
      account: AccountId,
      code: string,
    ) => Effect.Effect<Option.Option<ReadonlyArray<string>>, PasswordsUnavailable>
    readonly removeCode: (account: AccountId) => Effect.Effect<void, PasswordsUnavailable>
    readonly check: (
      attempt: Attempt,
    ) => Effect.Effect<Option.Option<Verified>, PasswordsUnavailable>
  }
>()("@effect-oidc/product/Passwords") {
  static readonly layer = Layer.effect(
    Passwords,
    Effect.gen(function* () {
      const { appName, passwords: isOn } = yield* Settings
      const endings = yield* Endings
      const limiter = yield* RateLimiter.RateLimiter
      const mac = yield* Effect.context<Mac.Mac>()
      const passwords = yield* Password.Password
      const random = yield* SecureRandom.SecureRandom
      const sealed = yield* Sealed
      const secrets = yield* Secrets
      const users = yield* Users
      const table = yield* Table.make("passwords", Stored)
      const setups = yield* Table.make("code-setups", Setup)
      const decoy = yield* passwords.hash("nobody has this password")

      const set = Effect.fn("Passwords.set")(function* (account: AccountId, password: NewPassword) {
        const hash = yield* passwords.hash(password)
        const changed = yield* table.change(account, (stored) => ({
          value: { ...stored, hash },
          result: true,
        }))
        if (Option.isNone(changed)) yield* table.put(account, { account, hash }, {})
      }, unavailable)

      const startCode = Effect.fn("Passwords.startCode")(function* (user: User) {
        const now = yield* DateTime.now
        const bytes = yield* random.randomBytes(SECRET_BYTES)
        const secret = Redacted.make(bytes)
        const expiresAt = DateTime.addDuration(now, SETUP)
        const setup = { secret: yield* sealed.seal(secret), expiresAt }
        yield* setups.put(user.id, setup, { expiresAt })
        const enrolment: Enrolment = {
          secret: Redacted.make(Totp.base32(bytes)),
          uri: Totp.uri({ secret, issuer: appName, account: user.username }),
        }

        return enrolment
      }, unavailable)

      const matchingCounter = Effect.fnUntraced(function* (
        secret: SealedBytes,
        code: string,
        lastCounter: number,
      ) {
        const opened = yield* sealed.open(secret)
        const matched = yield* Totp.verify({ secret: opened, code, lastCounter })

        return Option.map(matched, ({ counter }) => counter)
      }, Effect.provideContext(mac))

      const newRecoveryCode = Effect.map(random.randomBytes(RECOVERY_BYTES), Totp.base32)

      const confirmCode = Effect.fn("Passwords.confirmCode")(function* (
        account: AccountId,
        code: string,
      ) {
        const now = yield* DateTime.now
        const setup = yield* setups.find(account)
        const live = Option.filter(setup, ({ expiresAt }) => DateTime.isLessThan(now, expiresAt))
        if (Option.isNone(live)) return Option.none()

        const { secret } = live.value
        const counter = yield* matchingCounter(secret, withoutSpaces(code), -1)
        if (Option.isNone(counter)) return Option.none()

        const codes = yield* Effect.replicateEffect(newRecoveryCode, RECOVERY_CODES)
        const recovery = yield* Effect.forEach(codes, secrets.hash)
        const changed = yield* table.change(account, (stored) => ({
          value: { ...stored, code: { secret, lastCounter: counter.value, recovery } },
          result: codes,
        }))
        yield* setups.remove(account)

        return changed
      }, unavailable)

      const spend = Effect.fnUntraced(function* (account: AccountId, how: Spending) {
        const spent = yield* table.change(account, spending(how))

        return Option.contains(spent, true)
      })

      const passesCode = Effect.fnUntraced(function* (
        { account }: Stored,
        settings: CodeSettings,
        given: string,
      ) {
        const code = withoutSpaces(given)
        const counter = yield* matchingCounter(settings.secret, code, settings.lastCounter)
        if (Option.isSome(counter)) return yield* spend(account, spendCounter(counter.value))

        const hash = yield* secrets.hash(code)

        return yield* spend(account, spendRecovery(hash))
      })

      const amrFor = Effect.fnUntraced(function* (stored: Stored, code: string) {
        if (stored.code === undefined) return Option.some(["pwd"])
        const passes = yield* passesCode(stored, stored.code, code)

        return passes ? Option.some(["pwd", "otp", "mfa"]) : Option.none()
      })

      const holder = Effect.fnUntraced(function* (text: string) {
        const username = decodeUsername(text.trim().toLowerCase())
        const named = yield* Effect.transposeOption(Option.map(username, users.named))
        const { id } = Option.getOrElse(Option.flatten(named), () => nobody)
        const { times: asOf } = yield* endings.of(id)
        const user = yield* users.find(id)
        const stored = yield* table.find(id)

        return Option.all({
          user: Option.filter(user, ({ disabled }) => !disabled),
          stored,
          asOf: Option.some(asOf),
        })
      })

      const prove = Effect.fnUntraced(function* ({ code, password, username }: Attempt) {
        const held = yield* holder(username)
        const hash = Option.match(held, {
          onNone: () => decoy,
          onSome: ({ stored }) => stored.hash,
        })
        const matches = yield* passwords.verify(password, hash)
        if (Option.isNone(held) || !matches) return Option.none()

        const { asOf, stored, user } = held.value
        const amr = yield* amrFor(stored, code)

        return Option.map(amr, (used): Verified => ({ user, amr: used, asOf }))
      })

      const check = Effect.fn("Passwords.check")(
        function* (attempt: Attempt) {
          if (!isOn) return Option.none()
          const key = `password:${attempt.username.trim().toLowerCase()}`
          yield* limiter.consume({ ...ATTEMPTS, key })

          return yield* prove(attempt)
        },
        Effect.catchTag("RateLimiterError", () => Effect.succeedNone),
        unavailable,
      )

      return Passwords.of({
        isOn,
        status: (account) => unavailable(Effect.map(table.find(account), statusOf)),
        set,
        remove: (account) => unavailable(Effect.asVoid(table.remove(account))),
        startCode,
        confirmCode,
        removeCode: (account) =>
          unavailable(
            Effect.asVoid(
              table.change(account, (stored) => ({
                value: withoutCode(stored),
                result: undefined,
              })),
            ),
          ),
        check,
      })
    }),
  )
}
