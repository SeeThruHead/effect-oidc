import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import * as Outbox from "@effect-oidc/provider/storage/Outbox"
import { HeaderText, MailAddress, type Mail } from "@effect-oidc/smtp/Mail"
import { Mailer } from "@effect-oidc/smtp/Mailer"
import { Context, DateTime, Effect, Layer, Option, Schema } from "effect"
import { Refused } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"
import type { Seen } from "../audit/AuditLog.ts"
import { displayName, type User } from "../users/User.ts"
import { Users } from "../users/Users.ts"

const Arrival = Schema.Struct({
  account: AccountId,
  at: Schema.DateTimeUtc,
  address: Schema.String,
  agent: Schema.String,
})
type Arrival = typeof Arrival.Type

const isMailAddress = Schema.is(MailAddress)

const onOneLine = (text: string): string => text.replaceAll(/\p{Cc}+/gu, " ")

const orUnknown = (text: string): string => (text === "" ? "unknown" : onOneLine(text))

const arrivalText = (user: User, appName: string, issuer: string, arrival: Arrival): string =>
  [
    `Hello ${onOneLine(displayName(user))},`,
    "",
    `Your account at ${appName} was signed in to from somewhere new.`,
    "",
    `When: ${DateTime.formatIso(arrival.at)}`,
    `Address: ${orUnknown(arrival.address)}`,
    `Browser: ${orUnknown(arrival.agent)}`,
    "",
    `If this was not you, sign out everywhere and remove what you do not know at ${issuer}/account.`,
    "",
  ].join("\r\n")

export class Notices extends Context.Service<
  Notices,
  {
    readonly isOn: boolean
    readonly arrived: (account: AccountId, seen: Seen) => Effect.Effect<void>
    readonly test: (user: User) => Effect.Effect<void, Refused>
  }
>()("@effect-oidc/product/Notices") {
  static readonly layerOff = Layer.succeed(
    Notices,
    Notices.of({
      isOn: false,
      arrived: () => Effect.void,
      test: Effect.fnUntraced(function* () {
        return yield* new Refused({ reason: "mail is not set up here" })
      }),
    }),
  )

  static readonly layer = (from: Mail["from"]) =>
    Layer.effect(
      Notices,
      Effect.gen(function* () {
        const { appName, issuer, signInNotices } = yield* Settings
        const mailer = yield* Mailer
        const users = yield* Users

        const deliver = Effect.fn("Notices.deliver")(
          function* (arrival: Arrival) {
            const found = yield* users.find(arrival.account)
            const enabled = Option.filter(found, ({ disabled }) => !disabled)
            if (Option.isNone(enabled)) return
            const { email } = enabled.value
            if (!isMailAddress(email)) return

            yield* mailer.send({
              from,
              to: email,
              subject: HeaderText.make(`New sign-in to ${appName}`),
              text: arrivalText(enabled.value, appName, issuer, arrival),
            })
          },
          Effect.catchTag("SmtpRefused", (error) =>
            error.isPermanent ? Effect.logWarning("mail was refused", error) : Effect.fail(error),
          ),
        )

        const outbox = yield* Outbox.make({ name: "notice-outbox", payload: Arrival, deliver })
        yield* outbox.start

        const arrived = Effect.fn("Notices.arrived")(
          function* (account: AccountId, { address, agent }: Seen) {
            const at = yield* DateTime.now
            yield* outbox.add([{ account, at, address, agent }])
          },
          Effect.catch((error) => Effect.logError(error)),
        )

        const test = Effect.fn("Notices.test")(function* ({ email }: User) {
          if (!isMailAddress(email))
            return yield* new Refused({ reason: "this person has no address mail can go to" })

          yield* mailer
            .send({
              from,
              to: email,
              subject: HeaderText.make(`Test mail from ${appName}`),
              text: "Mail works.\r\n",
            })
            .pipe(
              Effect.mapError(
                ({ message }) => new Refused({ reason: `the mail was not sent: ${message}` }),
              ),
            )
        })

        return Notices.of({
          isOn: true,
          arrived: signInNotices ? arrived : () => Effect.void,
          test,
        })
      }),
    )
}
