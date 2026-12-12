import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { groupOf } from "@effect-oidc/provider/http/ClientAddress"
import * as Outbox from "@effect-oidc/provider/storage/Outbox"
import { Tries, type Limit } from "@effect-oidc/provider/tries/Tries"
import * as Table from "@effect-oidc/provider/storage/Table"
import { HeaderText, MailAddress, type Mail } from "@effect-oidc/smtp/Mail"
import { Mailer } from "@effect-oidc/smtp/Mailer"
import { Context, DateTime, Duration, Effect, Layer, Option, Schema } from "effect"
import { Settings } from "../app/Settings.ts"
import { AuditEvent, AuditLog, fromInside } from "../audit/AuditLog.ts"
import { OneTimeLinks } from "../links/OneTimeLinks.ts"
import { Email, displayName, type User } from "../users/User.ts"
import { Users } from "../users/Users.ts"
import * as VerifiedEmail from "../users/VerifiedEmail.ts"

const ONE_AT_A_TIME = Duration.minutes(1)

const LinkRequest = Schema.Struct({
  account: AccountId,
  purpose: Schema.Literals(["invite", "sign-in"]),
})
export type LinkRequest = typeof LinkRequest.Type

const decodeEmail = Schema.decodeOption(Email)

const linkLimits = (email: string, from: Option.Option<string>): ReadonlyArray<Limit> => [
  { name: `link ${email}`, most: 5, within: Duration.hours(1) },
  ...Option.toArray(
    Option.map(from, (address) => ({
      name: `links from ${groupOf(address)}`,
      most: 20,
      within: Duration.hours(1),
    })),
  ),
]

const Asked = Schema.Struct({ address: Email })
type Asked = typeof Asked.Type

type Purpose = LinkRequest["purpose"]

const lifetimes: { readonly [P in Purpose]: Duration.Duration } = {
  invite: Duration.days(2),
  "sign-in": Duration.minutes(15),
}

const validFor: { readonly [P in Purpose]: string } = {
  invite: "two days",
  "sign-in": "15 minutes",
}

export class LinkMailUnavailable extends Schema.TaggedError<
  LinkMailUnavailable,
  { readonly brand: unique symbol }
>()("LinkMailUnavailable", { cause: Schema.Defect() }) {}

const isMailAddress = Schema.is(MailAddress)

const addressFor = (user: User, purpose: Purpose): string | undefined =>
  purpose === "invite" ? user.email : Option.getOrUndefined(VerifiedEmail.of(user))

const textFor = (options: {
  readonly user: User
  readonly appName: string
  readonly url: string
  readonly purpose: Purpose
}): string =>
  [
    `Hello ${displayName(options.user)},`,
    "",
    `Open this link to sign in to ${options.appName}:`,
    "",
    options.url,
    "",
    `It works once, for ${validFor[options.purpose]}. If you did not expect it, ignore this mail: nothing has changed.`,
    "",
  ].join("\r\n")

const minuteOf = (at: DateTime.Utc): number =>
  Math.floor(DateTime.toEpochMillis(at) / Duration.toMillis(ONE_AT_A_TIME))

export class LinkMail extends Context.Service<
  LinkMail,
  {
    readonly isOn: boolean
    readonly request: (request: LinkRequest) => Effect.Effect<void, LinkMailUnavailable>
    readonly requestFor: (address: Email) => Effect.Effect<void, LinkMailUnavailable>
    readonly ask: (
      address: string,
      from: Option.Option<string>,
    ) => Effect.Effect<void, LinkMailUnavailable>
  }
>()("@effect-oidc/product/LinkMail") {
  static readonly layerOff = Layer.succeed(
    LinkMail,
    LinkMail.of({
      isOn: false,
      request: Effect.fnUntraced(function* () {
        return yield* new LinkMailUnavailable({ cause: "mail is not set up" })
      }),
      requestFor: Effect.fnUntraced(function* () {
        return yield* new LinkMailUnavailable({ cause: "mail is not set up" })
      }),
      ask: Effect.fnUntraced(function* () {
        return yield* new LinkMailUnavailable({ cause: "mail is not set up" })
      }),
    }),
  )

  static readonly layer = (from: Mail["from"]) =>
    Layer.effect(
      LinkMail,
      Effect.gen(function* () {
        const { appName, issuer } = yield* Settings
        const audit = yield* AuditLog
        const links = yield* OneTimeLinks
        const mailer = yield* Mailer
        const users = yield* Users
        const tries = yield* Tries
        const sent = yield* Table.make("mail-sent", LinkRequest)

        const mailTo = Effect.fnUntraced(function* (user: User, to: MailAddress, purpose: Purpose) {
          const sentTo = purpose === "invite" ? user.email : undefined
          const token = yield* links.make(user.id, purpose, lifetimes[purpose], sentTo)
          const url = `${issuer}/link/${token}`
          yield* mailer.send({
            from,
            to,
            subject: HeaderText.make(`Sign in to ${appName}`),
            text: textFor({ user, appName, url, purpose }),
          })
          yield* audit.append(AuditEvent.cases.LinkMade.make({ purpose }), user.id, fromInside)
        })

        const deliver = Effect.fn("LinkMail.deliver")(
          function* ({ account, purpose }: LinkRequest) {
            const found = yield* users.find(account)
            const enabled = Option.filter(found, ({ disabled }) => !disabled)
            if (Option.isNone(enabled)) return
            const to = addressFor(enabled.value, purpose)
            if (!isMailAddress(to)) return

            yield* mailTo(enabled.value, to, purpose)
          },
          Effect.catchTag("SmtpRefused", (error) =>
            error.isPermanent ? Effect.logWarning("mail was refused", error) : Effect.fail(error),
          ),
        )

        const outbox = yield* Outbox.make({ name: "mail-outbox", payload: LinkRequest, deliver })
        yield* outbox.start

        const request = Effect.fn("LinkMail.request")(
          function* (wanted: LinkRequest) {
            const now = yield* DateTime.now
            const key = `${wanted.account} ${wanted.purpose} ${minuteOf(now)}`
            const expiresAt = DateTime.addDuration(now, ONE_AT_A_TIME)
            const isFirst = yield* sent.insert(key, wanted, { expiresAt })
            if (isFirst) yield* outbox.add([wanted])
          },
          Effect.mapError((cause) => new LinkMailUnavailable({ cause })),
        )

        const lookup = Effect.fn("LinkMail.lookup")(function* ({ address }: Asked) {
          const found = yield* users.withEmail(address)
          if (Option.isSome(found)) yield* request({ account: found.value.id, purpose: "sign-in" })
        })

        const lookups = yield* Outbox.make({
          name: "mail-lookups",
          payload: Asked,
          deliver: lookup,
        })
        yield* lookups.start

        const requestFor = Effect.fn("LinkMail.requestFor")(
          (address: Email) => lookups.add([{ address }]),
          Effect.mapError((cause) => new LinkMailUnavailable({ cause })),
        )

        const ask = Effect.fn("LinkMail.ask")(
          function* (address: string, place: Option.Option<string>) {
            const email = decodeEmail(address.trim().toLowerCase())
            if (Option.isNone(email)) return

            const mayAsk = yield* tries.allows(linkLimits(email.value, place))
            if (mayAsk) yield* requestFor(email.value)
          },
          Effect.mapError((cause) => new LinkMailUnavailable({ cause })),
        )

        return LinkMail.of({ isOn: true, request, requestFor, ask })
      }),
    )
}
