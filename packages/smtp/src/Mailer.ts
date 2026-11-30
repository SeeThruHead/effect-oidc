import { Context, DateTime, Duration, Effect, Layer, Redacted, Schema } from "effect"
import { SecureRandom } from "effect/crypto"
import { Base64 } from "effect/encoding"
import { Socket } from "effect/socket"
import { open, SmtpBroken, type Conversation, type Reply, type SmtpError } from "./Conversation.ts"
import { render, type Mail } from "./Mail.ts"

const TIMEOUT = Duration.seconds(30)

export const Security = Schema.TaggedUnion({
  Implicit: {
    servername: Schema.NonEmptyString,
    login: Schema.optionalKey(
      Schema.Struct({ user: Schema.String, password: Schema.Redacted(Schema.String) }),
    ),
  },
  StartTls: {
    servername: Schema.NonEmptyString,
    login: Schema.optionalKey(
      Schema.Struct({ user: Schema.String, password: Schema.Redacted(Schema.String) }),
    ),
  },
  Plain: {},
})
export type Security = typeof Security.Type

export type Options = {
  readonly greeting: string
  readonly security: Security
  readonly tls?: Pick<Socket.TlsUpgradeOptions, "ca">
}

type Login = { readonly user: string; readonly password: Redacted.Redacted }

const advertises = ({ lines }: Reply, name: string): boolean =>
  lines.some((line) => line.toUpperCase().split(" ")[0] === name)

const plainLogin = ({ password, user }: Login): string =>
  Base64.encode(new TextEncoder().encode(`\0${user}\0${Redacted.value(password)}`))

export const mailDate = (at: DateTime.Utc): string =>
  DateTime.toDateUtc(at).toUTCString().replace("GMT", "+0000")

export class Mailer extends Context.Service<
  Mailer,
  { readonly send: (mail: Mail) => Effect.Effect<void, SmtpError> }
>()("@effect-oidc/smtp/Mailer") {
  static readonly layer = (options: Options) =>
    Layer.effect(
      Mailer,
      Effect.gen(function* () {
        const { greeting, security, tls = {} } = options
        const random = yield* SecureRandom.SecureRandom
        const socket = yield* Socket.Socket

        const hello = (server: Conversation) => server.say("EHLO", `EHLO ${greeting}`, 250)

        const startTls = Effect.fnUntraced(function* (server: Conversation, servername: string) {
          const offered = yield* hello(server)
          if (!advertises(offered, "STARTTLS"))
            return yield* new SmtpBroken({ step: "STARTTLS", cause: "it is not offered" })

          yield* server.say("STARTTLS", "STARTTLS", 220)
          yield* server.secure({ ...tls, servername, rejectUnauthorized: true })
        })

        const greet = Effect.fnUntraced(function* (server: Conversation) {
          switch (security._tag) {
            case "Plain":
              return yield* server.expect("the greeting", 220)
            case "StartTls":
              yield* server.expect("the greeting", 220)

              return yield* startTls(server, security.servername)
            case "Implicit":
              yield* server.secure({
                ...tls,
                servername: security.servername,
                rejectUnauthorized: true,
              })

              return yield* server.expect("the greeting", 220)
          }
        })

        const logIn = (server: Conversation) => {
          if (security._tag === "Plain" || security.login === undefined) return Effect.void

          return server.say("AUTH", `AUTH PLAIN ${plainLogin(security.login)}`, 235)
        }

        const send = Effect.fn("Mailer.send")(
          function* (mail: Mail) {
            const now = yield* DateTime.now
            const id = yield* random.uuidV7()
            const server = yield* open(socket)
            yield* greet(server)
            yield* hello(server)
            yield* logIn(server)
            yield* server.say("MAIL", `MAIL FROM:<${mail.from.address}>`, 250)
            yield* server.say("RCPT", `RCPT TO:<${mail.to}>`, 250)
            yield* server.say("DATA", "DATA", 354)
            yield* server.say("the message", `${render(mail, { id, date: mailDate(now) })}.`, 250)
            yield* Effect.ignore(server.say("QUIT", "QUIT", 221))
          },
          Effect.scoped,
          Effect.timeoutOrElse({
            duration: TIMEOUT,
            orElse: () =>
              Effect.fail(new SmtpBroken({ step: "sending", cause: "it took too long" })),
          }),
        )

        return Mailer.of({ send })
      }),
    )
}
