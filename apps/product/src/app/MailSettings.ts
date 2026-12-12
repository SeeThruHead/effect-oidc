import { MailAddress, type HeaderText } from "@effect-oidc/smtp/Mail"
import { Security } from "@effect-oidc/smtp/Mailer"
import { Config, Effect, FileSystem, Option, Redacted, Schema } from "effect"
import { SettingsInvalid } from "./SettingsInvalid.ts"

const DEFAULT_PORT = 587

export type MailSettings = {
  readonly host: string
  readonly port: number
  readonly security: Security
  readonly from: { readonly name: HeaderText; readonly address: MailAddress }
}

type Login = { readonly user: string; readonly password: Redacted.Redacted }

const Protection = Schema.Literals(["starttls", "implicit", "none"])

const readLogin = Effect.gen(function* () {
  const files = yield* FileSystem.FileSystem
  const user = yield* Config.option(Config.String("OIDC_SMTP_USER"))
  if (Option.isNone(user)) return Option.none<Login>()

  const path = yield* Config.String("OIDC_SMTP_PASSWORD_FILE")
  const password = yield* Effect.mapError(
    files.readFileString(path),
    (cause) => new SettingsInvalid({ setting: path, cause }),
  )

  return Option.some<Login>({ user: user.value, password: Redacted.make(password.trim()) })
})

const securityFor = Effect.fnUntraced(function* (
  protection: typeof Protection.Type,
  servername: string,
  login: Option.Option<Login>,
) {
  const withLogin = Option.match(login, {
    onNone: () => ({}),
    onSome: (value) => ({ login: value }),
  })
  if (protection === "starttls") return Security.cases.StartTls.make({ servername, ...withLogin })
  if (protection === "implicit") return Security.cases.Implicit.make({ servername, ...withLogin })
  if (Option.isSome(login))
    return yield* new SettingsInvalid({
      setting: "OIDC_SMTP_SECURITY",
      cause: "a password is never sent without TLS",
    })

  return Security.cases.Plain.make({})
})

export const readMailSettings = Effect.fn("MailSettings.read")(function* (appName: HeaderText) {
  const host = yield* Config.option(Config.NonEmptyString("OIDC_SMTP_HOST"))
  if (Option.isNone(host)) return Option.none<MailSettings>()

  const protection = yield* Config.schema(Protection, "OIDC_SMTP_SECURITY").pipe(
    Config.withDefault("starttls" as const),
  )
  const login = yield* readLogin
  const settings: MailSettings = {
    host: host.value,
    port: yield* Config.Int("OIDC_SMTP_PORT").pipe(Config.withDefault(DEFAULT_PORT)),
    security: yield* securityFor(protection, host.value, login),
    from: {
      name: appName,
      address: yield* Config.schema(MailAddress, "OIDC_MAIL_FROM"),
    },
  }

  return Option.some(settings)
})
