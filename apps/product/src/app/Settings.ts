import { Issuer } from "@effect-oidc/provider/identifier/Uris"
import type { Networks } from "@effect-oidc/provider/outgoing/Networks"
import { isRandom } from "@effect-oidc/provider/rotating-keys/WrappingKey"
import { HeaderText } from "@effect-oidc/smtp/Mail"
import { Origin, RpId } from "@effect-oidc/webauthn/Ids"
import {
  Config,
  Context,
  Duration,
  Effect,
  FileSystem,
  Layer,
  Option,
  Redacted,
  Schema,
} from "effect"
import { Username } from "../users/User.ts"
import { readBranding, type Branding } from "./BrandingSettings.ts"
import { readFrontEnd } from "./FrontEndSettings.ts"
import { readDirectorySettings, type DirectorySettings } from "./DirectorySettings.ts"
import { readLocationSettings, type LocationSettings } from "./LocationSettings.ts"
import { readMailSettings, type MailSettings } from "./MailSettings.ts"
import { readSignOutSettings, type SignOutSettings } from "./SignOutSettings.ts"
import { SettingsInvalid } from "./SettingsInvalid.ts"

const DEFAULT_PORT = 8080

const NOT_A_KEY = "it is not a random key; make one with the wrapping-key command"

const readTrustedProxies = Effect.gen(function* () {
  const trusts = yield* Config.Boolean("OIDC_TRUST_PROXY").pipe(Config.withDefault(false))
  const count = yield* Config.Int("OIDC_TRUSTED_PROXIES").pipe(Config.withDefault(0))
  if (count < 0)
    return yield* new SettingsInvalid({ setting: "OIDC_TRUSTED_PROXIES", cause: "less than 0" })
  if (trusts && count === 0)
    return yield* new SettingsInvalid({
      setting: "OIDC_TRUST_PROXY",
      cause: "say how many proxies there are, in OIDC_TRUSTED_PROXIES",
    })

  return count
})

export class Settings extends Context.Service<
  Settings,
  {
    readonly issuer: Issuer
    readonly origin: Origin
    readonly rpId: RpId
    readonly appName: HeaderText
    readonly branding: Branding
    readonly adminName: Username
    readonly port: number
    readonly database: string
    readonly dataDirectory: string
    readonly wrappingKey: Redacted.Redacted
    readonly allowedNetworks: Networks
    readonly trustedProxies: number
    readonly otlp: Option.Option<string>
    readonly frontEnd: Option.Option<string>
    readonly mail: Option.Option<MailSettings>
    readonly directory: Option.Option<DirectorySettings>
    readonly emailSignIn: boolean
    readonly passwords: boolean
    readonly mcp: boolean
    readonly openSignUp: boolean
    readonly signInNotices: boolean
    readonly signInTime: Duration.Duration
    readonly signOut: SignOutSettings
    readonly locations: Option.Option<LocationSettings>
  }
>()("@effect-oidc/product/Settings") {
  static readonly layer = Layer.effect(
    Settings,
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const issuer = yield* Config.schema(Issuer, "OIDC_ISSUER")
      const url = new URL(issuer)
      const dataDirectory = yield* Config.String("OIDC_DATA_DIR").pipe(Config.withDefault("/data"))
      const keyFile = yield* Config.String("OIDC_WRAPPING_KEY_FILE").pipe(
        Config.withDefault("/config/wrapping-key"),
      )
      const keyText = yield* files
        .readFileString(keyFile)
        .pipe(Effect.mapError((cause) => new SettingsInvalid({ setting: keyFile, cause })))
      const wrappingKey = Redacted.make(keyText.trim())
      if (!isRandom(wrappingKey))
        return yield* new SettingsInvalid({ setting: keyFile, cause: NOT_A_KEY })
      const appName = yield* Config.schema(HeaderText, "OIDC_APP_NAME").pipe(
        Config.withDefault(HeaderText.make("Sign in")),
      )

      return Settings.of({
        issuer,
        origin: Origin.make(url.origin),
        rpId: RpId.make(url.hostname),
        appName,
        branding: yield* readBranding(appName),
        mail: yield* readMailSettings(appName),
        directory: yield* readDirectorySettings,
        locations: yield* readLocationSettings,
        signInTime: yield* Config.Duration("OIDC_SIGN_IN_TIME").pipe(
          Config.withDefault(Duration.hours(1)),
        ),
        signOut: yield* readSignOutSettings,
        emailSignIn: yield* Config.Boolean("OIDC_EMAIL_SIGN_IN").pipe(Config.withDefault(false)),
        passwords: yield* Config.Boolean("OIDC_PASSWORDS").pipe(Config.withDefault(false)),
        mcp: yield* Config.Boolean("OIDC_MCP").pipe(Config.withDefault(false)),
        signInNotices: yield* Config.Boolean("OIDC_SIGN_IN_NOTICES").pipe(
          Config.withDefault(false),
        ),
        openSignUp: yield* Config.Boolean("OIDC_OPEN_SIGN_UP").pipe(Config.withDefault(false)),
        adminName: yield* Config.schema(Username, "OIDC_ADMIN").pipe(
          Config.withDefault(Username.make("admin")),
        ),
        port: yield* Config.Int("PORT").pipe(Config.withDefault(DEFAULT_PORT)),
        database: yield* Config.String("OIDC_DATABASE_URL").pipe(
          Config.withDefault(`sqlite:${dataDirectory}/product.db`),
        ),
        dataDirectory,
        wrappingKey,
        allowedNetworks: yield* Config.Array(
          Schema.IpNetworkFromString,
          "OIDC_ALLOWED_NETWORKS",
        ).pipe(Config.withDefault([])),
        trustedProxies: yield* readTrustedProxies,
        otlp: yield* Config.option(Config.String("OTEL_EXPORTER_OTLP_ENDPOINT")),
        frontEnd: yield* readFrontEnd(issuer),
      })
    }),
  )
}
