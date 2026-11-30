import { Issuer } from "@effect-oidc/core/Uris"
import { Origin, RpId } from "@effect-oidc/webauthn/Ids"
import { Config, Context, Effect, FileSystem, Layer, Option, Redacted, Schema } from "effect"
import { Username } from "../users/User.ts"

const DEFAULT_PORT = 8080

export class SettingsInvalid extends Schema.TaggedError<
  SettingsInvalid,
  { readonly brand: unique symbol }
>()("SettingsInvalid", { setting: Schema.String, cause: Schema.Defect() }) {
  override get message() {
    return `${this.setting} cannot be used: ${String(this.cause)}`
  }
}

export class Settings extends Context.Service<
  Settings,
  {
    readonly issuer: Issuer
    readonly origin: Origin
    readonly rpId: RpId
    readonly appName: string
    readonly adminName: Username
    readonly port: number
    readonly database: string
    readonly dataDirectory: string
    readonly wrappingKey: Redacted.Redacted
    readonly trustProxy: boolean
    readonly otlp: Option.Option<string>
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
      const wrappingKey = yield* files
        .readFileString(keyFile)
        .pipe(Effect.mapError((cause) => new SettingsInvalid({ setting: keyFile, cause })))

      return Settings.of({
        issuer,
        origin: Origin.make(url.origin),
        rpId: RpId.make(url.hostname),
        appName: yield* Config.String("OIDC_APP_NAME").pipe(Config.withDefault("Sign in")),
        adminName: yield* Config.schema(Username, "OIDC_ADMIN").pipe(
          Config.withDefault(Username.make("admin")),
        ),
        port: yield* Config.Int("PORT").pipe(Config.withDefault(DEFAULT_PORT)),
        database: yield* Config.String("OIDC_DATABASE_URL").pipe(
          Config.withDefault(`sqlite:${dataDirectory}/product.db`),
        ),
        dataDirectory,
        wrappingKey: Redacted.make(wrappingKey.trim()),
        trustProxy: yield* Config.Boolean("OIDC_TRUST_PROXY").pipe(Config.withDefault(false)),
        otlp: yield* Config.option(Config.String("OTEL_EXPORTER_OTLP_ENDPOINT")),
      })
    }),
  )
}
