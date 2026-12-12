import { AccountId, ClientId } from "@effect-oidc/provider/identifier/Ids"
import { Issuer } from "@effect-oidc/provider/identifier/Uris"
import { isRandom } from "@effect-oidc/provider/rotating-keys/WrappingKey"
import type { Networks } from "@effect-oidc/provider/outgoing/Networks"
import { Config, Context, Effect, FileSystem, Layer, Option, Redacted, Schema } from "effect"
import { Yaml } from "effect/encoding"

const User = Schema.Struct({
  username: AccountId,
  password: Schema.String,
  claims: Schema.optionalKey(Schema.JsonObject),
})
export type User = typeof User.Type

const ConfiguredClient = Schema.Struct({
  client_id: ClientId,
  client_secret: Schema.optionalKey(Schema.String),
  client_secret_file: Schema.optionalKey(Schema.String),
  consent: Schema.optionalKey(Schema.Literals(["required", "implicit"])),
  pkce: Schema.optionalKey(Schema.Literals(["required", "optional"])),
  metadata: Schema.JsonObject,
})
export type ConfiguredClient = typeof ConfiguredClient.Type

const Features = Schema.Struct({
  registration: Schema.optionalKey(Schema.Boolean),
  registration_token_file: Schema.optionalKey(Schema.String),
  logout_backchannel: Schema.optionalKey(Schema.Boolean),
  logout_frontchannel: Schema.optionalKey(Schema.Boolean),
})

const File = Schema.Struct({
  issuer: Issuer,
  port: Schema.optionalKey(Schema.Int),
  database: Schema.optionalKey(Schema.String),
  users: Schema.optionalKey(Schema.Array(User)),
  clients: Schema.optionalKey(Schema.Array(ConfiguredClient)),
  features: Schema.optionalKey(Features),
  trusted_proxies: Schema.optionalKey(Schema.Int.check(Schema.isGreaterThan(0))),
  allowed_networks: Schema.optionalKey(Schema.Array(Schema.IpNetworkFromString)),
})

const decodeFile = Schema.decodeUnknownEffect(File)

const DEFAULT_PORT = 8080

const NOT_A_KEY = "it is not a random key; make one with the wrapping-key command"

const DEFAULT_DATABASE = "sqlite:/data/effect-oidc.db"

export class SettingsInvalid extends Schema.TaggedError<
  SettingsInvalid,
  { readonly brand: unique symbol }
>()("SettingsInvalid", { path: Schema.String, cause: Schema.Defect() }) {
  override get message() {
    return `${this.path} cannot be used: ${String(this.cause)}`
  }
}

export class Settings extends Context.Service<
  Settings,
  {
    readonly issuer: Issuer
    readonly port: number
    readonly database: string
    readonly users: ReadonlyArray<User>
    readonly clients: ReadonlyArray<ConfiguredClient>
    readonly features: typeof Features.Type
    readonly allowedNetworks: Networks
    readonly trustedProxies: number
    readonly wrappingKey: Redacted.Redacted
    readonly registrationToken: Option.Option<Redacted.Redacted>
    readonly otlp: Option.Option<string>
  }
>()("@effect-oidc/server/Settings") {
  static readonly layer = Layer.effect(
    Settings,
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const path = yield* Config.String("OIDC_CONFIG").pipe(
        Config.withDefault("/config/effect-oidc.yaml"),
      )
      const wrappingKeyFile = yield* Config.String("OIDC_WRAPPING_KEY_FILE").pipe(
        Config.withDefault("/config/wrapping-key"),
      )
      const database = yield* Config.option(Config.String("OIDC_DATABASE_URL"))
      const otlp = yield* Config.option(Config.String("OTEL_EXPORTER_OTLP_ENDPOINT"))

      const read = Effect.fnUntraced(function* (file: string) {
        const text = yield* files
          .readFileString(file)
          .pipe(Effect.mapError((cause) => new SettingsInvalid({ path: file, cause })))

        return text.trim()
      })

      const text = yield* read(path)
      const parsed = yield* Effect.try({
        try: () => Yaml.parse(text),
        catch: (cause) => new SettingsInvalid({ path, cause }),
      })
      const file = yield* Effect.mapError(decodeFile(parsed), invalidAt(path))
      const keyText = yield* read(wrappingKeyFile)
      const wrappingKey = Redacted.make(keyText)
      if (!isRandom(wrappingKey))
        return yield* new SettingsInvalid({ path: wrappingKeyFile, cause: NOT_A_KEY })

      const registrationToken = yield* Effect.transposeOption(
        Option.map(Option.fromUndefinedOr(file.features?.registration_token_file), read),
      )

      return Settings.of({
        issuer: file.issuer,
        port: file.port ?? DEFAULT_PORT,
        database: Option.getOrElse(database, () => file.database ?? DEFAULT_DATABASE),
        users: file.users ?? [],
        clients: file.clients ?? [],
        features: file.features ?? {},
        allowedNetworks: file.allowed_networks ?? [],
        trustedProxies: file.trusted_proxies ?? 0,
        wrappingKey,
        registrationToken: Option.map(registrationToken, (token) => Redacted.make(token)),
        otlp,
      })
    }),
  )
}

const invalidAt = (path: string) => (cause: Readonly<Record<"_tag", string>>) =>
  new SettingsInvalid({ path, cause })
