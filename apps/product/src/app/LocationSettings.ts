import { Config, Effect, Option } from "effect"
import { SettingsInvalid } from "./SettingsInvalid.ts"

export type LocationSettings = { readonly source: "DbIp" | "MaxMind"; readonly file: string }

const fileIn = (setting: string, source: LocationSettings["source"]) =>
  Effect.map(
    Config.option(Config.NonEmptyString(setting)),
    Option.map((file): LocationSettings => ({ source, file })),
  )

export const readLocationSettings = Effect.gen(function* () {
  const dbIp = yield* fileIn("OIDC_LOCATIONS_DBIP_FILE", "DbIp")
  const maxMind = yield* fileIn("OIDC_LOCATIONS_MAXMIND_FILE", "MaxMind")
  if (Option.isSome(dbIp) && Option.isSome(maxMind))
    return yield* new SettingsInvalid({
      setting: "OIDC_LOCATIONS_MAXMIND_FILE",
      cause: "name one file of locations, not two",
    })

  return Option.orElse(dbIp, () => maxMind)
})
