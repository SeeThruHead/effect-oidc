import { escape } from "@effect-oidc/provider/http/Html"
import { Locations } from "@effect-oidc/ip-location/Locations"
import { Array, Effect, FileSystem, Layer, Option } from "effect"
import { Settings } from "../app/Settings.ts"
import { SettingsInvalid } from "../app/SettingsInvalid.ts"
import * as Layout from "../pages/Layout.ts"
import type { AuditEntry } from "./AuditLog.ts"

export type Whereabouts = {
  readonly placeOf: (address: string) => string
  readonly credit: string
}

export const makeWhereabouts = Effect.map(Locations, ({ attribution, find }) => {
  const credit = Option.match(attribution, {
    onNone: () => "",
    onSome: ({ text, url }) => `<p>${Layout.link(url, text)}</p>`,
  })

  return (entries: ReadonlyArray<AuditEntry>): Whereabouts => {
    const places = new Map(
      Array.dedupe(entries.map(({ address }) => address)).map((address) => [
        address,
        Option.match(find(address), { onNone: () => "", onSome: ({ text }) => ` (${text})` }),
      ]),
    )

    return { placeOf: (address) => escape(`${address}${places.get(address) ?? ""}`), credit }
  }
})

const opened = Effect.fnUntraced(function* (
  setting: string,
  path: string,
  layerFor: typeof Locations.layerDbIp,
) {
  const files = yield* FileSystem.FileSystem
  const invalid = (cause: Readonly<Record<"_tag", string>>) =>
    new SettingsInvalid({ setting, cause })
  const bytes = yield* Effect.mapError(files.readFile(path), invalid)
  const services = yield* Effect.mapError(Layer.build(layerFor(bytes)), invalid)

  return Layer.succeedContext(services)
})

export const layer = Layer.unwrap(
  Effect.gen(function* () {
    const { locations } = yield* Settings
    if (Option.isNone(locations)) return Locations.layerOff

    const { file, source } = locations.value

    return source === "DbIp"
      ? yield* opened("OIDC_LOCATIONS_DBIP_FILE", file, Locations.layerDbIp)
      : yield* opened("OIDC_LOCATIONS_MAXMIND_FILE", file, Locations.layerMaxMind)
  }),
)
