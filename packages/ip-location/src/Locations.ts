import { Context, Effect, Layer, Option, Result, Schema } from "effect"
import { NetAddress } from "effect/net"
import { MmdbBroken, open } from "./Mmdb.ts"

const Named = Schema.Struct({ names: Schema.Struct({ en: Schema.String }) })

const Entry = Schema.Struct({
  city: Schema.optionalKey(Named),
  subdivisions: Schema.optionalKey(Schema.Array(Named)),
  country: Schema.optionalKey(Named),
})

const decodeEntry = Schema.decodeUnknownOption(Entry)

export type Location = { readonly text: string }

export type Attribution = { readonly text: string; readonly url: string }

type Source = { readonly type: RegExp; readonly attribution: Attribution }

const dbIp: Source = {
  type: /^DBIP-City-Lite\b/,
  attribution: { text: "IP Geolocation by DB-IP", url: "https://db-ip.com" },
}

const maxMind: Source = {
  type: /^GeoLite2-City\b/,
  attribution: {
    text: "This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com",
    url: "https://www.maxmind.com",
  },
}

const nameOf = (named: typeof Named.Type | undefined): ReadonlyArray<string> =>
  named === undefined ? [] : [named.names.en]

const locationIn = ({
  city,
  country,
  subdivisions,
}: typeof Entry.Type): Option.Option<Location> => {
  const names = [...nameOf(city), ...nameOf(subdivisions?.[0]), ...nameOf(country)]

  return names.length === 0 ? Option.none() : Option.some({ text: names.join(", ") })
}

export class Locations extends Context.Service<
  Locations,
  {
    readonly attribution: Option.Option<Attribution>
    readonly find: (address: string) => Option.Option<Location>
  }
>()("@effect-oidc/ip-location/Locations") {
  static readonly layerOff = Layer.succeed(
    Locations,
    Locations.of({ attribution: Option.none(), find: () => Option.none() }),
  )

  private static readonly from = ({ attribution, type }: Source, bytes: Uint8Array) =>
    Layer.effect(
      Locations,
      Effect.gen(function* () {
        const database = yield* Effect.fromResult(open(bytes))
        if (!type.test(database.type))
          return yield* new MmdbBroken({
            reason: `it holds ${database.type}, not what was asked for`,
          })

        const find = (address: string): Option.Option<Location> =>
          Result.getSuccess(NetAddress.ipFromString(address)).pipe(
            Option.flatMap((ip) => Result.getSuccess(database.find(ip))),
            Option.flatten,
            Option.flatMap(decodeEntry),
            Option.flatMap(locationIn),
          )

        return Locations.of({ attribution: Option.some(attribution), find })
      }),
    )

  static readonly layerDbIp = (bytes: Uint8Array) => Locations.from(dbIp, bytes)

  static readonly layerMaxMind = (bytes: Uint8Array) => Locations.from(maxMind, bytes)
}
