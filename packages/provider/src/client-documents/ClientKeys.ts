import type { Client } from "../client/Client.ts"
import { WebUrl } from "../identifier/Uris.ts"
import { Cache, Context, Duration, Effect, Layer, Option, Schema } from "effect"
import { Jwks } from "effect/jose"
import { ClientDocuments, type DocumentUnavailable } from "./ClientDocuments.ts"

const FRESH = Duration.minutes(5)

const CAPACITY = 1000

export class NoClientKeys extends Schema.TaggedError<
  NoClientKeys,
  { readonly brand: unique symbol }
>()("NoClientKeys", {}) {}

export const KeySource = Schema.Struct({
  jwks: Schema.optionalKey(Jwks.KeySet),
  jwks_uri: Schema.optionalKey(WebUrl),
})
export type KeySource = typeof KeySource.Type

const decodeSource = Schema.decodeUnknownOption(KeySource)

export const sourceOf = (client: Client): KeySource =>
  Option.getOrElse(decodeSource(client.metadata), () => ({}))

const decodeKeySet = Schema.decodeEffect(Schema.fromJsonString(Jwks.KeySet))

const holds = (keySet: Jwks.KeySet, kid: string | undefined): boolean =>
  kid === undefined || keySet.keys.some((key) => key.kid === kid)

export class ClientKeys extends Context.Service<
  ClientKeys,
  {
    readonly from: (
      source: KeySource,
      kid: string | undefined,
    ) => Effect.Effect<Jwks.Jwks["Service"], DocumentUnavailable | NoClientKeys>
  }
>()("@effect-oidc/provider/client-documents/ClientKeys") {
  static readonly layer = Layer.effect(
    ClientKeys,
    Effect.gen(function* () {
      const documents = yield* ClientDocuments
      const cache = yield* Cache.make({
        capacity: CAPACITY,
        timeToLive: FRESH,
        lookup: (url: WebUrl) =>
          documents.text(url).pipe(
            Effect.flatMap(decodeKeySet),
            Effect.mapError((error) => (error._tag === "SchemaError" ? new NoClientKeys() : error)),
          ),
      })

      const remote = Effect.fnUntraced(function* (url: WebUrl, kid: string | undefined) {
        const known = yield* Cache.get(cache, url)
        if (holds(known, kid)) return known

        return yield* Cache.refresh(cache, url)
      })

      const keySetIn = Effect.fnUntraced(function* (
        { jwks, jwks_uri }: KeySource,
        kid: string | undefined,
      ) {
        if (jwks !== undefined) return jwks
        if (jwks_uri !== undefined) return yield* remote(jwks_uri, kid)

        return yield* new NoClientKeys()
      })

      const from = Effect.fn("ClientKeys.from")(function* (
        source: KeySource,
        kid: string | undefined,
      ) {
        const keySet = yield* keySetIn(source, kid)

        return yield* Jwks.makeLocal(keySet)
      })

      return ClientKeys.of({ from })
    }),
  )
}
