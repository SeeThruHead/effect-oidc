import { Duration, Option, Schema } from "effect"
import type { Client } from "../client/Client.ts"
import type { Lifetimes } from "../configuration/ProviderConfig.ts"

const Seconds = Schema.Int.check(Schema.isGreaterThan(0))

const decodeOwn = Schema.decodeUnknownOption(
  Schema.Struct({
    access_token_lifetime: Schema.optionalKey(Seconds),
    refresh_token_lifetime: Schema.optionalKey(Seconds),
  }),
)

export type TokenLifetimes = Pick<Lifetimes, "accessToken" | "refreshToken">

const within = (own: number | undefined, most: Duration.Duration): Duration.Duration =>
  own === undefined ? most : Duration.min(Duration.seconds(own), most)

export const tokenLifetimes = (
  client: Client,
  { accessToken, refreshToken }: TokenLifetimes,
): TokenLifetimes =>
  Option.match(decodeOwn(client.metadata), {
    onNone: () => ({ accessToken, refreshToken }),
    onSome: (own) => ({
      accessToken: within(own.access_token_lifetime, accessToken),
      refreshToken: within(own.refresh_token_lifetime, refreshToken),
    }),
  })
