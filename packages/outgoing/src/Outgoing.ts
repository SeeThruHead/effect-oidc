import { Effect, Option } from "effect"
import { FetchHttpClient, HttpClient } from "effect/http"

const { RequestInit } = FetchHttpClient

const unredirected = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.flatMap(Effect.serviceOption(RequestInit), (found) =>
    Effect.provideService(effect, RequestInit, {
      ...Option.getOrUndefined(found),
      redirect: "manual",
    }),
  )

export const direct = Effect.map(HttpClient.HttpClient, (client) =>
  client.pipe(HttpClient.transformResponse(unredirected), HttpClient.filterStatusOk),
)
