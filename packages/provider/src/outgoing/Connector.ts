import { Context, Effect, Layer, Option } from "effect"
import {
  FetchHttpClient,
  HttpClient,
  HttpClientRequest,
  type HttpClientError,
  type HttpClientResponse,
} from "effect/http"
import { NetAddress } from "effect/net"
import { nameOf } from "./internal/Hosts.ts"

const { RequestInit } = FetchHttpClient

export type Connection = {
  readonly request: HttpClientRequest.HttpClientRequest
  readonly url: URL
  readonly address: NetAddress.IpAddress
}

const bracketed = (address: NetAddress.IpAddress): string =>
  NetAddress.isIpv6Address(address)
    ? `[${NetAddress.formatIp(address)}]`
    : NetAddress.formatIp(address)

const portOf = ({ port }: URL): string => (port === "" ? "" : `:${port}`)

const pinned = ({ address, request, url }: Connection): HttpClientRequest.HttpClientRequest =>
  request.pipe(
    HttpClientRequest.setUrl(
      `${url.protocol}//${bracketed(address)}${portOf(url)}${url.pathname}${url.search}`,
    ),
    HttpClientRequest.setUrlParams([]),
    HttpClientRequest.removeHash,
    HttpClientRequest.setHeader("host", url.host),
  )

const namedBy = (url: URL) =>
  Option.match(nameOf(url), { onNone: () => ({}), onSome: (serverName) => ({ serverName }) })

const initFor = ({ url }: Connection, given: BunFetchRequestInit): BunFetchRequestInit => ({
  ...given,
  redirect: "manual",
  keepalive: false,
  tls: { ...given.tls, ...namedBy(url) },
})

export class Connector extends Context.Service<
  Connector,
  {
    readonly connect: (
      connection: Connection,
    ) => Effect.Effect<HttpClientResponse.HttpClientResponse, HttpClientError.HttpClientError>
  }
>()("@effect-oidc/provider/outgoing/Connector") {
  static readonly layerBun = Layer.effect(
    Connector,
    Effect.map(HttpClient.HttpClient, (http) =>
      Connector.of({
        connect: Effect.fnUntraced(function* (connection) {
          const given = yield* Effect.serviceOption(RequestInit)
          const init = initFor(
            connection,
            Option.getOrElse(given, () => ({})),
          )

          return yield* Effect.provideService(http.execute(pinned(connection)), RequestInit, init)
        }),
      }),
    ),
  )
}
