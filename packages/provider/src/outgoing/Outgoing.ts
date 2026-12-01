import { Array, Context, Effect, Layer, Option, Predicate } from "effect"
import { HttpClient, HttpClientError, type HttpClientRequest } from "effect/http"
import { Dns, NetAddress, type Host } from "effect/net"
import { Connector } from "./Connector.ts"
import { hostOf } from "./internal/Hosts.ts"
import { isPublic, isWithin, type Networks } from "./Networks.ts"

const LOCAL_NAME = /(?:^|\.)(?:localhost|local|internal)\.?$/

const isSpoken = ({ protocol }: URL): boolean => protocol === "https:" || protocol === "http:"

const isAllowed = (allowed: Networks, { protocol }: URL, address: NetAddress.IpAddress) =>
  isWithin(allowed, address) || (protocol === "https:" && isPublic(address))

const mayBeNamed = (allowed: Networks, { protocol }: URL, name: string): boolean =>
  allowed.length > 0 || (protocol === "https:" && !LOCAL_NAME.test(name))

const mayBe =
  (allowed: Networks, url: URL) =>
  (host: Host.Host): boolean =>
    Predicate.isString(host)
      ? mayBeNamed(allowed, url, host)
      : isAllowed(allowed, url, NetAddress.toCanonical(host))

const refused = (request: HttpClientRequest.HttpClientRequest, description: string) =>
  new HttpClientError.HttpClientError({
    reason: new HttpClientError.TransportError({ request, description }),
  })

const untraced = Effect.provideService(HttpClient.TracerPropagationEnabled, false)

export type Options = { readonly allowed?: Networks }

export class Outgoing extends Context.Service<
  Outgoing,
  {
    readonly client: HttpClient.HttpClient
    readonly mayName: (url: URL) => boolean
  }
>()("@effect-oidc/provider/outgoing/Outgoing") {
  static readonly layer = ({ allowed = [] }: Options = {}) =>
    Layer.effect(
      Outgoing,
      Effect.gen(function* () {
        const { connect } = yield* Connector
        const dns = yield* Dns.Dns

        const addressesOf = Effect.fnUntraced(function* (url: URL) {
          const host = yield* Effect.fromOption(hostOf(url))
          const found = Predicate.isString(host) ? yield* dns.lookup(host) : Array.of(host)

          return Array.map(found, (address) => NetAddress.toCanonical(address))
        })

        const addressFor = Effect.fnUntraced(function* (
          request: HttpClientRequest.HttpClientRequest,
          url: URL,
        ) {
          const addresses = yield* Effect.mapError(addressesOf(url), () =>
            refused(request, "the address was not found"),
          )
          if (!addresses.every((address) => isAllowed(allowed, url, address)))
            return yield* refused(request, "the address is not allowed")

          return addresses[0]
        })

        const client = HttpClient.make(
          Effect.fnUntraced(function* (request, url) {
            if (!isSpoken(url)) return yield* refused(request, "the address is not on the web")

            const address = yield* addressFor(request, url)

            return yield* connect({ request, url, address })
          }),
        )

        return Outgoing.of({
          client: client.pipe(HttpClient.filterStatusOk, HttpClient.transformResponse(untraced)),
          mayName: (url) => isSpoken(url) && Option.exists(hostOf(url), mayBe(allowed, url)),
        })
      }),
    )

  static readonly layerClient = Layer.effect(
    HttpClient.HttpClient,
    Effect.map(Outgoing, ({ client }) => client),
  )
}
