import { Option, Result } from "effect"
import type { HttpServerRequest } from "effect/http"
import { IpNetwork, NetAddress } from "effect/net"

const HOME = 64

type Asked = Pick<HttpServerRequest.HttpServerRequest, "headers" | "remoteAddress">

const hopsIn = (header: string | undefined): ReadonlyArray<string> =>
  (header ?? "")
    .split(",")
    .map((hop) => hop.trim())
    .filter((hop) => hop !== "")

export const addressOf = (
  { headers, remoteAddress }: Asked,
  trustedProxies = 0,
): Option.Option<string> => {
  const hops = hopsIn(headers["x-forwarded-for"])
  if (trustedProxies > 0) return Option.fromUndefinedOr(hops.at(-trustedProxies))

  return hops.length === 0 ? remoteAddress : Option.none()
}

const networkOf = (address: NetAddress.IpAddress): string => {
  const plain = NetAddress.toCanonical(address)
  if (!NetAddress.isIpv6Address(plain)) return NetAddress.formatIp(plain)

  return IpNetwork.format(IpNetwork.fromAddressUnsafe(plain, HOME))
}

export const groupOf = (address: string): string =>
  Result.match(NetAddress.ipFromString(address), {
    onFailure: () => "unknown",
    onSuccess: networkOf,
  })
