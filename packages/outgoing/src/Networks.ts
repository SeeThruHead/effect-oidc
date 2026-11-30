import { IpNetwork, NetAddress } from "effect/net"

export type Networks = ReadonlyArray<IpNetwork.IpNetwork>

const publicIpv6 = IpNetwork.fromStringUnsafe("2000::/3")

const special: Networks = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.88.99.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
  "2001::/23",
  "2001:db8::/32",
  "2002::/16",
  "3fff::/20",
].map(IpNetwork.fromStringUnsafe)

export const isWithin = (networks: Networks, address: NetAddress.IpAddress): boolean =>
  networks.some((network) => IpNetwork.contains(network, address))

export const isPublic = (address: NetAddress.IpAddress): boolean => {
  if (NetAddress.isIpv6Address(address) && !IpNetwork.contains(publicIpv6, address)) return false

  return !isWithin(special, address)
}
