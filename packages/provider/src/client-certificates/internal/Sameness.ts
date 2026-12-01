import { Result } from "effect"
import { NetAddress } from "effect/net"

const spaceless = (name: string): string => name.replaceAll(/(?<!\\)\s*([,+=])\s*/g, "$1")

export const sameName = (one: string, other: string): boolean => spaceless(one) === spaceless(other)

const canonicalAddress = (address: string): string =>
  NetAddress.ipFromString(address).pipe(
    Result.map(NetAddress.formatIp),
    Result.getOrElse(() => address),
  )

export const sameAddress = (one: string, other: string): boolean =>
  canonicalAddress(one) === canonicalAddress(other)
