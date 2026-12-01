import { Option, Predicate, Result } from "effect"
import { Host } from "effect/net"

export const hostOf = ({ hostname }: URL): Option.Option<Host.Host> =>
  Result.getSuccess(Host.hostFromString(hostname.replaceAll(/^\[|\]$/g, "")))

export const nameOf = (url: URL): Option.Option<string> =>
  Option.filter(hostOf(url), Predicate.isString)
