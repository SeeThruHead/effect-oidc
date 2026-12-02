import type { Issuer } from "@effect-oidc/provider/identifier/Uris"
import { Config, Effect, Option } from "effect"
import { SettingsInvalid } from "./SettingsInvalid.ts"

const SETTING = "OIDC_FRONT_END"

const parentOf = (host: string): string => host.slice(host.indexOf(".") + 1)

const isNear = (issuer: URL, front: URL): boolean => {
  if (issuer.host === front.host) return true
  const parent = parentOf(issuer.hostname)

  return parent.includes(".") && parentOf(front.hostname) === parent
}

const refuse = (cause: string) => new SettingsInvalid({ setting: SETTING, cause })

const placed = Effect.fnUntraced(function* (issuer: Issuer, value: string) {
  const front = yield* Effect.try({
    try: () => new URL(value),
    catch: () => refuse("not an address"),
  })
  const own = new URL(issuer)
  if (front.protocol !== own.protocol) return yield* refuse("use the issuer's scheme")
  if (front.hash !== "" || front.search !== "") return yield* refuse("no query or hash")
  if (!isNear(own, front))
    return yield* refuse("put it on the issuer's host or one beside it under the same domain")

  return front.href
})

export const readFrontEnd = Effect.fnUntraced(function* (issuer: Issuer) {
  const value = yield* Config.option(Config.String(SETTING))
  if (Option.isNone(value)) return Option.none<string>()
  const href = yield* placed(issuer, value.value)

  return Option.some(href)
})

export const originsBeside = (issuer: Issuer, frontEnd: Option.Option<string>) =>
  Option.toArray(
    Option.filter(
      Option.map(frontEnd, (href) => new URL(href).origin),
      (origin) => origin !== new URL(issuer).origin,
    ),
  )
