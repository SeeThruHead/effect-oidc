import { Schema } from "effect"

const loopbackHosts = new Set(["localhost", "127.0.0.1", "[::1]"])

const scriptSchemes = new Set(["javascript:", "data:", "vbscript:", "blob:", "file:", "about:"])

const parsed = (value: string): URL | undefined =>
  URL.canParse(value) ? new URL(value) : undefined

const isPrintable = (value: string): boolean => /^[\x21-\x7e]+$/.test(value)

const isSecureOrigin = (url: URL): boolean => {
  if (url.protocol === "https:") return true

  return url.protocol === "http:" && loopbackHosts.has(url.hostname)
}

const isWebUrl = (value: string): boolean => {
  const url = parsed(value)
  if (url === undefined || !isPrintable(value)) return false
  if (url.username !== "" || url.password !== "") return false

  return isSecureOrigin(url)
}

const isPrivateUseScheme = (url: URL): boolean =>
  !scriptSchemes.has(url.protocol) && url.protocol.includes(".")

const isRedirectUri = (value: string): boolean => {
  const url = parsed(value)
  if (url === undefined || value.includes("#")) return false
  if (!isPrintable(value)) return false

  return isWebUrl(value) || isPrivateUseScheme(url)
}

const isIssuer = (value: string): boolean => {
  if (!isWebUrl(value)) return false

  return !value.includes("?") && !value.includes("#") && !value.endsWith("/")
}

export const Issuer = Schema.String.check(
  Schema.makeFilter(isIssuer, {
    expected: "an https issuer without credentials, query, fragment or trailing slash",
  }),
).pipe(Schema.brand("Issuer"))
export type Issuer = typeof Issuer.Type

export const RedirectUri = Schema.String.check(
  Schema.makeFilter(isRedirectUri, {
    expected: "an https, loopback http or private-use scheme URI without a fragment",
  }),
).pipe(Schema.brand("RedirectUri"))
export type RedirectUri = typeof RedirectUri.Type

export const WebUrl = Schema.String.check(
  Schema.makeFilter(isWebUrl, { expected: "an https or loopback http URL without credentials" }),
).pipe(Schema.brand("WebUrl"))
export type WebUrl = typeof WebUrl.Type

const loopbackAddresses = new Set(["127.0.0.1", "[::1]"])

const withoutLoopbackPort = (value: string): string => {
  const url = new URL(value)
  if (url.protocol !== "http:" || !loopbackAddresses.has(url.hostname)) return value

  return `${url.protocol}//${url.hostname}${url.pathname}${url.search}`
}

export const matchesRedirectUri = (options: {
  readonly registered: RedirectUri
  readonly requested: RedirectUri
  readonly native: boolean
}): boolean => {
  if (options.registered === options.requested) return true
  if (!options.native) return false

  return withoutLoopbackPort(options.registered) === withoutLoopbackPort(options.requested)
}
