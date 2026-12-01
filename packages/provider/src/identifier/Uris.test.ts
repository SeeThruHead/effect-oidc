import { assert, describe, it } from "@effect/vitest"
import { Exit, Schema } from "effect"
import { Issuer, RedirectUri, WebUrl, matchesRedirectUri } from "./Uris.ts"

const accepts = (schema: Schema.ConstraintDecoder<unknown>, value: unknown): boolean =>
  Exit.isSuccess(Schema.decodeUnknownExit(schema)(value))

const urlSafe = (length: number) =>
  Schema.String.check(Schema.isPattern(new RegExp(`^[A-Za-z0-9_-]{${length}}$`)))

const within = (minimum: number, maximum: number) =>
  Schema.Int.check(Schema.isBetween({ minimum, maximum }))

describe("an address", () => {
  it.prop("no redirect URI carries a fragment", [urlSafe(5), urlSafe(5)], ([path, fragment]) => {
    assert.isTrue(accepts(RedirectUri, `https://app.example/${path}`))
    assert.isFalse(accepts(RedirectUri, `https://app.example/${path}#${fragment}`))
  })

  it.each([
    "https://app.example/cb",
    "http://localhost:3000/cb",
    "http://127.0.0.1/cb",
    "http://[::1]:8080/cb",
    "com.example.app:/cb",
  ])("%s is a redirect URI", (uri) => {
    assert.isTrue(accepts(RedirectUri, uri))
  })

  it.each([
    "",
    "/cb",
    "http://app.example/cb",
    "https://user:pass@app.example/cb",
    "https://user@app.example/cb",
    "https://app.example/c b",
    "javascript:alert(1)",
    "data:text/html,x",
    "myapp:/cb",
    "https://app.example/é",
    "https://:pass@app.example/cb",
  ])("%s is not a redirect URI", (uri) => {
    assert.isFalse(accepts(RedirectUri, uri))
  })

  it.each([
    ["https://op.example", true],
    ["https://op.example/tenant", true],
    ["http://localhost:8080", true],
    ["http://op.example", false],
    ["https://op.example/", false],
    ["https://op.example?x=1", false],
    ["https://op.example#x", false],
    ["op.example", false],
  ] as const)("issuer %s is %s", (value, valid) => {
    assert.strictEqual(accepts(Issuer, value), valid)
  })

  it("a web URL is https", () => {
    assert.isTrue(accepts(WebUrl, "https://app.example/logo.png"))
    assert.isFalse(accepts(WebUrl, "ftp://app.example"))
  })
})

describe("redirect matching", () => {
  const port = within(1024, 65_535)

  it.prop("a native loopback address matches on any port", [port, port], ([one, two]) => {
    const registered = RedirectUri.make(`http://127.0.0.1:${one}/cb?a=1`)
    const requested = RedirectUri.make(`http://127.0.0.1:${two}/cb?a=1`)
    const matches = (native: boolean) => matchesRedirectUri({ registered, requested, native })

    assert.isTrue(matches(true))
    assert.strictEqual(matches(false), one === two)
  })

  it.prop("https never matches on another port", [port, port], ([one, two]) => {
    const registered = RedirectUri.make(`https://127.0.0.1:${one}/cb`)
    const requested = RedirectUri.make(`https://127.0.0.1:${two}/cb`)

    assert.strictEqual(matchesRedirectUri({ registered, requested, native: true }), one === two)
  })
})
