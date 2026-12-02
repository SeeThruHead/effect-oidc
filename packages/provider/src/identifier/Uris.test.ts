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
    "https://*.example/callback",
    "https://app.example/*",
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

const asked = (registered: string, requested: string, native = true) =>
  matchesRedirectUri({
    registered: RedirectUri.make(registered),
    requested: RedirectUri.make(requested),
    native,
  })

describe("redirect matching", () => {
  it("is of the very same address, for any app", () => {
    const uri = "https://app.example/cb?a=1"

    assert.isTrue(asked(uri, uri, false))
    assert.isTrue(asked(uri, uri))
    assert.isFalse(asked(uri, `${uri}&b=2`))
  })

  it("is of the same path and query on the same local address", () => {
    assert.isFalse(asked("http://127.0.0.1/cb", "http://127.0.0.1:80/other"))
    assert.isFalse(asked("http://127.0.0.1:1/cb?a=1", "http://127.0.0.1:2/cb?a=2"))
    assert.isFalse(asked("http://127.0.0.1:1/cb", "http://[::1]:1/cb"))
    assert.isFalse(asked("http://localhost:1/cb", "http://localhost:2/cb"))
    assert.isTrue(asked("http://[::1]:1/cb", "http://[::1]:2/cb"))
  })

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

describe("a web URL", () => {
  it.each([
    ["https://app.example/logo.png", true],
    ["http://localhost/logo.png", true],
    ["ftp://localhost/logo.png", false],
    ["http://app.example", false],
    ["https://user@app.example", false],
    ["https://app.example/é", false],
    ["not a url", false],
    ["", false],
  ])("%o is one: %s", (value, expected) => {
    assert.strictEqual(accepts(WebUrl, value), expected)
  })

  it.each([
    ["vbscript:x", false],
    ["file:/etc/passwd", false],
    ["blob:https://app.example/x", false],
    ["com.example.app:/é", false],
    ["com.example.app:/a b", false],
    ["com.example.app:/cb", true],
  ])("%o is a redirect URI: %s", (value, expected) => {
    assert.strictEqual(accepts(RedirectUri, value), expected)
  })
})
