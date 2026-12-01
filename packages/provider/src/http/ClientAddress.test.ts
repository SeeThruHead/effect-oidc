import { assert, describe, it } from "@effect/vitest"
import { Option } from "effect"
import { Headers } from "effect/http"
import { addressOf, groupOf } from "./ClientAddress.ts"

const asked = (forwarded: string | undefined, remote: string | undefined = "10.0.0.1") => ({
  headers: Headers.fromInput(forwarded === undefined ? {} : { "x-forwarded-for": forwarded }),
  remoteAddress: Option.fromUndefinedOr(remote),
})

describe("a person's address", () => {
  it.each([
    ["without a proxy is the nearest", asked(undefined), undefined, "10.0.0.1"],
    ["behind one is the last", asked("1.1.1.1, 2.2.2.2"), 1, "2.2.2.2"],
    ["behind two is the last but one", asked("1.1.1.1 ,2.2.2.2,3.3.3.3"), 2, "2.2.2.2"],
    ["is not what the person wrote before it", asked("9.9.9.9, 1.1.1.1"), 1, "1.1.1.1"],
  ] as const)("%s", (_, request, proxies, address) => {
    assert.deepStrictEqual(addressOf(request, proxies), Option.some(address))
  })

  it.each([
    ["when a proxy says one that nobody trusts", asked("1.1.1.1"), undefined],
    ["when fewer proxies spoke than there are", asked("1.1.1.1"), 2],
    ["when no proxy spoke", asked(undefined), 1],
    ["when there is none", { ...asked(undefined), remoteAddress: Option.none() }, undefined],
  ] as const)("is not known %s", (_, request, proxies) => {
    assert.deepStrictEqual(addressOf(request, proxies), Option.none())
  })

  it("counts with its home, and an IPv4 one however it is written", () => {
    assert.strictEqual(groupOf("192.0.2.1"), "192.0.2.1")
    assert.strictEqual(groupOf("::ffff:192.0.2.1"), "192.0.2.1")
    assert.strictEqual(groupOf("2001:db8:1:2:3::4"), "2001:db8:1:2::/64")
    assert.strictEqual(groupOf("nonsense"), "unknown")
  })
})
