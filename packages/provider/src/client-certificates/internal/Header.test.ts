import { assert, describe, it } from "@effect/vitest"
import { Option, Schema } from "effect"
import { Base64 } from "effect/encoding"
import { bytesIn } from "./Header.ts"

const Der = Schema.Uint8Array.check(Schema.isMinLength(1))

const pem = (text: string): string =>
  `-----BEGIN CERTIFICATE-----\n${text.replaceAll(/.{64}/g, "$&\n")}\n-----END CERTIFICATE-----\n`

describe("a certificate header", () => {
  it.prop("is read in every form a proxy writes it in", [Der], ([der]) => {
    const text = Base64.encode(der)
    const forms = [text, `:${text}:`, pem(text), encodeURIComponent(pem(text)), `${text},AAAA`]

    assert.deepStrictEqual(
      forms.map(bytesIn),
      forms.map(() => Option.some(der)),
    )
  })

  it.each(["", "%", "!", "::", "A"])("that is %o holds nothing", (header) => {
    assert.deepStrictEqual(bytesIn(header), Option.none())
  })
})
