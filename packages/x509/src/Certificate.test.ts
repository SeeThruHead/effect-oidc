import * as Ber from "@effect-oidc/ber/Ber"
import { assert, describe, it } from "@effect/vitest"
import { Effect } from "effect"
import { Base64 } from "effect/encoding"
import * as Certificate from "./Certificate.ts"
import * as Certificates from "./testing/Certificates.ts"

const readFrom = Effect.fnUntraced(function* (text: string) {
  const bytes = yield* Effect.fromResult(Base64.decode(text))

  return yield* Certificate.read(bytes)
})

const attribute = (oid: ReadonlyArray<number>, value: string): Uint8Array =>
  Ber.sequence(Ber.octets(Uint8Array.from(oid), 0x06), Ber.text(value, 0x0c))

const set = (...parts: ReadonlyArray<Uint8Array>): Uint8Array => Ber.element(Ber.tags.set, ...parts)

const signedBy = (subject: Uint8Array): Uint8Array =>
  Ber.sequence(
    Ber.sequence(
      Ber.integer(1),
      Ber.sequence(),
      Ber.sequence(),
      Ber.sequence(),
      subject,
      Ber.element(
        0xa3,
        Ber.sequence(
          Ber.sequence(Ber.octets(Uint8Array.from([0x55]), 0x06)),
          Ber.sequence(
            Ber.octets(Uint8Array.from([0x55, 0x1d, 0x11]), 0x06),
            Ber.octets(
              Ber.sequence(
                Ber.text("other", 0x88),
                Ber.text("a.example", 0x82),
                Ber.octets(Uint8Array.from([1, 2]), 0x87),
              ),
            ),
          ),
        ),
      ),
    ),
  )

describe("a certificate", () => {
  it.effect("is read as OpenSSL reads it", () =>
    Effect.gen(function* () {
      const worker = yield* readFrom(Certificates.worker)
      const odd = yield* readFrom(Certificates.odd)

      assert.deepStrictEqual(worker, {
        subject: "CN=worker one,O=Example\\, Inc,C=CA",
        alternativeNames: [
          { kind: "dns", value: "Worker.example" },
          { kind: "uri", value: "spiffe://example/worker" },
          { kind: "email", value: "worker@example.com" },
          { kind: "ip", value: "192.0.2.1" },
          { kind: "ip", value: "2001:db8::1" },
        ],
      })
      assert.strictEqual(odd.subject, "CN=\\ #odd")
      assert.deepStrictEqual(odd.alternativeNames, [])
    }),
  )

  it.effect("of an old version, with odd names, is read too", () =>
    Effect.gen(function* () {
      const der = signedBy(
        Ber.sequence(
          set(attribute([0x55, 0x04, 0x03], "a+b "), attribute([0x2a], "x")),
          set(attribute([0x55, 0x04, 0x06], "CA")),
        ),
      )
      const read = yield* Certificate.read(der)

      assert.strictEqual(read.subject, "C=CA,CN=a\\+b\\ +2a=x")
      assert.deepStrictEqual(read.alternativeNames, [
        { kind: "dns", value: "a.example" },
        { kind: "ip", value: "0102" },
      ])
    }),
  )

  it.effect.each(["", "AAAA", "MAA=", "MAIwAA=="])(
    "is not read from %o",
    Effect.fn(function* (text) {
      const error = yield* Effect.flip(readFrom(text))

      assert.strictEqual(error._tag, "CertificateInvalid")
    }),
  )
})
