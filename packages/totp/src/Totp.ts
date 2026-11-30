import { Array, DateTime, Effect, Redacted } from "effect"
import { Mac } from "effect/crypto"

const STEP_SECONDS = 30

const DIGITS = 6

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

const bitsOf = (bytes: Uint8Array): string =>
  [...bytes].map((byte) => byte.toString(2).padStart(8, "0")).join("")

export const base32 = (bytes: Uint8Array): string =>
  Array.chunksOf(bitsOf(bytes).split(""), 5)
    .map((bits) => ALPHABET.charAt(Number.parseInt(bits.join("").padEnd(5, "0"), 2)))
    .join("")

export const uri = (options: {
  readonly secret: Redacted.Redacted<Uint8Array>
  readonly issuer: string
  readonly account: string
}): Redacted.Redacted => {
  const label = `${encodeURIComponent(options.issuer)}:${encodeURIComponent(options.account)}`
  const parameters = new URLSearchParams({
    secret: base32(Redacted.value(options.secret)),
    issuer: options.issuer,
  })

  return Redacted.make(`otpauth://totp/${label}?${parameters.toString()}`)
}

const counterBytes = (counter: number): Uint8Array =>
  Uint8Array.from(Array.makeBy(8, (index) => Math.floor(counter / 2 ** (8 * (7 - index))) % 256))

const truncated = (mac: Uint8Array): number => {
  const view = new DataView(mac.buffer, mac.byteOffset, mac.byteLength)
  const offset = view.getUint8(mac.length - 1) & 0x0f

  return view.getUint32(offset) & 0x7fffffff
}

const codeAt = Effect.fnUntraced(function* (
  secret: Redacted.Redacted<Uint8Array>,
  counter: number,
) {
  const mac = yield* Mac.Mac
  const key = yield* Mac.key(Mac.hmacSha1, Redacted.value(secret))
  const tag = yield* mac.sign(key, counterBytes(counter))

  return String(truncated(tag) % 10 ** DIGITS).padStart(DIGITS, "0")
})

const counterAt = (at: DateTime.Utc): number =>
  Math.floor(DateTime.toEpochMillis(at) / 1000 / STEP_SECONDS)

export const codeNow = Effect.fn("Totp.codeNow")(function* (secret: Redacted.Redacted<Uint8Array>) {
  const now = yield* DateTime.now

  return yield* codeAt(secret, counterAt(now))
})

export const verify = Effect.fn("Totp.verify")(function* (options: {
  readonly secret: Redacted.Redacted<Uint8Array>
  readonly code: string
  readonly lastCounter: number
}) {
  const now = yield* DateTime.now
  const counter = counterAt(now)
  const allowed = [counter - 1, counter, counter + 1].filter((each) => each > options.lastCounter)
  const codes = yield* Effect.forEach(allowed, (each) =>
    Effect.map(codeAt(options.secret, each), (code) => ({ counter: each, code })),
  )

  return Array.findFirst(codes, ({ code }) => code === options.code)
})
