import { Bytes, Effect, Option, Schema } from "effect"

export class BerInvalid extends Schema.TaggedError<BerInvalid, { readonly brand: unique symbol }>()(
  "BerInvalid",
  { reason: Schema.String },
) {}

export type Element = { readonly tag: number; readonly content: Uint8Array }

export const tags = {
  boolean: 0x01,
  integer: 0x02,
  octets: 0x04,
  enumerated: 0x0a,
  sequence: 0x30,
  set: 0x31,
} as const

const LONGEST = 16 * 1024 * 1024

const MOST_LENGTH_BYTES = 4

export const join = Bytes.concat

const bigEndian = (value: number): ReadonlyArray<number> =>
  value < 256 ? [value] : [...bigEndian(Math.floor(value / 256)), value % 256]

const lengthOf = (length: number): ReadonlyArray<number> => {
  if (length < 128) return [length]
  const bytes = bigEndian(length)

  return [0x80 + bytes.length, ...bytes]
}

export const element = (tag: number, ...parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const content = join(parts)

  return join([Uint8Array.from([tag, ...lengthOf(content.length)]), content])
}

const positive = (bytes: ReadonlyArray<number>): ReadonlyArray<number> =>
  bytes.slice(0, 1).some((byte) => byte > 127) ? [0, ...bytes] : bytes

const number = (tag: number, value: number): Uint8Array =>
  element(tag, Uint8Array.from(positive(bigEndian(value))))

export const integer = (value: number): Uint8Array => number(tags.integer, value)

export const enumerated = (value: number): Uint8Array => number(tags.enumerated, value)

export const no: Uint8Array = element(tags.boolean, Uint8Array.from([0]))

export const octets = (bytes: Uint8Array, tag: number = tags.octets): Uint8Array =>
  element(tag, bytes)

export const text = (value: string, tag: number = tags.octets): Uint8Array =>
  octets(new TextEncoder().encode(value), tag)

export const sequence = (...parts: ReadonlyArray<Uint8Array>): Uint8Array =>
  element(tags.sequence, ...parts)

type Read = { readonly element: Element; readonly rest: Uint8Array }

type Length = { readonly length: number; readonly start: number }

const fromBigEndian = (bytes: Uint8Array): number =>
  bytes.reduce((total, byte) => total * 256 + byte, 0)

const lengthAt = Effect.fnUntraced(function* (bytes: Uint8Array) {
  const [, first] = bytes
  if (first === undefined) return Option.none<Length>()
  if (first < 128) return Option.some<Length>({ length: first, start: 2 })

  const size = first - 128
  if (size === 0 || size > MOST_LENGTH_BYTES)
    return yield* new BerInvalid({ reason: "a length is not supported" })
  if (bytes.length < 2 + size) return Option.none<Length>()

  const length = fromBigEndian(bytes.subarray(2, 2 + size))
  if (length > LONGEST) return yield* new BerInvalid({ reason: "a value is too long" })

  return Option.some<Length>({ length, start: 2 + size })
})

export const readFirst = Effect.fnUntraced(function* (bytes: Uint8Array) {
  const found = yield* lengthAt(bytes)
  if (Option.isNone(found)) return Option.none<Read>()

  const { length, start } = found.value
  const tag = fromBigEndian(bytes.subarray(0, 1))
  if (bytes.length < start + length) return Option.none<Read>()

  return Option.some<Read>({
    element: { tag, content: bytes.subarray(start, start + length) },
    rest: bytes.subarray(start + length),
  })
})

export const readAll = Effect.fnUntraced(function* (
  bytes: Uint8Array,
  read: ReadonlyArray<Element> = [],
): Effect.fn.Return<ReadonlyArray<Element>, BerInvalid> {
  if (bytes.length === 0) return read

  const first = yield* readFirst(bytes)
  if (Option.isNone(first)) return yield* new BerInvalid({ reason: "it ends too early" })

  return yield* readAll(first.value.rest, [...read, first.value.element])
})

export const expect = Effect.fnUntraced(function* (found: Element | undefined, tag: number) {
  if (found?.tag !== tag) return yield* new BerInvalid({ reason: "an unexpected kind of value" })

  return found.content
})

export const contentOf = (found: Element | undefined): Uint8Array =>
  found?.content ?? new Uint8Array()

export const numberIn = (content: Uint8Array): number => fromBigEndian(content)

export const textIn = (content: Uint8Array): string => new TextDecoder().decode(content)
