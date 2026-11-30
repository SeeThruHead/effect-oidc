import { Array, Effect, Predicate, Schema } from "effect"

export type Cbor = number | string | boolean | null | Uint8Array | ReadonlyArray<Cbor> | CborMap

export type CborMap = ReadonlyMap<number | string, Cbor>

export class CborInvalid extends Schema.TaggedError<
  CborInvalid,
  { readonly brand: unique symbol }
>()("CborInvalid", { reason: Schema.String }) {}

export type Decoded<A = Cbor> = { readonly value: A; readonly end: number }

type Decoding<A = Cbor> = Effect.fn.Return<Decoded<A>, CborInvalid>

const DEEPEST = 8

const LONGEST = 256

const invalid = (reason: string) => new CborInvalid({ reason })

const lengthBytes: Readonly<Record<number, number>> = { 24: 1, 25: 2, 26: 4 }

const bigEndian = (bytes: Uint8Array): number =>
  bytes.reduce((total, byte) => total * 256 + byte, 0)

const slice = Effect.fnUntraced(function* (bytes: Uint8Array, start: number, length: number) {
  if (start + length > bytes.length) return yield* invalid("it ends too early")

  return bytes.subarray(start, start + length)
})

const headAt = Effect.fnUntraced(function* (bytes: Uint8Array, at: number) {
  const initial = yield* slice(bytes, at, 1)
  const first = bigEndian(initial)
  const low = first & 0x1f
  const size = lengthBytes[low]
  if (low >= 24 && size === undefined) return yield* invalid("a length is not supported")

  const long = yield* slice(bytes, at + 1, size ?? 0)

  return {
    major: first >> 5,
    argument: size === undefined ? low : bigEndian(long),
    next: at + 1 + long.length,
  }
})

const simple = Effect.fnUntraced(function* (argument: number) {
  if (argument === 20) return false
  if (argument === 21) return true
  if (argument === 22) return null

  return yield* invalid("a simple value is not supported")
})

const items = Effect.fnUntraced(function* (
  bytes: Uint8Array,
  at: number,
  count: number,
  depth: number,
  read: ReadonlyArray<Cbor> = [],
): Decoding<ReadonlyArray<Cbor>> {
  if (count > LONGEST) return yield* invalid("a collection is too long")
  if (read.length === count) return { value: read, end: at }

  const { end, value } = yield* valueAt(bytes, at, depth)

  return yield* items(bytes, end, count, depth, [...read, value])
})

const isKey = Predicate.or(Predicate.isNumber, Predicate.isString)

const keyOf = Effect.fnUntraced(function* (key: Cbor) {
  if (isKey(key)) return key

  return yield* invalid("a key is not a number or text")
})

const mapOf = Effect.fnUntraced(function* (flat: ReadonlyArray<Cbor>) {
  const keys = yield* Effect.forEach(
    flat.filter((_, index) => index % 2 === 0),
    keyOf,
  )
  const values = flat.filter((_, index) => index % 2 === 1)
  const map: CborMap = new Map(Array.zip(keys, values))
  if (map.size < keys.length) return yield* invalid("a key repeats")

  return map
})

const textOf = (bytes: Uint8Array) =>
  Effect.try({
    try: () => new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    catch: () => invalid("text is not UTF-8"),
  })

const valueAt = Effect.fnUntraced(function* (
  bytes: Uint8Array,
  at: number,
  depth: number,
): Decoding {
  if (depth > DEEPEST) return yield* invalid("it is nested too deeply")

  const { argument, major, next } = yield* headAt(bytes, at)
  if (major === 0) return { value: argument, end: next }
  if (major === 1) return { value: -1 - argument, end: next }
  if (major === 7) return { value: yield* simple(argument), end: next }
  if (major === 4) return yield* items(bytes, next, argument, depth + 1)
  if (major === 5) {
    const { end, value } = yield* items(bytes, next, argument * 2, depth + 1)

    return { value: yield* mapOf(value), end }
  }
  if (major === 6) return yield* invalid("tags are not supported")

  const content = yield* slice(bytes, next, argument)
  const value = major === 2 ? content : yield* textOf(content)

  return { value, end: next + argument }
})

export const decodeFirst = (bytes: Uint8Array) => valueAt(bytes, 0, 0)

export const decode = Effect.fnUntraced(function* (bytes: Uint8Array) {
  const { end, value } = yield* decodeFirst(bytes)
  if (end !== bytes.length) return yield* invalid("something follows the value")

  return value
})

export const isMap = (value: Cbor | undefined): value is CborMap => Predicate.isMap(value)

export const isBytes = (value: Cbor | undefined): value is Uint8Array =>
  Predicate.isUint8Array(value)
