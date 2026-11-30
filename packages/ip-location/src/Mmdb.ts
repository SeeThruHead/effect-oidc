import { Array, Option, Predicate, Result, Schema } from "effect"
import { NetAddress } from "effect/net"

const MARKER = [0xab, 0xcd, 0xef, ...new TextEncoder().encode("MaxMind.com")]

const METADATA_AT_MOST = 128 * 1024

const SEPARATOR = 16

const DEEPEST = 16

const MOST_ENTRIES = 1000

export class MmdbBroken extends Schema.TaggedError<MmdbBroken, { readonly brand: unique symbol }>()(
  "MmdbBroken",
  { reason: Schema.String },
) {
  override get message() {
    return this.reason
  }
}

type Read<A> = Result.Result<A, MmdbBroken>

const broken = (reason: string) => Result.fail(new MmdbBroken({ reason }))

const cut = (bytes: Uint8Array, start: number, size: number): Read<Uint8Array> =>
  start >= 0 && start + size <= bytes.length
    ? Result.succeed(bytes.subarray(start, start + size))
    : broken("it ends too soon")

const unsigned = (bytes: Uint8Array): number => bytes.reduce((total, byte) => total * 256 + byte, 0)

const numberAt = (bytes: Uint8Array, start: number, size: number): Read<number> =>
  Result.map(cut(bytes, start, size), unsigned)

type Section = { readonly bytes: Uint8Array; readonly start: number }

type Decoded = { readonly value: Schema.Json; readonly next: number }

type Control = { readonly type: number; readonly size: number; readonly next: number }

const pointerBases = [0, 2048, 526_336, 0]

const pointerAt = (
  { bytes, start }: Section,
  at: number,
  low: number,
): Read<{ readonly target: number; readonly next: number }> => {
  const form = low >> 3
  const size = form + 1
  const high = form === 3 ? 0 : (low & 7) * 256 ** size

  return Result.map(numberAt(bytes, start + at, size), (rest) => ({
    target: high + rest + Array.getUnsafe(pointerBases, form),
    next: at + size,
  }))
}

const sizeBases = [29, 285, 65_821]

const sizeAt = (
  { bytes, start }: Section,
  at: number,
  low: number,
): Read<{ readonly size: number; readonly next: number }> => {
  if (low < 29) return Result.succeed({ size: low, next: at })
  const more = low - 28

  return Result.map(numberAt(bytes, start + at, more), (rest) => ({
    size: rest + Array.getUnsafe(sizeBases, more - 1),
    next: at + more,
  }))
}

const POINTER = 1

const controlAt = (section: Section, at: number): Read<Control> =>
  Result.gen(function* () {
    const first = yield* numberAt(section.bytes, section.start + at, 1)
    const low = first & 31
    const type = first >> 5
    if (type === POINTER) return { type, size: low, next: at + 1 }
    if (type !== 0) {
      const { next, size } = yield* sizeAt(section, at + 1, low)

      return { type, size, next }
    }
    const extended = yield* numberAt(section.bytes, section.start + at + 1, 1)
    const { next, size } = yield* sizeAt(section, at + 2, low)

    return { type: extended + 7, size, next }
  })

const TEXT = 2

const UNSIGNED = [5, 6, 9]

const MAP = 7

const ARRAY = 11

const BOOLEAN = 14

const plain = (type: number, bytes: Uint8Array): Schema.Json => {
  if (type === TEXT) return new TextDecoder().decode(bytes)

  return UNSIGNED.includes(type) ? unsigned(bytes) : null
}

type Row = { readonly values: ReadonlyArray<Schema.Json>; readonly next: number }

const rowAt = (section: Section, start: number, count: number, depth: number): Read<Row> => {
  const nothing: Read<Row> = Result.succeed({ values: [], next: start })
  const places = globalThis.Array.from({ length: count })

  return Array.reduce(places, nothing, (soFar) =>
    Result.gen(function* () {
      const { next, values } = yield* soFar
      const decoded = yield* decodeAt(section, next, depth + 1)

      return { values: [...values, decoded.value], next: decoded.next }
    }),
  )
}

const fieldsIn = (values: ReadonlyArray<Schema.Json>): Schema.JsonObject =>
  Object.fromEntries(
    Array.chunksOf(values, 2).flatMap((pair) => {
      const [key] = pair

      return Predicate.isString(key) ? [[key, Array.getUnsafe(pair, 1)] as const] : []
    }),
  )

const collectionAt = (
  section: Section,
  { next, size, type }: Control,
  depth: number,
): Read<Decoded> => {
  const isMap = type === MAP

  return Result.map(rowAt(section, next, isMap ? size * 2 : size, depth), (row) => ({
    value: isMap ? fieldsIn(row.values) : row.values,
    next: row.next,
  }))
}

const decodeAt = (section: Section, at: number, depth: number): Read<Decoded> =>
  Result.gen(function* () {
    if (depth > DEEPEST) return yield* broken("it is nested too deeply")
    const control = yield* controlAt(section, at)
    const { next, size, type } = control
    if (type === POINTER) {
      const pointer = yield* pointerAt(section, next, size)
      const { value } = yield* decodeAt(section, pointer.target, depth + 1)

      return { value, next: pointer.next }
    }
    if (type === BOOLEAN) return { value: size !== 0, next }
    const isCollection = type === MAP || type === ARRAY
    if (isCollection && size > MOST_ENTRIES) return yield* broken("it has too many entries")
    if (isCollection) return yield* collectionAt(section, control, depth)
    const bytes = yield* cut(section.bytes, section.start + next, size)

    return { value: plain(type, bytes), next: next + size }
  })

const Metadata = Schema.Struct({
  binary_format_major_version: Schema.Literal(2),
  database_type: Schema.String,
  ip_version: Schema.Literals([4, 6]),
  node_count: Schema.Int.check(Schema.isGreaterThanOrEqualTo(1)),
  record_size: Schema.Literals([24, 28, 32]),
})
type Metadata = typeof Metadata.Type

const decodeMetadata = Schema.decodeUnknownOption(Metadata)

const isMarkerAt =
  (bytes: Uint8Array) =>
  (start: number): boolean =>
    MARKER.every((byte, index) => bytes[start + index] === byte)

const metadataStart = (bytes: Uint8Array): Option.Option<number> => {
  const from = Math.max(bytes.length - METADATA_AT_MOST, 0)
  const starts = Array.makeBy(Math.max(bytes.length - from, 1), (index) => from + index)

  return Option.map(Array.findLast(starts, isMarkerAt(bytes)), (start) => start + MARKER.length)
}

export type Mmdb = {
  readonly type: string
  readonly find: (address: NetAddress.IpAddress) => Read<Option.Option<Schema.Json>>
}

const unmapped = (address: NetAddress.IpAddress): NetAddress.IpAddress =>
  NetAddress.isIpv6Address(address)
    ? Option.getOrElse(NetAddress.fromIpv4Mapped(address), () => address)
    : address

const octetsIn = (version: 4 | 6, asked: NetAddress.IpAddress): ReadonlyArray<number> => {
  const address = unmapped(asked)
  if (NetAddress.isIpv6Address(address))
    return version === 6 ? NetAddress.ipv6ToOctets(address) : []
  const own = NetAddress.ipv4ToOctets(address)

  return version === 4 ? own : [...Array.makeBy(12, () => 0), ...own]
}

const bitsOf = (octets: ReadonlyArray<number>): ReadonlyArray<number> =>
  octets.flatMap((octet) => [7, 6, 5, 4, 3, 2, 1, 0].map((shift) => (octet >> shift) & 1))

const recordAt = (
  bytes: Uint8Array,
  { record_size }: Metadata,
  node: number,
  bit: number,
): Read<number> => {
  const size = record_size / 4
  const start = node * size
  if (record_size !== 28) return numberAt(bytes, start + bit * (size / 2), size / 2)

  return Result.gen(function* () {
    const middle = yield* numberAt(bytes, start + 3, 1)
    const low = yield* numberAt(bytes, start + bit * 4, 3)
    const high = bit === 0 ? middle >> 4 : middle & 15

    return high * 2 ** 24 + low
  })
}

export const open = (bytes: Uint8Array): Read<Mmdb> =>
  Result.gen(function* () {
    const at = metadataStart(bytes)
    if (Option.isNone(at)) return yield* broken("it is not an MMDB file")
    const described = yield* decodeAt({ bytes, start: at.value }, 0, 0)
    const known = decodeMetadata(described.value)
    if (Option.isNone(known)) return yield* broken("its description cannot be used")

    const metadata = known.value
    const tree = (metadata.node_count * metadata.record_size) / 4
    if (tree + SEPARATOR > at.value) return yield* broken("it ends too soon")
    const section: Section = { bytes, start: tree + SEPARATOR }

    const walk = (bits: ReadonlyArray<number>): Read<number> =>
      Array.reduce(bits, Result.succeed(0), (soFar: Read<number>, bit) =>
        Result.flatMap(soFar, (node) =>
          node < metadata.node_count ? recordAt(bytes, metadata, node, bit) : soFar,
        ),
      )

    const find = (address: NetAddress.IpAddress) =>
      Result.gen(function* () {
        const record = yield* walk(bitsOf(octetsIn(metadata.ip_version, address)))
        if (record <= metadata.node_count) return Option.none<Schema.Json>()
        const { value } = yield* decodeAt(section, record - metadata.node_count - SEPARATOR, 0)

        return Option.some(value)
      })

    const opened: Mmdb = { type: metadata.database_type, find }

    return opened
  })
