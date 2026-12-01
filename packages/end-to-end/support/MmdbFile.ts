import { Array } from "effect"

export type Bytes = ReadonlyArray<number>

type Value = boolean | number | string | ReadonlyArray<Value> | { readonly [key: string]: Value }

const big = (value: number, size: number): Bytes =>
  Array.makeBy(size, (index) => Math.floor(value / 256 ** (size - 1 - index)) % 256)

const sized = (size: number): readonly [low: number, rest: Bytes] => {
  if (size < 29) return [size, []]
  if (size < 285) return [29, big(size - 29, 1)]

  return size < 65_821 ? [30, big(size - 285, 2)] : [31, big(size - 65_821, 3)]
}

export const head = (type: number, size: number): Bytes => {
  const [low, rest] = sized(size)

  return type < 8 ? [type * 32 + low, ...rest] : [low, type - 7, ...rest]
}

export const text = (value: string): Bytes => {
  const bytes = new TextEncoder().encode(value)

  return [...head(2, bytes.length), ...bytes]
}

export const pointer = (target: number): Bytes => {
  if (target < 2048) return [32 + Math.floor(target / 256), target % 256]
  if (target < 526_336) {
    const rest = target - 2048

    return [40 + Math.floor(rest / 65_536), ...big(rest % 65_536, 2)]
  }

  return [56, ...big(target, 4)]
}

export const encode = (value: Value): Bytes => {
  if (typeof value === "string") return text(value)
  if (typeof value === "boolean") return head(14, value ? 1 : 0)
  if (typeof value === "number") return [...head(6, 4), ...big(value, 4)]
  if (globalThis.Array.isArray(value)) return [...head(11, value.length), ...value.flatMap(encode)]

  const entries = Object.entries(value)

  return [
    ...head(7, entries.length),
    ...entries.flatMap(([key, field]) => [...text(key), ...encode(field)]),
  ]
}

const high = (value: number): number => Math.floor(value / 2 ** 24)

const node = (recordSize: number, [left, right]: readonly [number, number]): Bytes => {
  if (recordSize !== 28) return [...big(left, recordSize / 8), ...big(right, recordSize / 8)]

  return [...big(left % 2 ** 24, 3), high(left) * 16 + high(right), ...big(right % 2 ** 24, 3)]
}

export const file = (options: {
  readonly nodes: ReadonlyArray<readonly [number, number]>
  readonly data: Bytes
  readonly recordSize?: number
  readonly metadata?: { readonly [key: string]: Value }
}): Uint8Array => {
  const { data, metadata = {}, nodes, recordSize = 24 } = options
  const described = encode({
    binary_format_major_version: 2,
    database_type: "DBIP-City-Lite",
    ip_version: 4,
    node_count: nodes.length,
    record_size: recordSize,
    ...metadata,
  })

  return Uint8Array.from([
    ...nodes.flatMap((each) => node(recordSize, each)),
    ...Array.makeBy(16, () => 0),
    ...data,
    0xab,
    0xcd,
    0xef,
    ...new TextEncoder().encode("MaxMind.com"),
    ...described,
  ])
}
