import { Option } from "effect"

const HALF = 32

const SEQUENCE = 0x30

const INTEGER = 0x02

type Read = { readonly value: Uint8Array; readonly end: number }

const integerAt = (bytes: Uint8Array, at: number): Option.Option<Read> => {
  const length = bytes[at + 1] ?? 0
  const end = at + 2 + length
  if (bytes[at] !== INTEGER || length === 0 || end > bytes.length) return Option.none()

  return Option.some({ value: bytes.subarray(at + 2, end), end })
}

const padded = (integer: Uint8Array): Option.Option<Uint8Array> => {
  const start = integer.findIndex((byte) => byte !== 0)
  const significant = start === -1 ? new Uint8Array() : integer.subarray(start)
  if (significant.length > HALF) return Option.none()

  return Option.some(
    Uint8Array.from([...new Uint8Array(HALF - significant.length), ...significant]),
  )
}

export const fromDer = (bytes: Uint8Array): Option.Option<Uint8Array> =>
  Option.gen(function* () {
    if (bytes[0] !== SEQUENCE || bytes[1] !== bytes.length - 2) return yield* Option.none()

    const first = yield* integerAt(bytes, 2)
    const second = yield* integerAt(bytes, first.end)
    if (second.end !== bytes.length) return yield* Option.none()

    const halves = [yield* padded(first.value), yield* padded(second.value)]

    return Uint8Array.from(halves.flatMap((half) => [...half]))
  })
