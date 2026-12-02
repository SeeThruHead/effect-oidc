import { Redacted, Result } from "effect"
import { Base64Url } from "effect/encoding"

const BYTES = 32

const VARIETY = 8

export const isRandom = (key: Redacted.Redacted): boolean =>
  Result.match(Base64Url.decode(Redacted.value(key)), {
    onFailure: () => false,
    onSuccess: (bytes) => bytes.length === BYTES && new Set(bytes).size >= VARIETY,
  })
