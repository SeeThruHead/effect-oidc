import { Effect, Option, Predicate, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { Jwk } from "effect/jose"
import { isBytes, isMap, type Cbor, type CborMap } from "./Cbor.ts"

export class CoseKeyInvalid extends Schema.TaggedError<
  CoseKeyInvalid,
  { readonly brand: unique symbol }
>()("CoseKeyInvalid", {}) {}

const KTY = 1
const ALG = 3
const CRV = -1
const X = -2
const Y = -3

export const Algorithm = Schema.Literals(["ES256", "EdDSA", "RS256"])
export type Algorithm = typeof Algorithm.Type

export const coseIds: { readonly [A in Algorithm]: number } = { ES256: -7, EdDSA: -8, RS256: -257 }

export type PublicKey = { readonly algorithm: Algorithm; readonly jwk: Jwk.PublicJwk }

const text = (map: CborMap, label: number): string => {
  const value = map.get(label)

  return isBytes(value) ? Base64Url.encode(value) : ""
}

const shapes: Readonly<Record<string, (map: CborMap) => Option.Option<PublicKey>>> = {
  "2/-7/1": (map) =>
    Option.some({
      algorithm: "ES256",
      jwk: { kty: "EC", crv: "P-256", x: text(map, X), y: text(map, Y) },
    }),
  "1/-8/6": (map) =>
    Option.some({ algorithm: "EdDSA", jwk: { kty: "OKP", crv: "Ed25519", x: text(map, X) } }),
  "3/-257/": (map) =>
    Option.some({ algorithm: "RS256", jwk: { kty: "RSA", n: text(map, CRV), e: text(map, X) } }),
}

const numberAt = (map: CborMap, label: number): string => {
  const value = map.get(label)

  return Predicate.isNumber(value) ? String(value) : ""
}

export const decode = Effect.fnUntraced(function* (value: Cbor) {
  if (!isMap(value)) return yield* new CoseKeyInvalid()

  const shape = [KTY, ALG, CRV].map((label) => numberAt(value, label)).join("/")
  const key = Option.flatMap(Option.fromUndefinedOr(shapes[shape]), (read) => read(value))
  if (Option.isNone(key)) return yield* new CoseKeyInvalid()
  yield* Effect.mapError(
    Jwk.importPublic(key.value.jwk, key.value.algorithm),
    () => new CoseKeyInvalid(),
  )

  return key.value
})
