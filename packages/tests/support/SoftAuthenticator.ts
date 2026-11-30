import { isMap, type Cbor } from "@effect-oidc/webauthn/Cbor"
import { Effect, Schema } from "effect"
import { Digest, SecureRandom } from "effect/crypto"
import { Base64Url } from "effect/encoding"

const bytes = (...parts: ReadonlyArray<ArrayLike<number>>): Uint8Array =>
  Uint8Array.from(parts.flatMap((part) => Array.from(part)))

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text)

const head = (major: number, argument: number): ReadonlyArray<number> => {
  if (argument < 24) return [(major << 5) | argument]
  if (argument < 256) return [(major << 5) | 24, argument]

  return [(major << 5) | 25, argument >> 8, argument & 255]
}

export const encode = (value: Cbor): Uint8Array => {
  if (typeof value === "number") return bytes(value < 0 ? head(1, -1 - value) : head(0, value))
  if (typeof value === "string") return bytes(head(3, utf8(value).length), utf8(value))
  if (typeof value === "boolean") return bytes([value ? 0xf5 : 0xf4])
  if (value === null) return bytes([0xf6])
  if (value instanceof Uint8Array) return bytes(head(2, value.length), value)
  if (isMap(value))
    return bytes(
      head(5, value.size),
      ...[...value.entries()].flatMap(([key, each]) => [encode(key), encode(each)]),
    )

  return bytes(head(4, value.length), ...[...value].map(encode))
}

const fromUrl = (text: string): Uint8Array => Uint8Array.fromBase64(text, { alphabet: "base64url" })

const derInteger = (half: Uint8Array): Uint8Array => {
  const start = half.findIndex((byte) => byte !== 0)
  const trimmed = half.subarray(Math.max(start, 0))
  const signed = (trimmed[0] ?? 0) > 127 ? bytes([0], trimmed) : trimmed

  return bytes([2, signed.length], signed)
}

const derSignature = (raw: Uint8Array): Uint8Array => {
  const body = bytes(derInteger(raw.subarray(0, 32)), derInteger(raw.subarray(32)))

  return bytes([0x30, body.length], body)
}

const kinds = {
  ES256: {
    generate: { name: "ECDSA", namedCurve: "P-256" },
    sign: { name: "ECDSA", hash: "SHA-256" },
    cose: ({ x = "", y = "" }: JsonWebKey): Cbor =>
      new Map<number, Cbor>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, fromUrl(x)],
        [-3, fromUrl(y)],
      ]),
    signature: derSignature,
  },
  EdDSA: {
    generate: { name: "Ed25519" },
    sign: { name: "Ed25519" },
    cose: ({ x = "" }: JsonWebKey): Cbor =>
      new Map<number, Cbor>([
        [1, 1],
        [3, -8],
        [-1, 6],
        [-2, fromUrl(x)],
      ]),
    signature: (raw: Uint8Array): Uint8Array => raw,
  },
  RS256: {
    generate: {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: Uint8Array.from([1, 0, 1]),
      hash: "SHA-256",
    },
    sign: { name: "RSASSA-PKCS1-v1_5" },
    cose: ({ e = "", n = "" }: JsonWebKey): Cbor =>
      new Map<number, Cbor>([
        [1, 3],
        [3, -257],
        [-1, fromUrl(n)],
        [-2, fromUrl(e)],
      ]),
    signature: (raw: Uint8Array): Uint8Array => raw,
  },
}

export type Kind = keyof typeof kinds

export type Situation = {
  readonly challenge: string
  readonly origin: string
  readonly rpId: string
  readonly flags: number
  readonly signCount: number
  readonly type?: string
  readonly crossOrigin?: boolean
}

const isKeyPair = (key: CryptoKey | CryptoKeyPair): key is CryptoKeyPair => "privateKey" in key

const generatePair = (kind: Kind) =>
  Effect.promise(async () => {
    const pair = await crypto.subtle.generateKey(kinds[kind].generate, true, ["sign", "verify"])

    return isKeyPair(pair) ? pair : Promise.reject(new TypeError("expected a pair"))
  })

const ClientData = Schema.fromJsonString(
  Schema.Struct({
    type: Schema.String,
    challenge: Schema.String,
    origin: Schema.String,
    crossOrigin: Schema.optional(Schema.Boolean),
  }),
)

const clientData = ({ challenge, crossOrigin, origin, type }: Situation, usual: string) =>
  utf8(Schema.encodeSync(ClientData)({ type: type ?? usual, challenge, origin, crossOrigin }))

export const make = Effect.fnUntraced(function* (kind: Kind) {
  const digest = yield* Digest.Digest
  const { privateKey, publicKey } = yield* generatePair(kind)
  const jwk = yield* Effect.promise(() => crypto.subtle.exportKey("jwk", publicKey))
  const random = yield* SecureRandom.SecureRandom
  const id = yield* random.randomBytes(20)

  const fixed = Effect.fnUntraced(function* ({ flags, rpId, signCount }: Situation, more: number) {
    const hash = yield* digest.digest(Digest.sha256, utf8(rpId))

    return bytes(
      hash,
      [flags | more],
      [24, 16, 8, 0].map((shift) => (signCount >>> shift) & 255),
    )
  })

  const credentialData = bytes(
    new Uint8Array(16),
    [id.length >> 8, id.length & 255],
    id,
    encode(kinds[kind].cose(jwk)),
  )

  const register = Effect.fnUntraced(function* (situation: Situation) {
    const data = yield* fixed(situation, 0x40)
    const authData = bytes(data, credentialData)
    const attestation = new Map<string, Cbor>([
      ["fmt", "none"],
      ["attStmt", new Map()],
      ["authData", authData],
    ])

    return {
      clientDataJSON: Base64Url.encode(clientData(situation, "webauthn.create")),
      attestationObject: Base64Url.encode(encode(attestation)),
    }
  })

  const assert = Effect.fnUntraced(function* (situation: Situation) {
    const authenticatorData = yield* fixed(situation, 0)
    const data = clientData(situation, "webauthn.get")
    const hash = yield* digest.digest(Digest.sha256, data)
    const signed = bytes(authenticatorData, hash)
    const raw = yield* Effect.promise(() =>
      crypto.subtle.sign(kinds[kind].sign, privateKey, new Uint8Array(signed)),
    )

    return {
      clientDataJSON: Base64Url.encode(data),
      authenticatorData: Base64Url.encode(authenticatorData),
      signature: Base64Url.encode(kinds[kind].signature(new Uint8Array(raw))),
    }
  })

  return { id: Base64Url.encode(id), register, assert }
})
