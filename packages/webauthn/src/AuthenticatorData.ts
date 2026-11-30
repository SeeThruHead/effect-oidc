import { Effect, Option, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { decodeFirst } from "./Cbor.ts"
import * as CoseKey from "./CoseKey.ts"
import { CredentialId, RpIdHash } from "./Ids.ts"

export class AuthenticatorDataInvalid extends Schema.TaggedError<
  AuthenticatorDataInvalid,
  { readonly brand: unique symbol }
>()("AuthenticatorDataInvalid", {}) {}

const FIXED = 37

const ATTESTED = 55

const USER_PRESENT = 0x01
const USER_VERIFIED = 0x04
const BACKUP_ELIGIBLE = 0x08
const BACKED_UP = 0x10
const HAS_CREDENTIAL = 0x40

export type AttestedCredential = {
  readonly id: CredentialId
  readonly aaguid: string
  readonly key: CoseKey.PublicKey
}

export type AuthenticatorData = {
  readonly rpIdHash: RpIdHash
  readonly userPresent: boolean
  readonly userVerified: boolean
  readonly backupEligible: boolean
  readonly backedUp: boolean
  readonly signCount: number
  readonly credential: Option.Option<AttestedCredential>
}

const unsigned = (bytes: Uint8Array): number => bytes.reduce((total, byte) => total * 256 + byte, 0)

const credentialIn = Effect.fnUntraced(function* (bytes: Uint8Array) {
  if (bytes.length < ATTESTED) return yield* new AuthenticatorDataInvalid()

  const length = unsigned(bytes.subarray(53, ATTESTED))
  const keyAt = ATTESTED + length
  if (length === 0 || bytes.length < keyAt) return yield* new AuthenticatorDataInvalid()

  const { value } = yield* decodeFirst(bytes.subarray(keyAt))
  const credential: AttestedCredential = {
    id: CredentialId.make(Base64Url.encode(bytes.subarray(ATTESTED, keyAt))),
    aaguid: Base64Url.encode(bytes.subarray(FIXED, 53)),
    key: yield* CoseKey.decode(value),
  }

  return credential
})

export const parse = Effect.fnUntraced(function* (bytes: Uint8Array) {
  if (bytes.length < FIXED) return yield* new AuthenticatorDataInvalid()

  const flags = unsigned(bytes.subarray(32, 33))
  const has = (flag: number): boolean => (flags & flag) !== 0
  const data: AuthenticatorData = {
    rpIdHash: RpIdHash.make(Base64Url.encode(bytes.subarray(0, 32))),
    userPresent: has(USER_PRESENT),
    userVerified: has(USER_VERIFIED),
    backupEligible: has(BACKUP_ELIGIBLE),
    backedUp: has(BACKED_UP),
    signCount: unsigned(bytes.subarray(33, FIXED)),
    credential: has(HAS_CREDENTIAL) ? yield* Effect.asSome(credentialIn(bytes)) : Option.none(),
  }

  return data
})
