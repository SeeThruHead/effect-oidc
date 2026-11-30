import { Effect, Option, Result, Schema } from "effect"
import { Digest, Signature } from "effect/crypto"
import { Base64Url } from "effect/encoding"
import { Jwk } from "effect/jose"
import * as AuthenticatorData from "./AuthenticatorData.ts"
import { decode, isBytes, isMap } from "./Cbor.ts"
import type { PublicKey } from "./CoseKey.ts"
import type { Challenge, CredentialId, Origin, RpId } from "./Ids.ts"
import * as EcdsaSignature from "./EcdsaSignature.ts"

export class CeremonyRefused extends Schema.TaggedError<
  CeremonyRefused,
  { readonly brand: unique symbol }
>()("CeremonyRefused", { reason: Schema.String }) {}

export type Expected = {
  readonly challenge: Challenge
  readonly origins: ReadonlyArray<Origin>
  readonly rpId: RpId
  readonly userVerification: "required" | "preferred"
}

const ClientData = Schema.fromJsonString(
  Schema.Struct({
    type: Schema.String,
    challenge: Schema.String,
    origin: Schema.String,
    crossOrigin: Schema.optionalKey(Schema.Boolean),
  }),
)

const decodeClientData = Schema.decodeEffect(ClientData)

const refused = (reason: string) => new CeremonyRefused({ reason })

export const bytesOf = Effect.fnUntraced(function* (text: string) {
  const bytes = Base64Url.decode(text)
  if (Result.isFailure(bytes)) return yield* refused("a value is not base64url")

  return bytes.success
})

const checkClientData = Effect.fnUntraced(function* (
  json: Uint8Array,
  type: "webauthn.create" | "webauthn.get",
  expected: Expected,
) {
  const data = yield* decodeClientData(new TextDecoder().decode(json)).pipe(
    Effect.mapError(() => refused("the client data cannot be read")),
  )
  if (data.type !== type) return yield* refused("the client data is for something else")
  if (data.challenge !== expected.challenge) return yield* refused("the challenge is not ours")
  if (!expected.origins.some((origin) => origin === data.origin))
    return yield* refused("the origin is not ours")
  if (data.crossOrigin === true) return yield* refused("it was made in another site's frame")
})

const checkAuthenticator = Effect.fnUntraced(function* (
  data: AuthenticatorData.AuthenticatorData,
  expected: Expected,
) {
  const digest = yield* Digest.Digest
  const hash = yield* digest.digest(Digest.sha256, new TextEncoder().encode(expected.rpId))
  const isUnverified = expected.userVerification === "required" && !data.userVerified
  if (data.rpIdHash !== Base64Url.encode(hash)) return yield* refused("it is for another site")
  if (!data.userPresent) return yield* refused("nobody was present")
  if (isUnverified) return yield* refused("the person was not verified")
  if (data.backedUp && !data.backupEligible) return yield* refused("its backup flags disagree")
})

const parsed = (bytes: Uint8Array) =>
  Effect.mapError(AuthenticatorData.parse(bytes), () =>
    refused("the authenticator data cannot be read"),
  )

const attestationData = Effect.fnUntraced(function* (attestationObject: Uint8Array) {
  const value = yield* Effect.mapError(decode(attestationObject), () =>
    refused("the attestation cannot be read"),
  )
  const data = isMap(value) ? value.get("authData") : undefined
  if (!isBytes(data)) return yield* refused("the attestation has no authenticator data")

  return yield* parsed(data)
})

export type Registered = {
  readonly id: CredentialId
  readonly key: PublicKey
  readonly signCount: number
  readonly backedUp: boolean
  readonly userVerified: boolean
}

export const verifyRegistration = Effect.fn("Ceremony.verifyRegistration")(function* (
  response: { readonly clientDataJSON: string; readonly attestationObject: string },
  expected: Expected,
) {
  const clientData = yield* bytesOf(response.clientDataJSON)
  const attestation = yield* bytesOf(response.attestationObject)
  yield* checkClientData(clientData, "webauthn.create", expected)
  const data = yield* attestationData(attestation)
  yield* checkAuthenticator(data, expected)
  if (Option.isNone(data.credential)) return yield* refused("it carries no credential")

  const { id, key } = data.credential.value
  const registered: Registered = {
    id,
    key,
    signCount: data.signCount,
    backedUp: data.backedUp,
    userVerified: data.userVerified,
  }

  return registered
})

const signatureFor = Effect.fnUntraced(function* (key: PublicKey, signature: Uint8Array) {
  if (key.algorithm !== "ES256") return signature

  const raw = EcdsaSignature.fromDer(signature)
  if (Option.isNone(raw)) return yield* refused("the signature cannot be read")

  return raw.value
})

const notValid = () => refused("the signature is not valid")

const hasClonedCount = (known: number, presented: number): boolean =>
  (known > 0 || presented > 0) && presented <= known

export const verifyAssertion = Effect.fn("Ceremony.verifyAssertion")(function* (
  response: {
    readonly clientDataJSON: string
    readonly authenticatorData: string
    readonly signature: string
  },
  credential: { readonly key: PublicKey; readonly signCount: number },
  expected: Expected,
) {
  const digest = yield* Digest.Digest
  const signer = yield* Signature.Signature
  const clientData = yield* bytesOf(response.clientDataJSON)
  const authenticator = yield* bytesOf(response.authenticatorData)
  const der = yield* bytesOf(response.signature)
  yield* checkClientData(clientData, "webauthn.get", expected)
  const data = yield* parsed(authenticator)
  yield* checkAuthenticator(data, expected)

  const clientHash = yield* digest.digest(Digest.sha256, clientData)
  const signature = yield* signatureFor(credential.key, der)
  const key = yield* Effect.orDie(Jwk.importPublic(credential.key.jwk, credential.key.algorithm))
  const isValid = yield* signer
    .verify(key.key, signature, Uint8Array.from([...authenticator, ...clientHash]))
    .pipe(Effect.mapError(notValid))
  if (!isValid) return yield* notValid()
  if (hasClonedCount(credential.signCount, data.signCount))
    return yield* refused("its counter went back, so it may be a copy")

  return {
    signCount: data.signCount,
    backedUp: data.backedUp,
    userVerified: data.userVerified,
  }
})
