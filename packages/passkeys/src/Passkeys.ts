import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import { Context, DateTime, Duration, Effect, Layer, Option, Schema } from "effect"
import { Digest, Signature } from "effect/crypto"
import { Jwk } from "effect/jose"
import {
  CeremonyRefused,
  verifyAssertion,
  verifyRegistration,
  type Expected,
} from "@effect-oidc/webauthn/Ceremony"
import { Algorithm, coseIds } from "@effect-oidc/webauthn/CoseKey"
import { Challenge, CredentialId, type Origin, type RpId } from "@effect-oidc/webauthn/Ids"

const CEREMONY = Duration.minutes(5)

export const Passkey = Schema.Struct({
  id: CredentialId,
  account: AccountId,
  name: Schema.NonEmptyString,
  key: Schema.Struct({ algorithm: Algorithm, jwk: Jwk.PublicJwk }),
  signCount: Schema.Int,
  backedUp: Schema.Boolean,
  createdAt: Schema.DateTimeUtc,
  lastUsedAt: Schema.optionalKey(Schema.DateTimeUtc),
})
export type Passkey = typeof Passkey.Type

const Purpose = Schema.TaggedUnion({ Register: { account: AccountId }, SignIn: {} })
type Purpose = typeof Purpose.Type

const isRegister = Purpose.isAnyOf(["Register"])

const isSignIn = Purpose.isAnyOf(["SignIn"])

const Pending = Schema.Struct({ purpose: Purpose, expiresAt: Schema.DateTimeUtc })

export const RegistrationOptions = Schema.Struct({
  challenge: Challenge,
  rp: Schema.Struct({ id: Schema.String, name: Schema.String }),
  user: Schema.Struct({ id: Schema.String, name: Schema.String, displayName: Schema.String }),
  pubKeyCredParams: Schema.Array(
    Schema.Struct({ type: Schema.Literal("public-key"), alg: Schema.Int }),
  ),
  excludeCredentials: Schema.Array(
    Schema.Struct({ type: Schema.Literal("public-key"), id: CredentialId }),
  ),
  authenticatorSelection: Schema.Struct({
    residentKey: Schema.Literal("required"),
    userVerification: Schema.Literals(["required", "preferred"]),
  }),
  attestation: Schema.Literal("none"),
})
export type RegistrationOptions = typeof RegistrationOptions.Type

export const SignInOptions = Schema.Struct({
  challenge: Challenge,
  rpId: Schema.String,
  userVerification: Schema.Literals(["required", "preferred"]),
})
export type SignInOptions = typeof SignInOptions.Type

export const RegistrationAnswer = Schema.Struct({
  challenge: Challenge,
  clientDataJSON: Schema.String,
  attestationObject: Schema.String,
  name: Schema.NonEmptyString.check(Schema.isMaxLength(64)),
})
export type RegistrationAnswer = typeof RegistrationAnswer.Type

export const SignInAnswer = Schema.Struct({
  challenge: Challenge,
  id: CredentialId,
  clientDataJSON: Schema.String,
  authenticatorData: Schema.String,
  signature: Schema.String,
})
export type SignInAnswer = typeof SignInAnswer.Type

export class PasskeysUnavailable extends Schema.TaggedError<
  PasskeysUnavailable,
  { readonly brand: unique symbol }
>()("PasskeysUnavailable", { cause: Schema.Defect() }) {}

export type Site = {
  readonly rpId: RpId
  readonly name: string
  readonly origins: ReadonlyArray<Origin>
  readonly userVerification: "required" | "preferred"
}

const isRefused = Schema.is(CeremonyRefused)

const settle = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (error) =>
    isRefused(error) ? error : new PasskeysUnavailable({ cause: error }),
  )

const refused = (reason: string) => new CeremonyRefused({ reason })

const isPublicKey = { type: "public-key" } as const

const expectedFor = (site: Site, challenge: Challenge): Expected => ({ ...site, challenge })

const tagFor = (account: AccountId): string => `account:${account}`

export class Passkeys extends Context.Service<
  Passkeys,
  {
    readonly startRegistration: (user: {
      readonly account: AccountId
      readonly username: string
      readonly displayName: string
    }) => Effect.Effect<RegistrationOptions, PasskeysUnavailable>
    readonly register: (
      account: AccountId,
      answer: RegistrationAnswer,
    ) => Effect.Effect<Passkey, CeremonyRefused | PasskeysUnavailable>
    readonly startSignIn: Effect.Effect<SignInOptions, PasskeysUnavailable>
    readonly signIn: (
      answer: SignInAnswer,
    ) => Effect.Effect<Passkey, CeremonyRefused | PasskeysUnavailable>
    readonly ofAccount: (
      account: AccountId,
    ) => Effect.Effect<ReadonlyArray<Passkey>, PasskeysUnavailable>
    readonly rename: (
      account: AccountId,
      id: CredentialId,
      name: string,
    ) => Effect.Effect<void, CeremonyRefused | PasskeysUnavailable>
    readonly remove: (
      account: AccountId,
      id: CredentialId,
    ) => Effect.Effect<void, CeremonyRefused | PasskeysUnavailable>
    readonly restore: (passkey: Passkey) => Effect.Effect<boolean, PasskeysUnavailable>
  }
>()("@effect-oidc/webauthn/Passkeys") {
  static readonly layer = (site: Site) =>
    Layer.effect(
      Passkeys,
      Effect.gen(function* () {
        const secrets = yield* Secrets
        const crypto = yield* Effect.context<Digest.Digest | Signature.Signature>()
        const table = yield* Table.make("passkeys", Passkey)
        const pending = yield* Table.makeSecret("passkey-challenges", Pending)

        const challengeFor = Effect.fnUntraced(function* (purpose: Purpose) {
          const challenge = yield* secrets.mint((text) => Challenge.make(text))
          const now = yield* DateTime.now
          const expiresAt = DateTime.addDuration(now, CEREMONY)
          yield* pending.insert(challenge, { purpose, expiresAt }, { expiresAt })

          return challenge
        })

        const answered = Effect.fnUntraced(function* (challenge: Challenge) {
          const found = yield* pending.find(challenge)
          const taken = yield* pending.remove(challenge)
          const now = yield* DateTime.now
          const live = Option.filter(found, ({ expiresAt }) => DateTime.isLessThan(now, expiresAt))
          if (!taken || Option.isNone(live)) return yield* refused("the challenge is not open")

          return live.value.purpose
        })

        const ofAccount = (account: AccountId) => table.tagged(tagFor(account))

        const startRegistration = Effect.fn("Passkeys.startRegistration")(
          function* (user: {
            readonly account: AccountId
            readonly username: string
            readonly displayName: string
          }) {
            const existing = yield* ofAccount(user.account)
            const challenge = yield* challengeFor(
              Purpose.cases.Register.make({ account: user.account }),
            )
            const handle = yield* secrets.hash(user.account)
            const options: RegistrationOptions = {
              challenge,
              rp: { id: site.rpId, name: site.name },
              user: { id: handle, name: user.username, displayName: user.displayName },
              pubKeyCredParams: Algorithm.literals.map((algorithm) => ({
                ...isPublicKey,
                alg: coseIds[algorithm],
              })),
              excludeCredentials: existing.map(({ id }) => ({ ...isPublicKey, id })),
              authenticatorSelection: {
                residentKey: "required",
                userVerification: site.userVerification,
              },
              attestation: "none",
            }

            return options
          },
          Effect.mapError((cause) => new PasskeysUnavailable({ cause })),
        )

        const register = Effect.fn("Passkeys.register")(
          function* (account: AccountId, answer: RegistrationAnswer) {
            const purpose = yield* answered(answer.challenge)
            if (!isRegister(purpose) || purpose.account !== account)
              return yield* refused("the challenge was for something else")

            const verified = yield* verifyRegistration(answer, expectedFor(site, answer.challenge))
            const passkey: Passkey = {
              id: verified.id,
              account,
              name: answer.name,
              key: verified.key,
              signCount: verified.signCount,
              backedUp: verified.backedUp,
              createdAt: yield* DateTime.now,
            }
            const isNew = yield* table.insert(passkey.id, passkey, { tags: [tagFor(account)] })
            if (!isNew) return yield* refused("this passkey is already registered")

            return passkey
          },
          Effect.provideContext(crypto),
          settle,
        )

        const startSignIn = Effect.gen(function* () {
          const challenge = yield* challengeFor(Purpose.cases.SignIn.make({}))
          const options: SignInOptions = {
            challenge,
            rpId: site.rpId,
            userVerification: site.userVerification,
          }

          return options
        }).pipe(
          Effect.mapError((cause) => new PasskeysUnavailable({ cause })),
          Effect.withSpan("Passkeys.startSignIn"),
        )

        const signIn = Effect.fn("Passkeys.signIn")(
          function* (answer: SignInAnswer) {
            const purpose = yield* answered(answer.challenge)
            if (!isSignIn(purpose)) return yield* refused("the challenge was for something else")

            const found = yield* table.find(answer.id)
            if (Option.isNone(found)) return yield* refused("this passkey is not known here")

            const verified = yield* verifyAssertion(
              answer,
              found.value,
              expectedFor(site, answer.challenge),
            )
            const lastUsedAt = yield* DateTime.now
            const used: Passkey = {
              ...found.value,
              signCount: verified.signCount,
              backedUp: verified.backedUp,
              lastUsedAt,
            }
            yield* table.change(answer.id, () => ({ value: used, result: undefined }))

            return used
          },
          Effect.provideContext(crypto),
          settle,
        )

        const owned = Effect.fnUntraced(function* (account: AccountId, id: CredentialId) {
          const found = yield* table.find(id)
          const own = Option.filter(found, (passkey) => passkey.account === account)
          if (Option.isNone(own)) return yield* refused("this passkey is not yours")
        })

        const rename = Effect.fn("Passkeys.rename")(function* (
          account: AccountId,
          id: CredentialId,
          name: string,
        ) {
          yield* owned(account, id)
          yield* table.change(id, (passkey) => ({
            value: { ...passkey, name },
            result: undefined,
          }))
        }, settle)

        const remove = Effect.fn("Passkeys.remove")(function* (
          account: AccountId,
          id: CredentialId,
        ) {
          yield* owned(account, id)
          yield* table.remove(id)
        }, settle)

        const restore = (passkey: Passkey) =>
          table
            .insert(passkey.id, passkey, { tags: [tagFor(passkey.account)] })
            .pipe(Effect.mapError((cause) => new PasskeysUnavailable({ cause })))

        return Passkeys.of({
          startRegistration,
          register,
          startSignIn,
          signIn,
          ofAccount: (account) =>
            Effect.mapError(ofAccount(account), (cause) => new PasskeysUnavailable({ cause })),
          rename,
          remove,
          restore,
        })
      }),
    )
}
