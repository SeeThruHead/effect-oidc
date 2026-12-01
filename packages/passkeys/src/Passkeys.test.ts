import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import { Challenge, CredentialId, Origin, RpId } from "@effect-oidc/webauthn/Ids"
import { Passkeys, type SignInAnswer } from "./Passkeys.ts"
import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { Effect, Layer, Option } from "effect"
import { TestClock } from "effect/testing"
import * as Failing from "@effect-oidc/provider/testing/Failing"
import * as SoftAuthenticator from "@effect-oidc/webauthn/testing/SoftAuthenticator"

const { during } = Failing

const Live = Passkeys.layer({
  rpId: RpId.make("id.example"),
  name: "My ID",
  origins: [Origin.make("https://id.example")],
  userVerification: "required",
}).pipe(
  Layer.provide(Secrets.layer),
  Layer.provide(Failing.records),
  Layer.provideMerge(Failing.Faults.layer),
  Layer.provideMerge(BunCrypto.layer),
)

const user = (name: string) => ({
  account: AccountId.make(name),
  username: name,
  displayName: name,
})

const situation = (challenge: Challenge, signCount: number): SoftAuthenticator.Situation => ({
  challenge,
  origin: "https://id.example",
  rpId: "id.example",
  flags: 0x05,
  signCount,
})

const enrol = Effect.fnUntraced(function* (name: string) {
  const passkeys = yield* Passkeys
  const authenticator = yield* SoftAuthenticator.make("EdDSA")
  const { challenge } = yield* passkeys.startRegistration(user(name))
  const response = yield* authenticator.register(situation(challenge, 1))
  const passkey = yield* passkeys.register(AccountId.make(name), {
    ...response,
    challenge,
    name: "Phone",
  })

  return { authenticator, passkey }
})

const answerFrom = Effect.fnUntraced(function* (
  authenticator: Effect.Success<ReturnType<typeof SoftAuthenticator.make>>,
  signCount: number,
) {
  const passkeys = yield* Passkeys
  const { challenge } = yield* passkeys.startSignIn
  const response = yield* authenticator.assert(situation(challenge, signCount))
  const answer: SignInAnswer = { ...response, challenge, id: CredentialId.make(authenticator.id) }

  return answer
})

const reasonOf = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.map(Effect.flip(effect), (error) => ("reason" in error ? error.reason : error._tag))

layer(Live)("the passkey store", (it) => {
  it.effect("registers a passkey, lists it, and signs its owner in with it", () =>
    Effect.gen(function* () {
      const passkeys = yield* Passkeys
      const { authenticator, passkey } = yield* enrol("ada")
      const answer = yield* answerFrom(authenticator, 2)
      const used = yield* passkeys.signIn(answer)
      const listed = yield* passkeys.ofAccount(AccountId.make("ada"))

      assert.strictEqual(used.account, "ada")
      assert.strictEqual(used.signCount, 2)
      assert.deepStrictEqual(
        listed.map(({ id, name }) => [id, name]),
        [[passkey.id, "Phone"]],
      )
    }),
  )

  it.effect("asks the authenticator to leave out what the account already has", () =>
    Effect.gen(function* () {
      const passkeys = yield* Passkeys
      const { passkey } = yield* enrol("again")
      const options = yield* passkeys.startRegistration(user("again"))

      assert.deepStrictEqual(options.excludeCredentials, [{ type: "public-key", id: passkey.id }])
      assert.deepStrictEqual(
        options.pubKeyCredParams.map(({ alg }) => alg),
        [-7, -8, -257],
      )
      assert.notStrictEqual(options.user.id, "again")
    }),
  )

  describe("a challenge", () => {
    it.effect("is answered once", () =>
      Effect.gen(function* () {
        const passkeys = yield* Passkeys
        const { authenticator } = yield* enrol("once")
        const answer = yield* answerFrom(authenticator, 2)
        yield* passkeys.signIn(answer)

        assert.strictEqual(yield* reasonOf(passkeys.signIn(answer)), "the challenge is not open")
      }),
    )

    it.effect("runs out after five minutes", () =>
      Effect.gen(function* () {
        const passkeys = yield* Passkeys
        const { authenticator } = yield* enrol("late")
        const answer = yield* answerFrom(authenticator, 2)
        yield* TestClock.adjust("5 minutes")

        assert.strictEqual(yield* reasonOf(passkeys.signIn(answer)), "the challenge is not open")
      }),
    )

    it.effect("works only for what it was made for, and for whom", () =>
      Effect.gen(function* () {
        const passkeys = yield* Passkeys
        const { authenticator } = yield* enrol("mixed")
        const registering = yield* passkeys.startRegistration(user("mixed"))
        const signingIn = yield* passkeys.startSignIn
        const others = yield* passkeys.startRegistration(user("somebody"))
        const response = yield* authenticator.assert(situation(registering.challenge, 2))
        const registration = yield* authenticator.register(situation(signingIn.challenge, 2))
        const register = (challenge: Challenge) =>
          passkeys.register(AccountId.make("mixed"), { ...registration, challenge, name: "x" })
        const reasons = yield* Effect.all([
          reasonOf(
            passkeys.signIn({
              ...response,
              challenge: registering.challenge,
              id: CredentialId.make(authenticator.id),
            }),
          ),
          reasonOf(register(signingIn.challenge)),
          reasonOf(register(others.challenge)),
        ])

        reasons.map((reason) => assert.strictEqual(reason, "the challenge was for something else"))
      }),
    )
  })

  describe("a passkey", () => {
    it.effect("is registered once, whoever asks", () =>
      Effect.gen(function* () {
        const passkeys = yield* Passkeys
        const { authenticator } = yield* enrol("first")
        const { challenge } = yield* passkeys.startRegistration(user("second"))
        const response = yield* authenticator.register(situation(challenge, 1))
        const reason = yield* reasonOf(
          passkeys.register(AccountId.make("second"), { ...response, challenge, name: "x" }),
        )

        assert.strictEqual(reason, "this passkey is already registered")
      }),
    )

    it.effect("nobody registered cannot sign in", () =>
      Effect.gen(function* () {
        const passkeys = yield* Passkeys
        const stranger = yield* SoftAuthenticator.make("EdDSA")
        const answer = yield* answerFrom(stranger, 1)

        assert.strictEqual(
          yield* reasonOf(passkeys.signIn(answer)),
          "this passkey is not known here",
        )
      }),
    )

    it.effect("is renamed and removed only by its owner", () =>
      Effect.gen(function* () {
        const passkeys = yield* Passkeys
        const owner = AccountId.make("owner")
        const other = AccountId.make("other")
        const { passkey } = yield* enrol("owner")
        const reasons = yield* Effect.all([
          reasonOf(passkeys.rename(other, passkey.id, "Mine")),
          reasonOf(passkeys.remove(other, passkey.id)),
        ])
        yield* passkeys.rename(owner, passkey.id, "Laptop")
        const renamed = yield* passkeys.ofAccount(owner)
        yield* passkeys.remove(owner, passkey.id)
        const none = yield* passkeys.ofAccount(owner)

        reasons.map((reason) => assert.strictEqual(reason, "this passkey is not yours"))
        assert.strictEqual(renamed[0]?.name, "Laptop")
        assert.deepStrictEqual(none, [])
      }),
    )

    it.effect("can be restored from elsewhere, once", () =>
      Effect.gen(function* () {
        const passkeys = yield* Passkeys
        const owner = AccountId.make("mover")
        const { authenticator, passkey } = yield* enrol("mover")
        yield* passkeys.remove(owner, passkey.id)
        const first = yield* passkeys.restore(passkey)
        const second = yield* passkeys.restore(passkey)
        const listed = yield* passkeys.ofAccount(owner)
        const answer = yield* answerFrom(authenticator, 2)
        const used = yield* passkeys.signIn(answer)

        assert.deepStrictEqual([first, second], [true, false])
        assert.deepStrictEqual(
          listed.map(({ id }) => id),
          [passkey.id],
        )
        assert.isTrue(Option.isSome(Option.fromUndefinedOr(used.lastUsedAt)))
      }),
    )
  })

  it.effect("says so when records are down", () =>
    Effect.gen(function* () {
      const passkeys = yield* Passkeys
      const { passkey } = yield* enrol("down")
      const tags = yield* Effect.all([
        Effect.flip(during("tagged passkeys", passkeys.startRegistration(user("down")))),
        Effect.flip(during("insert passkey-challenges", passkeys.startSignIn)),
        Effect.flip(during("tagged passkeys", passkeys.ofAccount(AccountId.make("down")))),
        Effect.flip(during("insert passkeys", passkeys.restore(passkey))),
        Effect.flip(during("find passkeys", passkeys.remove(AccountId.make("down"), passkey.id))),
      ])

      tags.map((error) => assert.strictEqual(error._tag, "PasskeysUnavailable"))
    }),
  )
})
