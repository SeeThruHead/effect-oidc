import { BunCrypto } from "@effect/platform-bun"
import { assert, describe, layer } from "@effect/vitest"
import { DateTime, Effect, Layer, Redacted, Schema } from "effect"
import { Digest } from "effect/crypto"
import { Jwt } from "effect/jose"
import { TestClock } from "effect/testing"
import { AccessToken, AccountId, AuthorizationCode, RefreshToken } from "../identifier/Ids.ts"
import { KeyStore } from "../keys/KeyStore.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Failing from "../testing/Failing.ts"
import * as Foundation from "../testing/Foundation.ts"
import { ada, aSession, clientWith, grantWith, issuer } from "../testing/Samples.ts"
import { IdTokens, type Signed } from "./IdTokens.ts"
import { TokenSigner } from "./TokenSigner.ts"

const Live = IdTokens.layer.pipe(
  Layer.provideMerge(TokenSigner.layer),
  Layer.provideMerge(Foundation.layer({ algorithms: ["ES256", "ES384", "EdDSA"] })),
  Layer.provideMerge(BunCrypto.layer),
)

const signed = Effect.fnUntraced(function* (changes: Partial<Signed> = {}) {
  const idTokens = yield* IdTokens

  return yield* idTokens.sign({ client: clientWith(), grant: grantWith(), ...changes })
})

const claimsIn = Effect.fnUntraced(function* (token: string) {
  const { claims, protectedHeader } = yield* Jwt.decodeUnverified(token)

  return { claims, header: protectedHeader }
})

const claimsOf = Effect.fnUntraced(function* (changes: Partial<Signed> = {}) {
  const token = yield* signed(changes)
  const { claims } = yield* claimsIn(token)

  return claims
})

const accessToken = AccessToken.make("a".repeat(43))

const code = AuthorizationCode.make("c".repeat(43))

const refreshToken = RefreshToken.make("r".repeat(43))

const REFRESH_HASH = "urn:openid:params:jwt:claim:rt_hash"

const always = {
  iss: issuer,
  sub: "ada",
  aud: "web",
  iat: 100,
  exp: 3700,
  auth_time: 0,
  sid: aSession,
}

layer(Live)("an ID token", (it) => {
  it.effect("says who, for whom, from when and until when", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(100_900)
      const token = yield* signed({ accessToken })
      const { claims, header } = yield* claimsIn(token)
      const { at_hash, ...rest } = claims

      assert.deepStrictEqual(rest, always)
      assert.isString(at_hash)
      assert.deepInclude(header, { alg: "ES256", typ: "JWT" })
    }),
  )

  it.effect("has a person's claims when nothing comes with it to get them by", () =>
    Effect.gen(function* () {
      const alone = yield* claimsOf()
      const withCode = yield* claimsOf({ code })
      const withToken = yield* claimsOf({ accessToken })
      const requested = yield* claimsOf({
        accessToken,
        grant: grantWith({ claims: { id_token: { name: null }, userinfo: { email: null } } }),
      })

      assert.deepInclude(alone, { email: "ada@example.com", email_verified: true })
      assert.notProperty(alone, "name")
      assert.notProperty(withCode, "email")
      assert.notProperty(withToken, "email")
      assert.deepInclude(requested, { name: "Ada Lovelace" })
      assert.notProperty(requested, "email")
    }),
  )

  it.effect("has half the hash of each thing it comes with, by its algorithm", () =>
    Effect.gen(function* () {
      const secrets = yield* Secrets
      const claims = yield* claimsOf({ accessToken, code, refreshToken })
      const longer = yield* claimsOf({
        accessToken,
        client: clientWith({ idTokenAlgorithm: "ES384" }),
      })
      const longest = yield* claimsOf({
        accessToken,
        client: clientWith({ idTokenAlgorithm: "EdDSA" }),
      })

      assert.deepInclude(claims, {
        at_hash: yield* secrets.halfHash(Digest.sha256, accessToken),
        c_hash: yield* secrets.halfHash(Digest.sha256, code),
        [REFRESH_HASH]: yield* secrets.halfHash(Digest.sha256, refreshToken),
      })
      assert.strictEqual(longer["at_hash"], yield* secrets.halfHash(Digest.sha384, accessToken))
      assert.strictEqual(longest["at_hash"], yield* secrets.halfHash(Digest.sha512, accessToken))
    }),
  )

  it.effect("has the nonce only for the first token of a grant", () =>
    Effect.gen(function* () {
      const first = yield* claimsOf({ grant: grantWith({ nonce: "n" }) })
      const next = yield* claimsOf({ grant: grantWith({ nonce: "n", generation: 1 }) })

      assert.strictEqual(first["nonce"], "n")
      assert.notProperty(next, "nonce")
    }),
  )

  it.effect("says how the person signed in, when that is known", () =>
    Effect.gen(function* () {
      const at = DateTime.makeUnsafe(5900)
      const signIn = { account: ada.id, at, acr: "2", amr: ["hwk"] }
      const { session: _, ...sessionless } = grantWith({ signIn })
      const claims = yield* claimsOf({ grant: sessionless })
      const plain = yield* claimsOf()

      assert.deepInclude(claims, { acr: "2", amr: ["hwk"], auth_time: 5 })
      assert.notProperty(claims, "sid")
      assert.notProperty(plain, "acr")
      assert.notProperty(plain, "amr")
    }),
  )

  it.effect("has what it is told to have, but never in place of its own", () =>
    Effect.gen(function* () {
      const claims = yield* claimsOf({ claims: { extra: 1, iss: "https://evil.example" } })

      assert.deepInclude(claims, { extra: 1, iss: issuer })
    }),
  )

  it.effect("is not made for nobody, or somebody who is gone", () =>
    Effect.gen(function* () {
      const { signIn: _, ...machine } = grantWith()
      const stranger = { account: AccountId.make("bob"), at: DateTime.makeUnsafe(0) }
      const errors = yield* Effect.all([
        Effect.flip(signed({ grant: machine })),
        Effect.flip(signed({ grant: grantWith({ signIn: stranger }) })),
        Effect.flip(Failing.during("accounts", signed())),
        Effect.flip(signed({ client: clientWith({ idTokenAlgorithm: "RS512" }) })),
      ])

      assert.deepStrictEqual(
        errors.map(({ _tag }) => _tag),
        ["AccountGone", "AccountGone", "IdTokenUnavailable", "IdTokenUnavailable"],
      )
    }),
  )
})

const verified = (hint: string) => Effect.flatMap(IdTokens, (idTokens) => idTokens.verifyHint(hint))

layer(Live)("a hint", (it) => {
  const ours = { iss: issuer, sub: "ada", aud: "web" }

  const forged = Effect.fnUntraced(function* (claims: Schema.JsonObject, typ = "JWT") {
    const keys = yield* KeyStore
    const key = yield* keys.signing("ES256")
    const token = yield* Jwt.sign(Schema.JsonObject, claims, key, { typ })

    return Redacted.value(token)
  })

  it.effect("that was an ID token here says who it was for", () =>
    Effect.gen(function* () {
      const token = yield* signed()
      const hint = yield* verified(token)
      const bare = yield* Effect.flatMap(forged(ours), verified)
      yield* TestClock.adjust("1000 days")
      const old = yield* verified(token)

      assert.deepStrictEqual([hint.subject, hint.client], ["ada", "web"].map(String))
      assert.deepStrictEqual(old, hint)
      assert.strictEqual(hint.session._tag, "Some")
      assert.strictEqual(bare.session._tag, "None")
    }),
  )

  describe("is refused", () => {
    it.effect.each([
      ["from another issuer", { ...ours, iss: "https://evil.example" }, "JWT"],
      ["that is another kind of token", ours, "at+jwt"],
      ["for more than one app", { ...ours, aud: ["web", "other"] }, "JWT"],
      ["about nobody", { iss: issuer, aud: "web" }, "JWT"],
      ["of a session that is none", { ...ours, sid: "x" }, "JWT"],
    ] as const)(
      "%s",
      Effect.fn(function* ([, claims, typ]) {
        const token = yield* forged(claims, typ)
        const error = yield* Effect.flip(verified(token))

        assert.deepInclude(error, { description: "id_token_hint is not valid" })
      }),
    )

    it.effect("that nobody here signed", () =>
      Effect.gen(function* () {
        const token = yield* signed()
        const errors = yield* Effect.forEach(["", "x", `${token.slice(0, -4)}AAAA`], (text) =>
          Effect.flip(verified(text)),
        )

        errors.map(({ _tag }) => assert.strictEqual(_tag, "InvalidRequest"))
      }),
    )
  })
})
