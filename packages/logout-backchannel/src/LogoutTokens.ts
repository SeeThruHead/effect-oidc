import type { Client } from "@effect-oidc/core/Client"
import type { AccountId, SessionId } from "@effect-oidc/core/Ids"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Secrets } from "@effect-oidc/core/Secrets"
import { Subjects } from "@effect-oidc/core/Subjects"
import { TokenSigner, type SigningFailed } from "@effect-oidc/core/TokenSigner"
import { Context, DateTime, Effect, Layer } from "effect"

const LIFETIME_SECONDS = 120

const EVENT = "http://schemas.openid.net/event/backchannel-logout"

export class LogoutTokens extends Context.Service<
  LogoutTokens,
  {
    readonly sign: (options: {
      readonly client: Client
      readonly account: AccountId
      readonly session: SessionId
    }) => Effect.Effect<string, SigningFailed>
  }
>()("@effect-oidc/logout-backchannel/LogoutTokens") {
  static readonly layer = Layer.effect(
    LogoutTokens,
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const secrets = yield* Secrets
      const signer = yield* TokenSigner
      const subjects = yield* Subjects

      const sign = Effect.fn("LogoutTokens.sign")(function* (options: {
        readonly client: Client
        readonly account: AccountId
        readonly session: SessionId
      }) {
        const { account, client, session } = options
        const now = yield* DateTime.now
        const issuedAt = Math.floor(DateTime.toEpochMillis(now) / 1000)

        return yield* signer.sign({
          algorithm: client.idTokenAlgorithm,
          type: "logout+jwt",
          claims: {
            iss: issuer,
            aud: client.id,
            sub: yield* subjects.of(client, account),
            sid: session,
            iat: issuedAt,
            exp: issuedAt + LIFETIME_SECONDS,
            jti: yield* secrets.mintId((text) => text),
            events: { [EVENT]: {} },
          },
        })
      })

      return LogoutTokens.of({ sign })
    }),
  )
}
