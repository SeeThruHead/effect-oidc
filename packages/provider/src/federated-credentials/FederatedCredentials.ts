import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import * as Assertions from "../client-documents/Assertions.ts"
import * as ClientJwt from "../client-documents/ClientJwt.ts"
import { KeySource } from "../client-documents/ClientKeys.ts"
import { isPublicClient, type Client } from "../client/Client.ts"
import { type Method, UnlistedMethods } from "../client/ClientAuthentication.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Secrets } from "../storage/Secrets.ts"
import * as Table from "../storage/Table.ts"
import { orServerError } from "../endpoint/OAuthError.ts"
import { Context, Array, DateTime, Effect, Option, Schema } from "effect"

export const FederatedIdentity = Schema.Struct({
  issuer: Schema.NonEmptyString,
  subject: Schema.NonEmptyString,
  audience: Schema.optionalKey(Schema.NonEmptyString),
  single_use: Schema.optionalKey(Schema.Literal(true)),
  ...KeySource.fields,
}).check(
  Schema.makeFilter(({ jwks, jwks_uri }) => jwks !== undefined || jwks_uri !== undefined, {
    expected: "keys, or the address of them",
  }),
)
export type FederatedIdentity = typeof FederatedIdentity.Type

const decodeIdentities = Schema.decodeUnknownOption(
  Schema.Struct({ federated_identities: Schema.Array(FederatedIdentity) }),
)

const decodeToken = Schema.decodeUnknownEffect(
  Schema.Struct({
    iss: Schema.String,
    sub: Schema.String,
    aud: Assertions.Audience,
    exp: Schema.Finite,
    nbf: Schema.optionalKey(Schema.Finite),
    jti: Schema.optionalKey(Schema.String),
  }),
)
type Token = Effect.Success<ReturnType<typeof decodeToken>>

const identitiesOf = ({ authentication, metadata }: Client): ReadonlyArray<FederatedIdentity> => {
  if (isPublicClient(authentication)) return []

  return Option.match(decodeIdentities(metadata), {
    onNone: () => [],
    onSome: ({ federated_identities }) => federated_identities,
  })
}

const trustedIn = (
  client: Client,
  { issuer, subject }: Pick<Assertions.Presented, "issuer" | "subject">,
): Option.Option<FederatedIdentity> =>
  Array.findFirst(
    identitiesOf(client),
    (identity) => identity.issuer === issuer && identity.subject === subject,
  )

export class FederatedCredentials extends Context.Service<FederatedCredentials, Feature>()(
  "@effect-oidc/provider/federated-credentials/FederatedCredentials",
) {
  static readonly layer = Features.layer(
    FederatedCredentials,
    Effect.gen(function* () {
      const { issuer: ourselves } = yield* ProviderConfig
      const secrets = yield* Secrets
      const used = yield* Table.make("federated-tokens", Schema.Struct({}))
      const verifyJwt = yield* ClientJwt.makeSourceVerifier

      const isFirstUse = Effect.fnUntraced(function* (client: Client, token: Token) {
        if (token.jti === undefined) return false
        const key = yield* secrets.hash(`${client.id} ${token.iss} ${token.jti}`)
        const expiresAt = DateTime.fromEpochSeconds(Assertions.forgetAfter(token))

        return yield* used.insert(key, {}, { expiresAt })
      })

      const accepts = Effect.fn("FederatedCredentials.accepts")(
        function* (client: Client, presented: Assertions.Presented) {
          const trusted = trustedIn(client, presented)
          if (Option.isNone(trusted)) return false

          const { audience = ourselves, single_use } = trusted.value
          const claims = yield* verifyJwt(trusted.value, presented.token, ClientJwt.algorithms)
          const token = yield* decodeToken(claims)
          const now = yield* DateTime.now
          if (!Array.ensure(token.aud).includes(audience)) return false
          if (!Assertions.isCurrent(DateTime.toEpochMillis(now) / 1000, token)) return false

          return single_use === undefined || (yield* isFirstUse(client, token))
        },
        Effect.catchTag(["ClientJwtInvalid", "SchemaError"], (error) =>
          Effect.as(Effect.logDebug(error), false),
        ),
        orServerError,
      )

      const method: Method = {
        claim: ({ parameters }) =>
          Assertions.presentedIn(parameters).pipe(
            Option.filter((presented) => !Assertions.isFromClient(presented)),
            Option.map((presented) => ({
              client: parameters["client_id"] ?? presented.subject,
              verify: (client) => accepts(client, presented),
            })),
          ),
      }

      return [UnlistedMethods.entry("federated", method)]
    }),
  )
}
