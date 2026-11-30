import type { ClaimSet } from "@effect-oidc/core/Claims"
import type { Client } from "@effect-oidc/core/Client"
import { Bound } from "@effect-oidc/core/Confirmations"
import { Grants, type AccessGrant } from "@effect-oidc/core/Grants"
import { AccessToken, type Scope } from "@effect-oidc/core/Ids"
import {
  InvalidGrant,
  InvalidRequest,
  InvalidScope,
  InvalidTarget,
  UnauthorizedClient,
  orServerError,
} from "@effect-oidc/core/OAuthError"
import * as Parameters from "@effect-oidc/core/Parameters"
import { words } from "@effect-oidc/core/SpaceDelimited"
import { GrantTypes, type GrantType } from "@effect-oidc/core/TokenEndpoint"
import { TokenIssuer, type TokenPlan } from "@effect-oidc/core/TokenIssuer"
import { DateTime, Effect, Layer, Option, Schema } from "effect"

export const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"

const ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"

const JWT = "urn:ietf:params:oauth:token-type:jwt"

const AccessTokenType = Schema.Literals([ACCESS_TOKEN, JWT])

const decodeRequest = Parameters.decode(
  Schema.Struct({
    subject_token: Schema.String,
    subject_token_type: AccessTokenType,
    requested_token_type: Schema.optionalKey(Schema.Literal(ACCESS_TOKEN)),
    scope: Schema.optionalKey(Schema.String),
  }),
)

const decodeToken = Schema.decodeEffect(AccessToken)

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ token_exchange_from: Schema.Array(Schema.String) }),
)

const decodeBound = Schema.decodeUnknownOption(Bound)

const invalidToken = new InvalidGrant({ description: "the subject token is not valid" })

const notMeant = new InvalidGrant({ description: "the client may not exchange this token" })

const beyond = new InvalidScope({ description: "the scope was not granted" })

const aboutPerson: ReadonlyArray<string> = ["openid", "offline_access"]

const trustedBy = (client: Client): ReadonlyArray<string> =>
  Option.match(decodeSettings(client.metadata), {
    onNone: () => [],
    onSome: (settings) => settings.token_exchange_from,
  })

const mayExchange = (client: Client, { holder }: AccessGrant): boolean =>
  holder === client.id || trustedBy(client).includes(holder)

const boundIn = ({ access }: AccessGrant): Bound =>
  Option.getOrElse(decodeBound(access.claims["cnf"]), () => ({}))

const mayHave = (client: Client, { grant }: AccessGrant): ReadonlyArray<Scope> =>
  client.scopes
    .filter((scope) => grant.scopes.includes(scope))
    .filter((scope) => !aboutPerson.includes(scope))

const scopesFor = Effect.fnUntraced(function* (
  client: Client,
  subject: AccessGrant,
  asked: string | undefined,
) {
  const own = mayHave(client, subject)
  const names: ReadonlyArray<string> = asked === undefined ? own : words(asked)
  if (names.length === 0 || !names.every((name) => own.some((scope) => scope === name)))
    return yield* beyond

  return own.filter((scope) => names.some((name) => name === scope))
})

const actorOf = (client: Client, { access }: AccessGrant): Schema.JsonObject => {
  const earlier = access.claims["act"]

  return { sub: client.id, ...(earlier === undefined ? {} : { act: earlier }) }
}

const withClaims = (plan: TokenPlan, claims: ClaimSet): TokenPlan => ({
  ...plan,
  access: { ...plan.access, claims: { ...plan.access.claims, ...claims } },
})

const seconds = (from: DateTime.Utc, to: DateTime.Utc): number =>
  Math.floor((DateTime.toEpochMillis(to) - DateTime.toEpochMillis(from)) / 1000)

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const grantTypes = yield* GrantTypes
    const grants = yield* Grants
    const issuer = yield* TokenIssuer

    const subjectOf = Effect.fnUntraced(function* (client: Client, text: string) {
      const token = yield* Effect.mapError(decodeToken(text), () => invalidToken)
      const subject = yield* grants.access(token)
      if (!mayExchange(client, subject)) return yield* notMeant

      return subject
    })

    const exchange: GrantType = Effect.fn("TokenExchangeGrant.exchange")(
      function* ({ client, parameters, presented }) {
        if (client.authentication._tag === "Public")
          return yield* new UnauthorizedClient({ description: "the client must prove who it is" })
        if (parameters["actor_token"] !== undefined)
          return yield* new InvalidRequest({ description: "actor tokens are not supported" })
        if (parameters["audience"] !== undefined)
          return yield* new InvalidTarget({ description: "name a resource instead" })

        const request = yield* decodeRequest(parameters)
        const subject = yield* subjectOf(client, request.subject_token)
        const scopes = yield* scopesFor(client, subject, request.scope)
        const { access, grant } = subject
        const planned = yield* issuer.plan({
          client,
          grant,
          scopes,
          presented,
          bound: boundIn(subject),
        })
        const plan = withClaims(planned, { act: actorOf(client, subject) })
        const issued = yield* issuer.issueAccess({ client, grant, plan, until: access.expiresAt })
        const { access: made } = yield* grants.access(issued)

        return {
          ...plan.access.response,
          access_token: issued,
          issued_token_type: ACCESS_TOKEN,
          token_type: plan.scheme,
          expires_in: seconds(made.issuedAt, made.expiresAt),
          scope: made.scopes,
        }
      },
      Effect.catchTag("GrantRefused", () => Effect.fail(invalidToken)),
      orServerError,
    )

    yield* grantTypes.add(GRANT_TYPE, exchange)
  }),
)
