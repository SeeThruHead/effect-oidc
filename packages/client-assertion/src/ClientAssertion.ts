import * as Assertions from "@effect-oidc/client-documents/Assertions"
import * as ClientJwt from "@effect-oidc/client-documents/ClientJwt"
import type { Client } from "@effect-oidc/core/Client"
import { ClientAuthentication, type Method } from "@effect-oidc/core/ClientAuthentication"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Secrets } from "@effect-oidc/core/Secrets"
import * as Table from "@effect-oidc/core/Table"
import { Array, DateTime, Effect, Layer, Option, Schema } from "effect"
import { Jwk } from "effect/jose"

const NAME = "private_key_jwt"

const LONGEST_SECONDS = 3600

const decodeAssertion = Schema.decodeUnknownEffect(
  Schema.Struct({
    iss: Schema.String,
    sub: Schema.String,
    aud: Assertions.Audience,
    exp: Schema.Finite,
    jti: Schema.NonEmptyString,
    nbf: Schema.optionalKey(Schema.Finite),
  }),
)
type Assertion = Effect.Success<ReturnType<typeof decodeAssertion>>

const decodeAlgorithm = Schema.decodeUnknownOption(
  Schema.Struct({ token_endpoint_auth_signing_alg: Jwk.AsymmetricAlgorithm }),
)

type Algorithms = ReadonlyArray<Jwk.AsymmetricAlgorithm>

const allowedFor = (client: Client, offered: Algorithms): Algorithms =>
  Option.match(decodeAlgorithm(client.metadata), {
    onNone: () => offered,
    onSome: (settings) =>
      offered.filter((algorithm) => algorithm === settings.token_endpoint_auth_signing_alg),
  })

const isBy = (client: Client, { iss, sub }: Assertion): boolean =>
  [iss, sub].every((name) => name === client.id)

const isToUs = (audiences: ReadonlyArray<string>, { aud }: Assertion): boolean =>
  Array.ensure(aud).some((audience) => audiences.includes(audience))

const isFor = (client: Client, audiences: ReadonlyArray<string>, assertion: Assertion): boolean =>
  isBy(client, assertion) && isToUs(audiences, assertion)

const isTimely = (now: number, assertion: Assertion): boolean =>
  assertion.exp <= now + LONGEST_SECONDS && Assertions.isCurrent(now, assertion)

const isOurs = (client: Client): boolean =>
  client.authentication._tag === "Confidential" && client.authentication.method === NAME

export type Options = {
  readonly algorithms?: Algorithms
  readonly audience?: "AnyEndpoint" | "IssuerOnly"
}

export const layer = ({
  algorithms = ClientJwt.algorithms,
  audience = "AnyEndpoint",
}: Options = {}) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const { issuer } = yield* ProviderConfig
      const authentication = yield* ClientAuthentication
      const metadata = yield* Endpoint.Metadata
      const endpoints = yield* Endpoint.Endpoints
      const secrets = yield* Secrets
      const used = yield* Table.make("client-assertions", Schema.Struct({}))
      const verifyJwt = yield* ClientJwt.makeVerifier

      const audiences = Effect.map(endpoints.all, (installed) => [
        issuer,
        ...installed.filter(() => audience === "AnyEndpoint").map(({ path }) => `${issuer}${path}`),
      ])

      const isOneOfOurs = ({ aud }: Assertion): boolean =>
        audience === "AnyEndpoint" || aud === issuer

      const isFirstUse = Effect.fnUntraced(function* (client: Client, assertion: Assertion) {
        const key = yield* secrets.hash(`${client.id} ${assertion.jti}`)
        const expiresAt = DateTime.fromEpochSeconds(Assertions.forgetAfter(assertion))

        return yield* used.insert(key, {}, { expiresAt })
      })

      const accepts = Effect.fn("ClientAssertion.accepts")(
        function* (client: Client, token: string) {
          if (!isOurs(client)) return false

          const claims = yield* verifyJwt(client, token, allowedFor(client, algorithms))
          const assertion = yield* decodeAssertion(claims)
          const now = yield* DateTime.now
          const ours = yield* audiences
          if (!isFor(client, ours, assertion) || !isOneOfOurs(assertion)) return false
          if (!isTimely(DateTime.toEpochMillis(now) / 1000, assertion)) return false

          return yield* isFirstUse(client, assertion)
        },
        Effect.catch((error) => Effect.as(Effect.logDebug(error), false)),
      )

      const method: Method = {
        claim: ({ parameters }) =>
          Assertions.presentedIn(parameters).pipe(
            Option.filter(Assertions.isFromClient),
            Option.map(({ subject, token }) => ({
              client: subject,
              verify: (found) => accepts(found, token),
            })),
          ),
      }

      yield* authentication.methods.add(NAME, method)
      yield* metadata.add(
        "client_assertion",
        Effect.succeed({
          token_endpoint_auth_signing_alg_values_supported: [...algorithms],
        }),
      )
    }),
  )
