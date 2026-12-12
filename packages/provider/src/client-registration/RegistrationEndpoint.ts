import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import { ClientId } from "../identifier/Ids.ts"
import { InvalidRequest, InvalidToken, orServerError } from "../endpoint/OAuthError.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Secrets } from "../storage/Secrets.ts"
import { Context, Data, DateTime, Effect, Option, Redacted, Schema } from "effect"
import { Registrations, type Issued, type Registered } from "./Registrations.ts"

const PATH = "/register"

const MANAGEMENT_PATH = "/register/client"

const BEARER = /^bearer ([A-Za-z0-9\-._~+/]+=*)$/i

const decodeClientId = Schema.decodeUnknownOption(ClientId)

const invalidToken = new InvalidToken({ description: "the access token is not valid" })

const bearerIn = (call: Endpoint.Call): string | undefined =>
  BEARER.exec(call.authorization ?? "")?.[1]

const bodyOf = Effect.fnUntraced(function* (call: Endpoint.Call) {
  if (call.body === undefined)
    return yield* new InvalidRequest({ description: "client metadata is sent as JSON" })

  return call.body
})

export type Access = Data.TaggedEnum<{
  Open: {}
  Token: { readonly token: Redacted.Redacted }
}>

export const Access = Data.taggedEnum<Access>()

const isOpen = Access.$is("Open")

const described = (issuer: string, { client, issuedAt, metadata }: Registered) => ({
  ...metadata,
  client_id: client,
  client_id_issued_at: Math.floor(DateTime.toEpochMillis(issuedAt) / 1000),
  registration_client_uri: `${issuer}${MANAGEMENT_PATH}?client_id=${encodeURIComponent(client)}`,
})

const handedOut = (issuer: string, { registered, secret, token }: Issued) => ({
  ...described(issuer, registered),
  registration_access_token: Redacted.value(token),
  ...Option.match(secret, {
    onNone: () => ({}),
    onSome: (value) => ({
      client_secret: Redacted.value(value),
      client_secret_expires_at: 0,
    }),
  }),
})

export class RegistrationEndpoint extends Context.Service<RegistrationEndpoint, Feature>()(
  "@effect-oidc/provider/client-registration/RegistrationEndpoint",
) {
  static readonly layer = (options: { readonly access: Access }) =>
    Features.layer(
      RegistrationEndpoint,
      Effect.gen(function* () {
        const { issuer } = yield* ProviderConfig
        const registrations = yield* Registrations
        const secrets = yield* Secrets

        const isSame = Effect.fnUntraced(function* (one: string, two: string) {
          const hashes = yield* Effect.all([secrets.hash(one), secrets.hash(two)])

          return hashes[0] === hashes[1]
        })

        const checkAccess = Effect.fnUntraced(function* (call: Endpoint.Call) {
          if (isOpen(options.access)) return

          const given = yield* isSame(bearerIn(call) ?? "", Redacted.value(options.access.token))
          if (!given) return yield* invalidToken
        })

        const register = Effect.fn("RegistrationEndpoint.register")(function* (
          call: Endpoint.Call,
        ) {
          yield* checkAccess(call)
          const body = yield* bodyOf(call)
          const issued = yield* registrations.register(body)

          return Endpoint.answer(
            Endpoint.Reply.cases.Created.make({ body: handedOut(issuer, issued) }),
          )
        }, orServerError)

        const owned = Effect.fnUntraced(function* (call: Endpoint.Call) {
          const id = decodeClientId(new Map(call.parameters).get("client_id"))
          const found = yield* Effect.transposeOption(Option.map(id, registrations.find))
          const registered = Option.flatten(found)
          const presented = yield* secrets.hash(bearerIn(call) ?? "")
          const valid = Option.filter(registered, ({ token }) => token === presented)
          if (Option.isNone(valid)) return yield* invalidToken

          return valid.value
        })

        const manage = Effect.fn("RegistrationEndpoint.manage")(function* (call: Endpoint.Call) {
          const registered = yield* owned(call)
          if (call.method === "GET") return Endpoint.document(described(issuer, registered))
          if (call.method === "PUT") {
            const body = yield* bodyOf(call)
            const issued = yield* registrations.replace(registered, body)

            return Endpoint.document(handedOut(issuer, issued))
          }
          yield* registrations.remove(registered.client)

          return Endpoint.answer(Endpoint.Reply.cases.Deleted.make({}))
        }, orServerError)

        const failed = Endpoint.failed("Bearer")

        return [
          ...Endpoint.features(
            {
              name: "registration",
              path: PATH,
              methods: ["POST"],
              handle: (call) =>
                Effect.catch(register(call), (error) => Effect.succeed(failed(error))),
            },
            Effect.succeed({ registration_endpoint: `${issuer}${PATH}` }),
          ),
          ...Endpoint.features({
            name: "registration_management",
            path: MANAGEMENT_PATH,
            methods: ["GET", "PUT", "DELETE"],
            handle: (call) => Effect.catch(manage(call), (error) => Effect.succeed(failed(error))),
          }),
        ]
      }),
    )
}
