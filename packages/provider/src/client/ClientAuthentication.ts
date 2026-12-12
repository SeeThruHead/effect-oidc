import { Array, Context, Effect, Layer, Option, Redacted, Result, Schema } from "effect"
import { Base64 } from "effect/encoding"
import { isConfidentialClient, isPublicClient, type Client } from "./Client.ts"
import { ClientRegistry } from "./ClientRegistry.ts"
import { ClientId } from "../identifier/Ids.ts"
import {
  InvalidClient,
  InvalidRequest,
  orServerError,
  type ServerError,
} from "../endpoint/OAuthError.ts"
import type { Parameters } from "../endpoint/Parameters.ts"
import * as Feature from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"
import { Secrets } from "../storage/Secrets.ts"

export type Presented = {
  readonly authorization: Option.Option<string>
  readonly parameters: Parameters
  readonly proofs: Readonly<Record<string, string>>
}

export type Claim = {
  readonly client: string
  readonly verify: (client: Client) => Effect.Effect<boolean, ServerError>
}

export type Method = {
  readonly claim: (presented: Presented) => Option.Option<Claim>
}

export type SecretCheck = (client: Client, secret: Redacted.Redacted) => Effect.Effect<boolean>

export const EITHER_SECRET = "client_secret"

type Credentials = { readonly id: string; readonly secret: Redacted.Redacted }

const BASIC = /^basic ([A-Za-z0-9+/]+=*)$/i

const formDecoded = (value: string): Option.Option<string> =>
  Option.liftThrowable(decodeURIComponent)(value.replaceAll("+", " "))

const basicCredentials = (authorization: string): Option.Option<Credentials> => {
  const encoded = BASIC.exec(authorization)?.[1]
  if (encoded === undefined) return Option.none()

  return Option.gen(function* () {
    const text = yield* Result.getSuccess(Base64.decodeString(encoded))
    const separator = text.indexOf(":")
    const id = yield* formDecoded(text.slice(0, Math.max(separator, 0)))
    const secret = yield* formDecoded(text.slice(separator + 1))

    return { id, secret: Redacted.make(secret) }
  })
}

const postedCredentials = (parameters: Parameters): Option.Option<Credentials> =>
  Option.all({
    id: Option.fromUndefinedOr(parameters["client_id"]),
    secret: Option.map(Option.fromUndefinedOr(parameters["client_secret"]), Redacted.make),
  })

const uses = (client: Client, method: string): boolean => {
  if (isPublicClient(client.authentication)) return false

  return [method, EITHER_SECRET].includes(client.authentication.method)
}

const invalidClient = new InvalidClient({ description: "client authentication failed" })

export const AuthenticationMethods = Feature.slot<Method>("AuthenticationMethods")

export const UnlistedMethods = Feature.slot<Method>("UnlistedMethods")

export const SecretChecks = Feature.slot<SecretCheck>("SecretChecks")

export class ClientAuthentication extends Context.Service<
  ClientAuthentication,
  {
    readonly methods: Effect.Effect<ReadonlyArray<string>>
    readonly authenticate: (
      presented: Presented,
    ) => Effect.Effect<Client, InvalidClient | InvalidRequest | ServerError>
  }
>()("@effect-oidc/provider/client/ClientAuthentication") {
  static readonly layer = Layer.effect(
    ClientAuthentication,
    Effect.gen(function* () {
      const clients = yield* ClientRegistry
      const secrets = yield* Secrets
      const methods = yield* Features.view(AuthenticationMethods)
      const unlistedMethods = yield* Features.view(UnlistedMethods)
      const secretChecks = yield* Features.view(SecretChecks)

      const isHashed: SecretCheck = Effect.fnUntraced(function* ({ authentication }, secret) {
        const hash = yield* secrets.hash(Redacted.value(secret))

        return isConfidentialClient(authentication) && authentication.secrets.includes(hash)
      })

      const secretMethod = (
        name: string,
        credentials: (presented: Presented) => Option.Option<Credentials>,
      ): Method => ({
        claim: (presented) =>
          Option.map(credentials(presented), ({ id, secret }) => ({
            client: id,
            verify: Effect.fnUntraced(function* (client) {
              if (!uses(client, name)) return false
              const checks = yield* secretChecks.all

              const passed = yield* Effect.findFirst(checks, (check) => check(client, secret))

              return Option.isSome(passed)
            }),
          })),
      })

      const none: Method = {
        claim: ({ parameters }) =>
          Option.map(Option.fromUndefinedOr(parameters["client_id"]), (client) => ({
            client,
            verify: (found) => Effect.succeed(isPublicClient(found.authentication)),
          })),
      }

      yield* Features.add([
        SecretChecks.entry("hash", isHashed),
        AuthenticationMethods.entry(
          "client_secret_basic",
          secretMethod("client_secret_basic", ({ authorization }) =>
            Option.flatMap(authorization, basicCredentials),
          ),
          0,
        ),
        AuthenticationMethods.entry(
          "client_secret_post",
          secretMethod("client_secret_post", ({ parameters }) => postedCredentials(parameters)),
          1,
        ),
      ])

      const claimed = Effect.fnUntraced(function* (presented: Presented) {
        const all = [...(yield* methods.all), ...(yield* unlistedMethods.all)]
        const strong = Array.getSomes(all.map((method) => method.claim(presented)))
        if (strong.length > 1)
          return yield* new InvalidRequest({ description: "more than one client authentication" })

        const claim = Option.orElse(Array.head(strong), () => none.claim(presented))
        if (Option.isNone(claim)) return yield* invalidClient

        return claim.value
      })

      const authenticate = Effect.fn("ClientAuthentication.authenticate")(function* (
        presented: Presented,
      ) {
        const claim = yield* claimed(presented)
        const bodyId = presented.parameters["client_id"]
        if (bodyId !== undefined && bodyId !== claim.client) return yield* invalidClient

        const client = yield* Schema.decodeEffect(ClientId)(claim.client).pipe(
          Effect.mapError(() => invalidClient),
          Effect.flatMap((id) => clients.find(id)),
          orServerError,
        )
        if (Option.isNone(client)) return yield* invalidClient
        if (!(yield* claim.verify(client.value))) return yield* invalidClient

        return client.value
      })

      return ClientAuthentication.of({ methods: methods.names, authenticate })
    }),
  )
}
