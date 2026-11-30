import type { ClaimSet } from "@effect-oidc/core/Claims"
import type { Client } from "@effect-oidc/core/Client"
import { ClientAuthentication } from "@effect-oidc/core/ClientAuthentication"
import { ClientRegistry } from "@effect-oidc/core/ClientRegistry"
import { Confirmations } from "@effect-oidc/core/Confirmations"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import type { Grant } from "@effect-oidc/core/Grant"
import { Grants } from "@effect-oidc/core/Grants"
import { AccessToken, RefreshToken, type ClientId, type Scope } from "@effect-oidc/core/Ids"
import { UnauthorizedClient, orServerError } from "@effect-oidc/core/OAuthError"
import * as Parameters from "@effect-oidc/core/Parameters"
import { ProviderConfig } from "@effect-oidc/core/ProviderConfig"
import { Subjects } from "@effect-oidc/core/Subjects"
import { presentedBy } from "@effect-oidc/core/TokenEndpoint"
import { DateTime, Effect, Layer, Option, Schema } from "effect"

const PATH = "/introspect"

const decodeRequest = Parameters.decode(Schema.Struct({ token: Schema.String }))

const decodeAccess = Schema.decodeEffect(AccessToken)

const decodeRefresh = Schema.decodeEffect(RefreshToken)

const unknownTags = ["GrantRefused", "SchemaError"] as const

type Described = {
  readonly grant: Grant
  readonly holder: ClientId
  readonly scopes: ReadonlyArray<Scope>
  readonly claims: ClaimSet
  readonly issuedAt: DateTime.Utc
  readonly expiresAt: DateTime.Utc
  readonly type: Endpoint.Scheme | undefined
}

const seconds = (at: DateTime.Utc): number => Math.floor(DateTime.toEpochMillis(at) / 1000)

export type MayIntrospect = (
  client: Client,
  token: { readonly grant: Grant; readonly holder: ClientId; readonly claims: ClaimSet },
) => boolean

const ownTokens: MayIntrospect = (client, { holder }) => client.id === holder

export const layer = (options: { readonly mayIntrospect?: MayIntrospect } = {}) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const mayIntrospect = options.mayIntrospect ?? ownTokens
      const { issuer } = yield* ProviderConfig
      const authentication = yield* ClientAuthentication
      const clients = yield* ClientRegistry
      const confirmations = yield* Confirmations
      const grants = yield* Grants
      const subjects = yield* Subjects

      const accessOf = Effect.fnUntraced(function* (text: string) {
        const { access, grant, holder } = yield* Effect.flatMap(decodeAccess(text), grants.access)
        const type = yield* confirmations.schemeFor(access.claims)
        const described: Described = { ...access, grant, holder, type }

        return Option.some(described)
      })

      const refreshOf = Effect.fnUntraced(function* (text: string) {
        const found = yield* Effect.flatMap(decodeRefresh(text), grants.refresh)
        const { client: holder, scopes } = found.grant
        const described: Described = { ...found, holder, scopes, claims: {}, type: undefined }

        return Option.some(described)
      })

      const tokenFor = (text: string) =>
        accessOf(text).pipe(
          Effect.catchTag(unknownTags, () => refreshOf(text)),
          Effect.catchTag(unknownTags, () => Effect.succeedNone),
        )

      const subjectOf = Effect.fnUntraced(function* (owner: Client, { signIn }: Grant) {
        if (signIn === undefined) return {}

        return { sub: yield* subjects.of(owner, signIn.account) }
      })

      const describe = Effect.fnUntraced(function* (token: Described, owner: Client) {
        return {
          ...token.claims,
          active: true,
          scope: token.scopes.join(" "),
          client_id: token.holder,
          ...(yield* subjectOf(owner, token.grant)),
          iss: issuer,
          iat: seconds(token.issuedAt),
          exp: seconds(token.expiresAt),
          ...(token.type === undefined ? {} : { token_type: token.type }),
        }
      })

      const introspect = Effect.fn("IntrospectionEndpoint.introspect")(function* (
        call: Endpoint.Call,
      ) {
        const presented = yield* presentedBy(call)
        const client = yield* authentication.authenticate(presented)
        if (client.authentication._tag === "Public")
          return yield* new UnauthorizedClient({ description: "public clients may not introspect" })

        const { token } = yield* decodeRequest(presented.parameters)
        const found = yield* tokenFor(token)
        const visible = Option.filter(found, (each) => mayIntrospect(client, each))
        if (Option.isNone(visible)) return Endpoint.document({ active: false })

        const owner = yield* clients.find(visible.value.holder)
        if (Option.isNone(owner)) return Endpoint.document({ active: false })

        const described = yield* describe(visible.value, owner.value)

        return Endpoint.document(described)
      }, orServerError)

      yield* Endpoint.install(
        {
          name: "introspection",
          path: PATH,
          methods: ["POST"],
          handle: (call) =>
            Effect.catch(introspect(call), (error) =>
              Effect.succeed(Endpoint.failed("Basic")(error)),
            ),
        },
        Effect.map(authentication.methods.names, (names) => ({
          introspection_endpoint: `${issuer}${PATH}`,
          introspection_endpoint_auth_methods_supported: [...names],
        })),
      )
    }),
  )
