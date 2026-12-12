import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import type { ClaimSet } from "../account/Claims.ts"
import { isPublicClient, type Client } from "../client/Client.ts"
import { ClientAuthentication } from "../client/ClientAuthentication.ts"
import { ClientRegistry } from "../client/ClientRegistry.ts"
import { Confirmations } from "../token/Confirmations.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import type { Grant } from "../grant/Grant.ts"
import { Grants } from "../grant/Grants.ts"
import { AccessToken, RefreshToken, type ClientId, type Scope } from "../identifier/Ids.ts"
import { UnauthorizedClient, orServerError } from "../endpoint/OAuthError.ts"
import * as Parameters from "../endpoint/Parameters.ts"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import { Subjects } from "../account/Subjects.ts"
import { presentedBy } from "../token/TokenEndpoint.ts"
import { Context, DateTime, Effect, Option, Schema } from "effect"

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

export class IntrospectionEndpoint extends Context.Service<IntrospectionEndpoint, Feature>()(
  "@effect-oidc/provider/introspection/IntrospectionEndpoint",
) {
  static readonly layer = (options: { readonly mayIntrospect?: MayIntrospect } = {}) =>
    Features.layer(
      IntrospectionEndpoint,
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
          if (isPublicClient(client.authentication))
            return yield* new UnauthorizedClient({
              description: "public clients may not introspect",
            })

          const { token } = yield* decodeRequest(presented.parameters)
          const found = yield* tokenFor(token)
          const visible = Option.filter(found, (each) => mayIntrospect(client, each))
          if (Option.isNone(visible)) return Endpoint.document({ active: false })

          const owner = yield* clients.find(visible.value.holder)
          if (Option.isNone(owner)) return Endpoint.document({ active: false })

          const described = yield* describe(visible.value, owner.value)

          return Endpoint.document(described)
        }, orServerError)

        return [
          ...Endpoint.features(
            {
              name: "introspection",
              path: PATH,
              methods: ["POST"],
              handle: (call) =>
                Effect.catch(introspect(call), (error) =>
                  Effect.succeed(Endpoint.failed("Basic")(error)),
                ),
            },
            Effect.map(authentication.methods, (names) => ({
              introspection_endpoint: `${issuer}${PATH}`,
              introspection_endpoint_auth_methods_supported: [...names],
            })),
          ),
        ]
      }),
    )
}
