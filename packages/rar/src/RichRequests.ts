import type { Client } from "@effect-oidc/core/Client"
import * as Endpoint from "@effect-oidc/core/Endpoint"
import type { Grant } from "@effect-oidc/core/Grant"
import { InvalidAuthorizationDetails, type ServerError } from "@effect-oidc/core/OAuthError"
import { RequestExtensions } from "@effect-oidc/core/RequestExtensions"
import { TokenRules, type TokenRule } from "@effect-oidc/core/TokenRules"
import { Array, Effect, Equal, Layer, Option, Schema } from "effect"

const NAME = "authorization_details"

export const Detail = Schema.StructWithRest(Schema.Struct({ type: Schema.String }), [
  Schema.Record(Schema.String, Schema.Json),
])
export type Detail = typeof Detail.Type

export type DetailType = {
  readonly type: string
  readonly read: (
    detail: Detail,
    client: Client,
  ) => Effect.Effect<Detail, InvalidAuthorizationDetails | ServerError>
  readonly describe: (detail: Detail) => string
}

const Details = Schema.Array(Detail)

const decodeParameter = Schema.decodeUnknownEffect(
  Schema.fromJsonString(Schema.NonEmptyArray(Detail)),
)

const decodeStored = Schema.decodeUnknownOption(Details)

const decodeSettings = Schema.decodeUnknownOption(
  Schema.Struct({ authorization_details_types: Schema.Array(Schema.String) }),
)

const unreadable = new InvalidAuthorizationDetails({
  description: "authorization_details is a list of objects, each with a type",
})

const notGranted = new InvalidAuthorizationDetails({
  description: "the authorization details were not granted",
})

const typesOf = (client: Client): ReadonlyArray<string> =>
  Option.match(decodeSettings(client.metadata), {
    onNone: () => [],
    onSome: (settings) => settings.authorization_details_types,
  })

const detailsIn = (value: Schema.Json | undefined): ReadonlyArray<Detail> =>
  Option.getOrElse(decodeStored(value), () => [])

const storedIn = ({ extensions }: Grant): ReadonlyArray<Detail> => detailsIn(extensions?.[NAME])

export const layer = (types: ReadonlyArray<DetailType>) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const extensions = yield* RequestExtensions
      const metadata = yield* Endpoint.Metadata
      const rules = yield* TokenRules

      const named = (name: string) => Array.findFirst(types, ({ type }) => type === name)

      const readOne = Effect.fnUntraced(function* (detail: Detail, client: Client) {
        const known = named(detail.type)
        if (Option.isNone(known) || !typesOf(client).includes(detail.type))
          return yield* new InvalidAuthorizationDetails({
            description: "the client may not ask for this type of authorization details",
          })

        return yield* known.value.read(detail, client)
      })

      const asked = Effect.fnUntraced(function* (parameter: string | undefined, client: Client) {
        if (parameter === undefined) return []

        const details = yield* Effect.mapError(decodeParameter(parameter), () => unreadable)

        return yield* Effect.forEach(details, (detail) => readOne(detail, client))
      })

      const rule: TokenRule = Effect.fn("RichRequests.rule")(function* (request) {
        const stored = storedIn(request.grant)
        const wanted = yield* asked(request.presented.parameters[NAME], request.client)
        if (!wanted.every((detail) => stored.some((each) => Equal.equals(each, detail))))
          return yield* notGranted

        const details = wanted.length === 0 ? stored : wanted
        if (details.length === 0) return {}

        return { claims: { [NAME]: details }, response: { [NAME]: details } }
      })

      const describeOne = (detail: Detail): ReadonlyArray<string> =>
        Option.match(named(detail.type), {
          onNone: () => [detail.type],
          onSome: ({ describe }) => [describe(detail)],
        })

      yield* extensions.add({
        name: NAME,
        asksEveryTime: true,
        describe: (value) => detailsIn(value).flatMap(describeOne),
        read: Effect.fn("RichRequests.read")(function* ({ client, parameters }) {
          const details = yield* asked(parameters[NAME], client)

          return details.length === 0 ? Option.none() : Option.some(details)
        }),
      })
      yield* rules.add(NAME, rule)
      yield* metadata.add(
        NAME,
        Effect.succeed({ authorization_details_types_supported: types.map(({ type }) => type) }),
      )
    }),
  )
