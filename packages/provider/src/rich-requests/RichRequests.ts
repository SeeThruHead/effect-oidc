import * as Features from "../feature/Features.ts"
import type { Feature } from "../feature/Feature.ts"
import type { Client } from "../client/Client.ts"
import * as Endpoint from "../endpoint/Endpoint.ts"
import type { Grant } from "../grant/Grant.ts"
import { InvalidAuthorizationDetails, type ServerError } from "../endpoint/OAuthError.ts"
import { extensionEntry } from "../authorization/RequestExtensions.ts"
import { TokenRules, type TokenRule } from "../token/TokenRules.ts"
import { Context, Array, Effect, Equal, Option, Schema } from "effect"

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

export class RichRequests extends Context.Service<RichRequests, Feature>()(
  "@effect-oidc/provider/rich-requests/RichRequests",
) {
  static readonly layer = (types: ReadonlyArray<DetailType>) =>
    Features.layer(
      RichRequests,
      Effect.sync(() => {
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

        return [
          extensionEntry({
            name: NAME,
            asksEveryTime: true,
            describe: (value) => detailsIn(value).flatMap(describeOne),
            read: Effect.fn("RichRequests.read")(function* ({ client, parameters }) {
              const details = yield* asked(parameters[NAME], client)

              return details.length === 0 ? Option.none() : Option.some(details)
            }),
          }),
          TokenRules.entry(NAME, rule),
          Endpoint.Metadata.entry(
            NAME,
            Effect.succeed({
              authorization_details_types_supported: types.map(({ type }) => type),
            }),
          ),
        ]
      }),
    )
}
