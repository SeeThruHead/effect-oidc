import { Context, Data, Effect, Option, Schema } from "effect"
import { Reply } from "../endpoint/Endpoint.ts"
import { ClientId } from "../identifier/Ids.ts"
import * as Feature from "../feature/Feature.ts"
import * as Features from "../feature/Features.ts"
import type { View } from "../feature/Features.ts"
import { RedirectUri } from "../identifier/Uris.ts"

export const Target = Schema.Struct({
  client: ClientId,
  redirectUri: RedirectUri,
  mode: Schema.String,
  state: Schema.optionalKey(Schema.String),
  continuation: Schema.optionalKey(Schema.Struct({ name: Schema.String, key: Schema.String })),
})
export type Target = typeof Target.Type

export type Fields = Readonly<Record<string, string>>

export type Send = (target: Target, fields: Fields) => Effect.Effect<Reply>

export type UsualMode = "query" | "fragment"

export type ResponseMode = Data.TaggedEnum<{
  Sends: { readonly carrier: "body" | "fragment" | "query"; readonly send: Send }
  StandsFor: { readonly mode: (usual: UsualMode) => string }
}>

export const ResponseMode = Data.taggedEnum<ResponseMode>()

const encoded = (fields: Fields): string => new URLSearchParams(fields).toString()

const query: Send = ({ redirectUri }, fields) =>
  Effect.succeed(
    Reply.cases.Redirect.make({
      location: `${redirectUri}${redirectUri.includes("?") ? "&" : "?"}${encoded(fields)}`,
    }),
  )

const fragment: Send = ({ redirectUri }, fields) =>
  Effect.succeed(Reply.cases.Redirect.make({ location: `${redirectUri}#${encoded(fields)}` }))

const formPost: Send = ({ redirectUri }, fields) =>
  Effect.succeed(Reply.cases.AutoSubmit.make({ action: redirectUri, fields }))

export const sends = {
  query: ResponseMode.Sends({ carrier: "query", send: query }),
  fragment: ResponseMode.Sends({ carrier: "fragment", send: fragment }),
  form_post: ResponseMode.Sends({ carrier: "body", send: formPost }),
}

export const defaultMode: UsualMode = "query"

export const ResponseModes = Feature.slot<ResponseMode>("ResponseModes")

export class StandardModes extends Context.Service<StandardModes, Feature.Feature>()(
  "@effect-oidc/provider/authorization/StandardModes",
) {
  static readonly layer = Features.layer(
    StandardModes,
    Effect.succeed([
      ResponseModes.entry("query", sends.query, 0),
      ResponseModes.entry("fragment", sends.fragment, 1),
      ResponseModes.entry("form_post", sends.form_post, 2),
    ]),
  )
}

export const resolveMode = Effect.fnUntraced(function* (
  modes: View<ResponseMode>,
  name: string,
  usual: UsualMode,
) {
  const found = yield* modes.find(name)

  return Option.map(
    found,
    ResponseMode.$match({ Sends: () => name, StandsFor: ({ mode }) => mode(usual) }),
  )
})

export const sendingMode = Effect.fnUntraced(function* (modes: View<ResponseMode>, name: string) {
  const found = yield* modes.find(name)

  return Option.filter(found, ResponseMode.$is("Sends"))
})
