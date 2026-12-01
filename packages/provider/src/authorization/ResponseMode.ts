import { Context, Effect, Option, Schema } from "effect"
import type { Reply } from "../endpoint/Endpoint.ts"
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

export type ResponseMode =
  | { readonly _tag: "Sends"; readonly carrier: "body" | "fragment" | "query"; readonly send: Send }
  | { readonly _tag: "StandsFor"; readonly mode: (usual: UsualMode) => string }

const encoded = (fields: Fields): string => new URLSearchParams(fields).toString()

const query: Send = ({ redirectUri }, fields) =>
  Effect.succeed({
    _tag: "Redirect",
    location: `${redirectUri}${redirectUri.includes("?") ? "&" : "?"}${encoded(fields)}`,
  })

const fragment: Send = ({ redirectUri }, fields) =>
  Effect.succeed({ _tag: "Redirect", location: `${redirectUri}#${encoded(fields)}` })

const formPost: Send = ({ redirectUri }, fields) =>
  Effect.succeed({ _tag: "AutoSubmit", action: redirectUri, fields })

export const sends = {
  query: { _tag: "Sends", carrier: "query", send: query },
  fragment: { _tag: "Sends", carrier: "fragment", send: fragment },
  form_post: { _tag: "Sends", carrier: "body", send: formPost },
} as const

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

  return Option.map(found, (mode) => (mode._tag === "StandsFor" ? mode.mode(usual) : name))
})

export const sendingMode = Effect.fnUntraced(function* (modes: View<ResponseMode>, name: string) {
  const found = yield* modes.find(name)

  return Option.filter(found, (mode) => mode._tag === "Sends")
})
