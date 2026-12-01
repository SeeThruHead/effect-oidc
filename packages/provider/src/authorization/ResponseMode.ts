import { Context, Effect, Layer, Option, Schema } from "effect"
import type { Reply } from "../endpoint/Endpoint.ts"
import { ClientId } from "../identifier/Ids.ts"
import * as Registry from "../registry/Registry.ts"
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

export class ResponseModes extends Context.Service<
  ResponseModes,
  Registry.Registry<ResponseMode>
>()("@effect-oidc/provider/authorization/ResponseModes") {
  static readonly layer = Layer.effect(
    ResponseModes,
    Effect.gen(function* () {
      const modes = yield* Registry.make<ResponseMode>("ResponseModes")

      yield* modes.add("query", sends.query)
      yield* modes.add("fragment", sends.fragment)
      yield* modes.add("form_post", sends.form_post)

      return modes
    }),
  )
}

export const resolveMode = Effect.fnUntraced(function* (
  modes: Registry.Registry<ResponseMode>,
  name: string,
  usual: UsualMode,
) {
  const found = yield* modes.find(name)

  return Option.map(found, (mode) => (mode._tag === "StandsFor" ? mode.mode(usual) : name))
})

export const sendingMode = Effect.fnUntraced(function* (
  modes: Registry.Registry<ResponseMode>,
  name: string,
) {
  const found = yield* modes.find(name)

  return Option.filter(found, (mode) => mode._tag === "Sends")
})
