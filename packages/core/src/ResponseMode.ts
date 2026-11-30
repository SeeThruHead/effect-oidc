import { Context, Effect, Layer, Schema } from "effect"
import type { Reply } from "./Endpoint.ts"
import * as Registry from "./Registry.ts"
import { RedirectUri } from "./Uris.ts"

export const Target = Schema.Struct({
  redirectUri: RedirectUri,
  mode: Schema.String,
  state: Schema.optionalKey(Schema.String),
  continuation: Schema.optionalKey(Schema.Struct({ name: Schema.String, key: Schema.String })),
})
export type Target = typeof Target.Type

export type Fields = Readonly<Record<string, string>>

export type ResponseMode = (target: Target, fields: Fields) => Effect.Effect<Reply>

const encoded = (fields: Fields): string => new URLSearchParams(fields).toString()

const query: ResponseMode = ({ redirectUri }, fields) =>
  Effect.succeed({
    _tag: "Redirect",
    location: `${redirectUri}${redirectUri.includes("?") ? "&" : "?"}${encoded(fields)}`,
  })

const fragment: ResponseMode = ({ redirectUri }, fields) =>
  Effect.succeed({ _tag: "Redirect", location: `${redirectUri}#${encoded(fields)}` })

const formPost: ResponseMode = ({ redirectUri }, fields) =>
  Effect.succeed({ _tag: "AutoSubmit", action: redirectUri, fields })

export const defaultMode = "query"

export class ResponseModes extends Context.Service<
  ResponseModes,
  Registry.Registry<ResponseMode>
>()("@effect-oidc/core/ResponseModes") {
  static readonly layer = Layer.effect(
    ResponseModes,
    Effect.gen(function* () {
      const modes = yield* Registry.make<ResponseMode>("ResponseModes")

      yield* modes.add("query", query)
      yield* modes.add("fragment", fragment)
      yield* modes.add("form_post", formPost)

      return modes
    }),
  )
}
