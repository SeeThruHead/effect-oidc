import { Context, Effect, Layer, Schema } from "effect"
import type { ClaimSet } from "../account/Claims.ts"
import { BrowserToken, InteractionId, SessionId, SessionToken } from "../identifier/Ids.ts"
import * as OAuthError from "./OAuthError.ts"
import * as Registry from "../registry/Registry.ts"

export const Method = Schema.Literals(["GET", "POST", "PUT", "DELETE"])
export type Method = typeof Method.Type

export const Call = Schema.Struct({
  method: Method,
  parameters: Schema.Array(Schema.Tuple([Schema.String, Schema.String])),
  authorization: Schema.optionalKey(Schema.String),
  session: Schema.optionalKey(SessionToken),
  browser: Schema.optionalKey(BrowserToken),
  body: Schema.optionalKey(Schema.Json),
  proofs: Schema.Record(Schema.String, Schema.String),
})
export type Call = typeof Call.Type

export const Scheme = Schema.Literals(["Bearer", "DPoP"])
export type Scheme = typeof Scheme.Type

export const Challenge = Schema.Literals(["Basic", ...Scheme.literals])
export type Challenge = typeof Challenge.Type

export const Reply = Schema.TaggedUnion({
  Document: {
    body: Schema.Json,
    caching: Schema.Literals(["Public", "Never"]),
  },
  Signed: { token: Schema.String },
  Created: { body: Schema.Json },
  Empty: {},
  Deleted: {},
  Redirect: { location: Schema.String },
  AutoSubmit: { action: Schema.String, fields: Schema.Record(Schema.String, Schema.String) },
  Interact: { interaction: InteractionId },
  ConfirmLogout: { interaction: InteractionId },
  LoggedOut: { frames: Schema.Array(Schema.String), next: Schema.optionalKey(Schema.String) },
  Failed: {
    code: Schema.String,
    description: Schema.String,
    standing: Schema.Literals([
      "BadRequest",
      "Unauthenticated",
      "Unauthorized",
      "Forbidden",
      "Unavailable",
    ]),
    scheme: Challenge,
    nonce: Schema.optionalKey(Schema.String),
  },
  Refused: { code: Schema.String, description: Schema.String },
})
export type Reply = typeof Reply.Type

export const SessionChange = Schema.TaggedUnion({
  Keep: {},
  Start: { session: SessionToken, id: SessionId },
  End: {},
})
export type SessionChange = typeof SessionChange.Type

export const Answer = Schema.Struct({
  reply: Reply,
  session: SessionChange,
  browser: Schema.optionalKey(BrowserToken),
})
export type Answer = typeof Answer.Type

export type Endpoint = {
  readonly name: string
  readonly path: string
  readonly methods: ReadonlyArray<Method>
  readonly crossOrigin?: true
  readonly handle: (call: Call) => Effect.Effect<Answer>
}

export const answer = (reply: Reply): Answer => ({ reply, session: { _tag: "Keep" } })

export const document = (body: Schema.Json): Answer =>
  answer({ _tag: "Document", body, caching: "Never" })

export const published = (body: Schema.Json): Answer =>
  answer({ _tag: "Document", body, caching: "Public" })

export const failed =
  (scheme: Challenge) =>
  (error: OAuthError.OAuthError): Answer =>
    answer({
      _tag: "Failed",
      code: OAuthError.codeOf(error),
      description: error.description,
      standing: OAuthError.standingOf(error),
      scheme,
      ...("nonce" in error ? { nonce: error.nonce } : {}),
    })

export const refused = (error: OAuthError.OAuthError): Answer =>
  answer({ _tag: "Refused", code: OAuthError.codeOf(error), description: error.description })

export class Endpoints extends Context.Service<Endpoints, Registry.Registry<Endpoint>>()(
  "@effect-oidc/provider/endpoint/Endpoints",
) {
  static readonly layer = Layer.effect(Endpoints, Registry.make<Endpoint>("Endpoints"))
}

export class Metadata extends Context.Service<
  Metadata,
  Registry.Registry<Effect.Effect<ClaimSet>>
>()("@effect-oidc/provider/endpoint/Metadata") {
  static readonly layer = Layer.effect(Metadata, Registry.make<Effect.Effect<ClaimSet>>("Metadata"))
}

export const install = Effect.fnUntraced(function* (
  endpoint: Endpoint,
  metadata: Effect.Effect<ClaimSet> = Effect.succeed({}),
) {
  const endpoints = yield* Endpoints
  const contributions = yield* Metadata

  yield* endpoints.add(endpoint.name, endpoint)
  yield* contributions.add(endpoint.name, metadata)
})
