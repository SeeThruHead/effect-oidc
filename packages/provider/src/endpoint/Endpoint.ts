import { Effect, Schema } from "effect"
import type { ClaimSet } from "../account/Claims.ts"
import { BrowserToken, InteractionId, SessionId, SessionToken } from "../identifier/Ids.ts"
import * as OAuthError from "./OAuthError.ts"
import * as Feature from "../feature/Feature.ts"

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

export const answer = (reply: Reply): Answer => ({
  reply,
  session: SessionChange.cases.Keep.make({}),
})

export const document = (body: Schema.Json): Answer =>
  answer(Reply.cases.Document.make({ body, caching: "Never" }))

export const published = (body: Schema.Json): Answer =>
  answer(Reply.cases.Document.make({ body, caching: "Public" }))

export const failed =
  (scheme: Challenge) =>
  (error: OAuthError.OAuthError): Answer =>
    answer(
      Reply.cases.Failed.make({
        code: OAuthError.codeOf(error),
        description: error.description,
        standing: OAuthError.standingOf(error),
        scheme,
        ...("nonce" in error ? { nonce: error.nonce } : {}),
      }),
    )

export const refused = (error: OAuthError.OAuthError): Answer =>
  answer(
    Reply.cases.Refused.make({ code: OAuthError.codeOf(error), description: error.description }),
  )

export const Endpoints = Feature.slot<Endpoint>("Endpoints")

export const Metadata = Feature.slot<Effect.Effect<ClaimSet>>("Metadata")

export const features = (
  endpoint: Endpoint,
  metadata: Effect.Effect<ClaimSet> = Effect.succeed({}),
): ReadonlyArray<Feature.Feature> => [
  Endpoints.entry(endpoint.name, endpoint),
  Metadata.entry(endpoint.name, metadata),
]
