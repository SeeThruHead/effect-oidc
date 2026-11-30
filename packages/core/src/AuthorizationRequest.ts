import { Effect, Option, Schema, Struct } from "effect"
import { ClaimsRequest } from "./Claims.ts"
import type { Client } from "./Client.ts"
import { ClientId, CodeChallenge, Scope, Subject } from "./Ids.ts"
import {
  InvalidRequest,
  RegistrationNotSupported,
  RequestNotSupported,
  RequestUriNotSupported,
  UnauthorizedClient,
  UnsupportedResponseType,
} from "./OAuthError.ts"
import * as Parameters from "./Parameters.ts"
import type { Registry } from "./Registry.ts"
import { Target } from "./ResponseMode.ts"
import { normalized, type ResponseType } from "./ResponseType.ts"
import { spaceDelimited, words } from "./SpaceDelimited.ts"
import { RedirectUri } from "./Uris.ts"

export const Prompt = Schema.Literals(["none", "login", "consent", "select_account"])
export type Prompt = typeof Prompt.Type

const onlyNone = (prompts: ReadonlyArray<Prompt>): boolean =>
  !prompts.includes("none") || prompts.length === 1

const Prompts = spaceDelimited(Prompt).check(
  Schema.makeFilter(onlyNone, { expected: "prompt=none on its own" }),
)

const Seconds = Schema.FiniteFromString.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0))

const Wire = Schema.Struct({
  scope: Schema.String.pipe(Schema.withDecodingDefaultKey(Effect.succeed(""))),
  prompts: Prompts.pipe(Schema.withDecodingDefaultKey(Effect.succeed(""))),
  nonce: Schema.optionalKey(Schema.String),
  maxAge: Schema.optionalKey(Seconds),
  loginHint: Schema.optionalKey(Schema.String),
  uiLocales: Schema.optionalKey(Schema.String),
  acrValues: Schema.optionalKey(Schema.String),
  display: Schema.optionalKey(Schema.String),
  idTokenHint: Schema.optionalKey(Schema.String),
  claims: Schema.optionalKey(Schema.fromJsonString(ClaimsRequest)),
  challenge: Schema.optionalKey(CodeChallenge),
  challengeMethod: Schema.optionalKey(Schema.Literal("S256")),
}).pipe(
  Schema.encodeKeys({
    prompts: "prompt",
    maxAge: "max_age",
    loginHint: "login_hint",
    uiLocales: "ui_locales",
    acrValues: "acr_values",
    idTokenHint: "id_token_hint",
    challenge: "code_challenge",
    challengeMethod: "code_challenge_method",
  }),
)

const decodeWire = Parameters.decode(Wire)

export const AuthorizationRequest = Schema.Struct({
  client: ClientId,
  responseType: Schema.String,
  target: Target,
  scopes: Schema.Array(Scope),
  prompts: Schema.Array(Prompt),
  nonce: Schema.optionalKey(Schema.String),
  maxAge: Schema.optionalKey(Schema.Int),
  loginHint: Schema.optionalKey(Schema.String),
  uiLocales: Schema.optionalKey(Schema.String),
  acrValues: Schema.optionalKey(Schema.String),
  display: Schema.optionalKey(Schema.String),
  subject: Schema.optionalKey(Subject),
  claims: Schema.optionalKey(ClaimsRequest),
  challenge: Schema.optionalKey(CodeChallenge),
})
export type AuthorizationRequest = typeof AuthorizationRequest.Type

const decodeRedirectUri = Schema.decodeOption(RedirectUri)

export const redirectUriOf = Effect.fnUntraced(function* (
  client: Client,
  parameters: Parameters.Parameters,
  accepts: (uri: RedirectUri) => boolean,
) {
  const requested = Option.fromUndefinedOr(parameters["redirect_uri"])
  if (Option.isNone(requested))
    return yield* new InvalidRequest({ description: "redirect_uri is required" })

  const uri = Option.filter(Option.flatMap(requested, decodeRedirectUri), accepts)
  if (Option.isNone(uri))
    return yield* new InvalidRequest({
      description: `redirect_uri is not registered for ${client.name}`,
    })

  return uri.value
})

const checkUnsupported = Effect.fnUntraced(function* (parameters: Parameters.Parameters) {
  if (parameters["request"] !== undefined)
    return yield* new RequestNotSupported({ description: "request objects are not supported" })
  if (parameters["request_uri"] !== undefined)
    return yield* new RequestUriNotSupported({ description: "request_uri is not supported" })
  if (parameters["registration"] !== undefined)
    return yield* new RegistrationNotSupported({ description: "registration is not supported" })
})

const responseTypeOf = Effect.fnUntraced(function* (
  client: Client,
  parameters: Parameters.Parameters,
  types: Registry<ResponseType>,
) {
  const asked = parameters["response_type"]
  if (asked === undefined)
    return yield* new InvalidRequest({ description: "response_type is required" })

  const name = normalized(asked)
  const found = yield* types.find(name)
  if (Option.isNone(found))
    return yield* new UnsupportedResponseType({ description: "response_type is not supported" })
  if (!client.responseTypes.map(normalized).includes(name))
    return yield* new UnauthorizedClient({ description: "the client may not use this response" })

  return { name, type: found.value }
})

const checkFrontChannel = Effect.fnUntraced(function* (
  type: ResponseType,
  target: Target,
  wire: typeof Wire.Type,
) {
  if (type.carriesTokens && target.mode === "query")
    return yield* new InvalidRequest({ description: "tokens are never sent in a query" })
  if (type.needsNonce && wire.nonce === undefined)
    return yield* new InvalidRequest({ description: "nonce is required" })
})

const checkChallenge = Effect.fnUntraced(function* (
  client: Client,
  type: ResponseType,
  wire: typeof Wire.Type,
) {
  const isRequired = client.pkce === "Required" && type.issuesCode
  if (wire.challenge === undefined && isRequired)
    return yield* new InvalidRequest({ description: "code_challenge is required" })
  if (wire.challenge === undefined && wire.challengeMethod !== undefined)
    return yield* new InvalidRequest({ description: "code_challenge is missing" })
  if (wire.challenge !== undefined && wire.challengeMethod === undefined)
    return yield* new InvalidRequest({ description: "code_challenge_method must be S256" })
})

const isScope = Schema.is(Scope)

const grantableScopes = (
  client: Client,
  wire: typeof Wire.Type,
  known: ReadonlyArray<Scope>,
): ReadonlyArray<Scope> =>
  words(wire.scope)
    .filter(isScope)
    .filter((scope) => known.includes(scope) && client.scopes.includes(scope))
    .filter((scope) => scope !== "offline_access" || mayGoOffline(client, wire))

const mayGoOffline = (client: Client, wire: typeof Wire.Type): boolean => {
  if (!client.grantTypes.includes("refresh_token")) return false

  return client.application === "Native" || wire.prompts.includes("consent")
}

export const parse = Effect.fn("AuthorizationRequest.parse")(function* (options: {
  readonly client: Client
  readonly target: Target
  readonly parameters: Parameters.Parameters
  readonly scopes: ReadonlyArray<Scope>
  readonly types: Registry<ResponseType>
  readonly subjectOf: (hint: string) => Effect.Effect<Subject, InvalidRequest>
}) {
  const { client, parameters, target } = options
  yield* checkUnsupported(parameters)
  const { name, type } = yield* responseTypeOf(client, parameters, options.types)

  const wire = yield* decodeWire(parameters)
  yield* checkChallenge(client, type, wire)
  yield* checkFrontChannel(type, target, wire)

  const details = Struct.omit(wire, ["scope", "idTokenHint", "challengeMethod"])
  const request: AuthorizationRequest = {
    ...details,
    client: client.id,
    responseType: name,
    target,
    scopes: grantableScopes(client, wire, options.scopes),
  }
  if (wire.idTokenHint === undefined) return request

  return { ...request, subject: yield* options.subjectOf(wire.idTokenHint) }
})
