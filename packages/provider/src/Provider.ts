import { Layer } from "effect"
import { AccessTokenFormats } from "./token/AccessTokenFormats.ts"
import {
  Authorization,
  AuthorizationChecks,
  AuthorizationCompletions,
  AuthorizationDemands,
  AuthorizationFields,
} from "./authorization/Authorization.ts"
import { AuthorizationEndpoint } from "./authorization/AuthorizationEndpoint.ts"
import { ClientAuthentication } from "./client/ClientAuthentication.ts"
import { Confirmations } from "./token/Confirmations.ts"
import { Consents } from "./interaction/Consents.ts"
import { Continuations } from "./authorization/Continuations.ts"
import { Discovery } from "./discovery/Discovery.ts"
import { Endpoints, Metadata } from "./endpoint/Endpoint.ts"
import { Grants } from "./grant/Grants.ts"
import { IdTokens } from "./token/IdTokens.ts"
import { Interactions } from "./interaction/Interactions.ts"
import { RequestExtensions } from "./authorization/RequestExtensions.ts"
import { RequestProofs } from "./authorization/RequestProofs.ts"
import { RequestResolution } from "./authorization/RequestResolution.ts"
import { ResponseModes } from "./authorization/ResponseMode.ts"
import { ResponseTypes } from "./authorization/ResponseType.ts"
import { Scopes } from "./account/Scopes.ts"
import { Secrets } from "./storage/Secrets.ts"
import { Sessions } from "./session/Sessions.ts"
import { GrantTypes, TokenChecks, TokenEndpoint } from "./token/TokenEndpoint.ts"
import { TokenSigner } from "./token/TokenSigner.ts"
import { TokenIssuer } from "./token/TokenIssuer.ts"
import { TokenRules } from "./token/TokenRules.ts"
import { UserInfoEndpoint } from "./account/UserInfoEndpoint.ts"

const registries = Layer.mergeAll(
  Endpoints.layer,
  Metadata.layer,
  GrantTypes.layer,
  ResponseModes.layer,
  ResponseTypes.layer,
  AuthorizationFields.layer,
  AuthorizationChecks.layer,
  AuthorizationDemands.layer,
  AuthorizationCompletions.layer,
  Continuations.layer,
  RequestResolution.layer,
  RequestExtensions.layer,
  RequestProofs.layer,
  TokenChecks.layer,
  TokenRules.layer,
  Confirmations.layer,
  AccessTokenFormats.layer,
  Scopes.layer,
)

const codeFlow = ResponseTypes.layerCode

const state = Layer.mergeAll(Grants.layer, Sessions.layer, Consents.layer)

const tokens = TokenIssuer.layer.pipe(
  Layer.provideMerge(IdTokens.layer),
  Layer.provideMerge(TokenSigner.layer),
)

const flow = Layer.mergeAll(Interactions.layer, AuthorizationEndpoint.layer).pipe(
  Layer.provideMerge(Authorization.layer),
)

const endpoints = Layer.mergeAll(
  flow,
  codeFlow,
  TokenEndpoint.layer,
  UserInfoEndpoint.layer,
  Discovery.layer,
).pipe(Layer.provideMerge(ClientAuthentication.layer))

export const layer = endpoints.pipe(
  Layer.provideMerge(tokens),
  Layer.provideMerge(state),
  Layer.provideMerge(registries),
  Layer.provideMerge(Secrets.layer),
)
