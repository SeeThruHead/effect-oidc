import { Layer } from "effect"
import { AccessTokenFormats } from "./AccessTokenFormats.ts"
import {
  Authorization,
  AuthorizationChecks,
  AuthorizationCompletions,
  AuthorizationDemands,
  AuthorizationFields,
} from "./Authorization.ts"
import { AuthorizationEndpoint } from "./AuthorizationEndpoint.ts"
import { ClientAuthentication } from "./ClientAuthentication.ts"
import { Confirmations } from "./Confirmations.ts"
import { Consents } from "./Consents.ts"
import { Continuations } from "./Continuations.ts"
import { Discovery } from "./Discovery.ts"
import { Endpoints, Metadata } from "./Endpoint.ts"
import { Grants } from "./Grants.ts"
import { IdTokens } from "./IdTokens.ts"
import { Interactions } from "./Interactions.ts"
import { RequestExtensions } from "./RequestExtensions.ts"
import { RequestProofs } from "./RequestProofs.ts"
import { RequestResolution } from "./RequestResolution.ts"
import { ResponseModes } from "./ResponseMode.ts"
import { ResponseTypes } from "./ResponseType.ts"
import { Scopes } from "./Scopes.ts"
import { Secrets } from "./Secrets.ts"
import { Sessions } from "./Sessions.ts"
import { GrantTypes, TokenChecks, TokenEndpoint } from "./TokenEndpoint.ts"
import { TokenSigner } from "./TokenSigner.ts"
import { TokenIssuer } from "./TokenIssuer.ts"
import { TokenRules } from "./TokenRules.ts"
import { UserInfoEndpoint } from "./UserInfoEndpoint.ts"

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
