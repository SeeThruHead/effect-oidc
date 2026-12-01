import { Layer } from "effect"
import { Endings } from "./account/Endings.ts"
import { Scopes } from "./account/Scopes.ts"
import { UserInfoEndpoint } from "./account/UserInfoEndpoint.ts"
import { Authorization } from "./authorization/Authorization.ts"
import { AuthorizationEndpoint } from "./authorization/AuthorizationEndpoint.ts"
import { RequestExtensions } from "./authorization/RequestExtensions.ts"
import * as ResponseMode from "./authorization/ResponseMode.ts"
import { CodeResponse } from "./authorization/ResponseType.ts"
import { ClientAuthentication } from "./client/ClientAuthentication.ts"
import { Discovery } from "./discovery/Discovery.ts"
import * as Features from "./feature/Features.ts"
import { Grants } from "./grant/Grants.ts"
import { Consents } from "./interaction/Consents.ts"
import { Interactions } from "./interaction/Interactions.ts"
import { Sessions } from "./session/Sessions.ts"
import { Secrets } from "./storage/Secrets.ts"
import { Confirmations } from "./token/Confirmations.ts"
import { IdTokens } from "./token/IdTokens.ts"
import { TokenEndpoint } from "./token/TokenEndpoint.ts"
import { TokenIssuer } from "./token/TokenIssuer.ts"
import { TokenSigner } from "./token/TokenSigner.ts"

const state = Layer.mergeAll(Grants.layer, Sessions.layer, Consents.layer, Endings.layer)

const rules = Layer.mergeAll(
  ClientAuthentication.layer,
  Confirmations.layer,
  RequestExtensions.layer,
  Scopes.layer,
  ResponseMode.StandardModes.layer,
)

const tokens = TokenIssuer.layer.pipe(
  Layer.provideMerge(IdTokens.layer),
  Layer.provideMerge(TokenSigner.layer),
)

const flow = Layer.mergeAll(Interactions.layer, AuthorizationEndpoint.layer).pipe(
  Layer.provideMerge(Authorization.layer),
)

const endpoints = Layer.mergeAll(
  flow,
  CodeResponse.layer,
  TokenEndpoint.layer,
  UserInfoEndpoint.layer,
  Discovery.layer,
)

export const layer = endpoints.pipe(
  Layer.provideMerge(tokens),
  Layer.provideMerge(rules),
  Layer.provideMerge(state),
  Layer.provideMerge(Features.Features.layer),
  Layer.provideMerge(Secrets.layer),
)
