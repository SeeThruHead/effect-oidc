import { Effect, Schema } from "effect"

type Unique = { readonly brand: unique symbol }

const fields = { description: Schema.String }

export class InvalidRequest extends Schema.TaggedError<InvalidRequest, Unique>()(
  "InvalidRequest",
  fields,
) {}

export class InvalidClient extends Schema.TaggedError<InvalidClient, Unique>()(
  "InvalidClient",
  fields,
) {}

export class InvalidGrant extends Schema.TaggedError<InvalidGrant, Unique>()(
  "InvalidGrant",
  fields,
) {}

export class UnauthorizedClient extends Schema.TaggedError<UnauthorizedClient, Unique>()(
  "UnauthorizedClient",
  fields,
) {}

export class UnsupportedGrantType extends Schema.TaggedError<UnsupportedGrantType, Unique>()(
  "UnsupportedGrantType",
  fields,
) {}

export class InvalidScope extends Schema.TaggedError<InvalidScope, Unique>()(
  "InvalidScope",
  fields,
) {}

export class InvalidTarget extends Schema.TaggedError<InvalidTarget, Unique>()(
  "InvalidTarget",
  fields,
) {}

export class UnknownUserId extends Schema.TaggedError<UnknownUserId, Unique>()(
  "UnknownUserId",
  fields,
) {}

export class InvalidBindingMessage extends Schema.TaggedError<InvalidBindingMessage, Unique>()(
  "InvalidBindingMessage",
  fields,
) {}

export class InvalidDpopProof extends Schema.TaggedError<InvalidDpopProof, Unique>()(
  "InvalidDpopProof",
  fields,
) {}

const nonceFields = { ...fields, nonce: Schema.String }

export class DpopNonceRequired extends Schema.TaggedError<DpopNonceRequired, Unique>()(
  "DpopNonceRequired",
  nonceFields,
) {}

export class TokenNonceRequired extends Schema.TaggedError<TokenNonceRequired, Unique>()(
  "TokenNonceRequired",
  nonceFields,
) {}

export class InvalidAuthorizationDetails extends Schema.TaggedError<
  InvalidAuthorizationDetails,
  Unique
>()("InvalidAuthorizationDetails", fields) {}

export class AccessDenied extends Schema.TaggedError<AccessDenied, Unique>()(
  "AccessDenied",
  fields,
) {}

export class UnsupportedResponseType extends Schema.TaggedError<UnsupportedResponseType, Unique>()(
  "UnsupportedResponseType",
  fields,
) {}

export class ServerError extends Schema.TaggedError<ServerError, Unique>()("ServerError", fields) {}

export class LoginRequired extends Schema.TaggedError<LoginRequired, Unique>()(
  "LoginRequired",
  fields,
) {}

export class ConsentRequired extends Schema.TaggedError<ConsentRequired, Unique>()(
  "ConsentRequired",
  fields,
) {}

export class AccountSelectionRequired extends Schema.TaggedError<
  AccountSelectionRequired,
  Unique
>()("AccountSelectionRequired", fields) {}

export class RequestNotSupported extends Schema.TaggedError<RequestNotSupported, Unique>()(
  "RequestNotSupported",
  fields,
) {}

export class RequestUriNotSupported extends Schema.TaggedError<RequestUriNotSupported, Unique>()(
  "RequestUriNotSupported",
  fields,
) {}

export class RegistrationNotSupported extends Schema.TaggedError<
  RegistrationNotSupported,
  Unique
>()("RegistrationNotSupported", fields) {}

export class InvalidToken extends Schema.TaggedError<InvalidToken, Unique>()(
  "InvalidToken",
  fields,
) {}

export class MissingToken extends Schema.TaggedError<MissingToken, Unique>()(
  "MissingToken",
  fields,
) {}

export class InsufficientScope extends Schema.TaggedError<InsufficientScope, Unique>()(
  "InsufficientScope",
  fields,
) {}

export class InvalidRequestObject extends Schema.TaggedError<InvalidRequestObject, Unique>()(
  "InvalidRequestObject",
  fields,
) {}

export class InvalidRequestUri extends Schema.TaggedError<InvalidRequestUri, Unique>()(
  "InvalidRequestUri",
  fields,
) {}

export class InvalidRedirectUri extends Schema.TaggedError<InvalidRedirectUri, Unique>()(
  "InvalidRedirectUri",
  fields,
) {}

export class InvalidClientMetadata extends Schema.TaggedError<InvalidClientMetadata, Unique>()(
  "InvalidClientMetadata",
  fields,
) {}

export class AuthorizationPending extends Schema.TaggedError<AuthorizationPending, Unique>()(
  "AuthorizationPending",
  fields,
) {}

export class SlowDown extends Schema.TaggedError<SlowDown, Unique>()("SlowDown", fields) {}

export class ExpiredToken extends Schema.TaggedError<ExpiredToken, Unique>()(
  "ExpiredToken",
  fields,
) {}

export const OAuthError = Schema.Union([
  AuthorizationPending,
  SlowDown,
  ExpiredToken,
  InvalidRequestObject,
  InvalidRequestUri,
  InvalidRedirectUri,
  InvalidClientMetadata,
  InvalidRequest,
  InvalidClient,
  InvalidGrant,
  UnauthorizedClient,
  UnsupportedGrantType,
  InvalidScope,
  InvalidTarget,
  UnknownUserId,
  InvalidBindingMessage,
  InvalidDpopProof,
  DpopNonceRequired,
  TokenNonceRequired,
  InvalidAuthorizationDetails,
  AccessDenied,
  UnsupportedResponseType,
  ServerError,
  LoginRequired,
  ConsentRequired,
  AccountSelectionRequired,
  RequestNotSupported,
  RequestUriNotSupported,
  RegistrationNotSupported,
  InvalidToken,
  MissingToken,
  InsufficientScope,
]).pipe(Schema.toTaggedUnion("_tag"))
export type OAuthError = typeof OAuthError.Type

export type Standing =
  | "BadRequest"
  | "Unauthenticated"
  | "Unauthorized"
  | "Forbidden"
  | "Unavailable"

type Registered = { readonly code: string; readonly standing: Standing }

const registered: { readonly [Tag in OAuthError["_tag"]]: Registered } = {
  AuthorizationPending: { code: "authorization_pending", standing: "BadRequest" },
  SlowDown: { code: "slow_down", standing: "BadRequest" },
  ExpiredToken: { code: "expired_token", standing: "BadRequest" },
  InvalidRequest: { code: "invalid_request", standing: "BadRequest" },
  InvalidRequestObject: { code: "invalid_request_object", standing: "BadRequest" },
  InvalidRequestUri: { code: "invalid_request_uri", standing: "BadRequest" },
  InvalidRedirectUri: { code: "invalid_redirect_uri", standing: "BadRequest" },
  InvalidClientMetadata: { code: "invalid_client_metadata", standing: "BadRequest" },
  InvalidClient: { code: "invalid_client", standing: "Unauthenticated" },
  InvalidGrant: { code: "invalid_grant", standing: "BadRequest" },
  UnauthorizedClient: { code: "unauthorized_client", standing: "BadRequest" },
  UnsupportedGrantType: { code: "unsupported_grant_type", standing: "BadRequest" },
  InvalidScope: { code: "invalid_scope", standing: "BadRequest" },
  InvalidTarget: { code: "invalid_target", standing: "BadRequest" },
  UnknownUserId: { code: "unknown_user_id", standing: "BadRequest" },
  InvalidBindingMessage: { code: "invalid_binding_message", standing: "BadRequest" },
  InvalidDpopProof: { code: "invalid_dpop_proof", standing: "BadRequest" },
  DpopNonceRequired: { code: "use_dpop_nonce", standing: "BadRequest" },
  TokenNonceRequired: { code: "use_dpop_nonce", standing: "Unauthorized" },
  InvalidAuthorizationDetails: { code: "invalid_authorization_details", standing: "BadRequest" },
  AccessDenied: { code: "access_denied", standing: "BadRequest" },
  UnsupportedResponseType: { code: "unsupported_response_type", standing: "BadRequest" },
  ServerError: { code: "server_error", standing: "Unavailable" },
  LoginRequired: { code: "login_required", standing: "BadRequest" },
  ConsentRequired: { code: "consent_required", standing: "BadRequest" },
  AccountSelectionRequired: { code: "account_selection_required", standing: "BadRequest" },
  RequestNotSupported: { code: "request_not_supported", standing: "BadRequest" },
  RequestUriNotSupported: { code: "request_uri_not_supported", standing: "BadRequest" },
  RegistrationNotSupported: { code: "registration_not_supported", standing: "BadRequest" },
  InvalidToken: { code: "invalid_token", standing: "Unauthorized" },
  MissingToken: { code: "", standing: "Unauthorized" },
  InsufficientScope: { code: "insufficient_scope", standing: "Forbidden" },
}

export const codeOf = (error: OAuthError): string => registered[error._tag].code

export const standingOf = (error: OAuthError): Standing => registered[error._tag].standing

const isOAuthError = Schema.is(OAuthError)

export const orServerError = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  effect.pipe(
    Effect.tapError((error) => (isOAuthError(error) ? Effect.void : Effect.logError(error))),
    Effect.mapError((error) =>
      isOAuthError(error)
        ? error
        : new ServerError({ description: "the provider could not complete the request" }),
    ),
  )
