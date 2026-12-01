import { assert, describe, it } from "@effect/vitest"
import { Effect, Schema } from "effect"
import * as OAuthError from "./OAuthError.ts"

const description = "why"

const registered: ReadonlyArray<readonly [OAuthError.OAuthError, string, OAuthError.Standing]> = [
  [new OAuthError.AuthorizationPending({ description }), "authorization_pending", "BadRequest"],
  [new OAuthError.SlowDown({ description }), "slow_down", "BadRequest"],
  [new OAuthError.ExpiredToken({ description }), "expired_token", "BadRequest"],
  [new OAuthError.InvalidRequest({ description }), "invalid_request", "BadRequest"],
  [new OAuthError.InvalidRequestObject({ description }), "invalid_request_object", "BadRequest"],
  [new OAuthError.InvalidRequestUri({ description }), "invalid_request_uri", "BadRequest"],
  [new OAuthError.InvalidRedirectUri({ description }), "invalid_redirect_uri", "BadRequest"],
  [new OAuthError.InvalidClientMetadata({ description }), "invalid_client_metadata", "BadRequest"],
  [new OAuthError.InvalidClient({ description }), "invalid_client", "Unauthenticated"],
  [new OAuthError.InvalidGrant({ description }), "invalid_grant", "BadRequest"],
  [new OAuthError.UnauthorizedClient({ description }), "unauthorized_client", "BadRequest"],
  [new OAuthError.UnsupportedGrantType({ description }), "unsupported_grant_type", "BadRequest"],
  [new OAuthError.InvalidScope({ description }), "invalid_scope", "BadRequest"],
  [new OAuthError.InvalidTarget({ description }), "invalid_target", "BadRequest"],
  [new OAuthError.UnknownUserId({ description }), "unknown_user_id", "BadRequest"],
  [new OAuthError.InvalidBindingMessage({ description }), "invalid_binding_message", "BadRequest"],
  [new OAuthError.InvalidDpopProof({ description }), "invalid_dpop_proof", "BadRequest"],
  [new OAuthError.DpopNonceRequired({ description, nonce: "n" }), "use_dpop_nonce", "BadRequest"],
  [
    new OAuthError.TokenNonceRequired({ description, nonce: "n" }),
    "use_dpop_nonce",
    "Unauthorized",
  ],
  [
    new OAuthError.InvalidAuthorizationDetails({ description }),
    "invalid_authorization_details",
    "BadRequest",
  ],
  [new OAuthError.AccessDenied({ description }), "access_denied", "BadRequest"],
  [
    new OAuthError.UnsupportedResponseType({ description }),
    "unsupported_response_type",
    "BadRequest",
  ],
  [new OAuthError.ServerError({ description }), "server_error", "Unavailable"],
  [new OAuthError.LoginRequired({ description }), "login_required", "BadRequest"],
  [new OAuthError.ConsentRequired({ description }), "consent_required", "BadRequest"],
  [
    new OAuthError.AccountSelectionRequired({ description }),
    "account_selection_required",
    "BadRequest",
  ],
  [new OAuthError.RequestNotSupported({ description }), "request_not_supported", "BadRequest"],
  [
    new OAuthError.RequestUriNotSupported({ description }),
    "request_uri_not_supported",
    "BadRequest",
  ],
  [
    new OAuthError.RegistrationNotSupported({ description }),
    "registration_not_supported",
    "BadRequest",
  ],
  [new OAuthError.InvalidToken({ description }), "invalid_token", "Unauthorized"],
  [new OAuthError.MissingToken({ description }), "", "Unauthorized"],
  [new OAuthError.InsufficientScope({ description }), "insufficient_scope", "Forbidden"],
]

describe("an OAuth error", () => {
  it.each(registered)(
    "%s has the code and standing it is registered with",
    (error, code, standing) => {
      assert.strictEqual(OAuthError.codeOf(error), code)
      assert.strictEqual(OAuthError.standingOf(error), standing)
      assert.isTrue(Schema.is(OAuthError.OAuthError)(error))
    },
  )

  it.effect("is passed on as it is", () =>
    Effect.gen(function* () {
      const error = new OAuthError.InvalidGrant({ description })
      const passed = yield* Effect.flip(OAuthError.orServerError(Effect.fail(error)))

      assert.strictEqual(passed, error)
    }),
  )

  it.effect("stands in for any other error, and tells nothing of it", () =>
    Effect.gen(function* () {
      const told = yield* Effect.flip(OAuthError.orServerError(Effect.fail("the disk is full")))

      assert.strictEqual(told._tag, "ServerError")
      assert.notInclude(told.description, "disk")
    }),
  )

  it.effect("is not made of a success", () =>
    Effect.gen(function* () {
      const value = yield* OAuthError.orServerError(Effect.succeed(1))

      assert.strictEqual(value, 1)
    }),
  )
})
