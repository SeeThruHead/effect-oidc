# Protecting an API

Two kinds of access token, set per client:

| Token  | The API checks it by                                    | Revoked at once | Choose it when                               |
| ------ | ------------------------------------------------------- | --------------- | -------------------------------------------- |
| opaque | asking the introspection endpoint                       | yes             | the API can make a call for each request     |
| JWT    | the signature, with the keys at `/jwks`, and the claims | no              | it cannot, and the token's life may be short |

Opaque is the default. `JwtAccessToken.layer()` with `access_token_format: "jwt"` in the client's metadata gives JWTs.

## One token for one API

Without more, a token is for the provider itself, which is enough for `/userinfo`. `ResourceIndicators.layer` with
`Resources` lists your APIs and their scopes. An app then sends `resource` with the API's identifier, and gets a token
with that audience and that API's scopes only. The provider does not take such a token at `/userinfo`.

## Checking a JWT

[`src/api`](../apps/examples/src/api) is an API that does. Whatever checks tokens must check all of these:

- the signature, with a key from the provider's own `/jwks`, and an algorithm you chose
- `iss` is your provider, and `aud` is your API
- `typ` is `at+jwt`, so an ID token is not taken for an access token
- `exp` is there and not past
- `scope` has what the request needs

Build the keys with `Jwks.layerRemote({ url: "https://id.example/jwks" })`. It caches them and looks again for a key it
does not know.

## Introspection

The API is a client too, and proves itself like one. `IntrospectionEndpoint.layer()` answers a client about its own
tokens, and about tokens whose audience it is.

## Tokens that cannot be stolen

A bearer token works for whoever holds it. With `KeyBoundTokens.layer()` a token is bound to a key the app holds, and with
`ClientCertificates.layer` to its certificate. The binding is in `cnf`, in the JWT or the introspection answer. The API must check it:
for `jkt`, that the request carries a DPoP proof by that key, for this method and URL, over this token; for `x5t#S256`,
that the request's certificate has that thumbprint. An API that only reads the token gets nothing from the binding.

## Calling another API

An API that holds a person's token and needs one for another API trades it, with
`token-exchange/TokenExchangeGrant`. The new token is for that API alone, lasts no longer than the old one and has
no more scopes. Only clients named in `token_exchange_from` may trade.

Work with nobody signed in uses `client-credentials/ClientCredentialsGrant`.
