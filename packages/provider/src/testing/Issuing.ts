import { DateTime, Effect, Layer } from "effect"
import { Scopes } from "../account/Scopes.ts"
import { RequestExtensions } from "../authorization/RequestExtensions.ts"
import type { Client } from "../client/Client.ts"
import { InvalidGrant } from "../endpoint/OAuthError.ts"
import * as Features from "../feature/Features.ts"
import { Grants, type NewGrant } from "../grant/Grants.ts"
import { ClientId } from "../identifier/Ids.ts"
import { ConfirmationKinds, Confirmations } from "../token/Confirmations.ts"
import { IdTokens } from "../token/IdTokens.ts"
import { GrantTypes } from "../token/TokenEndpoint.ts"
import { TokenIssuer } from "../token/TokenIssuer.ts"
import { TokenRules } from "../token/TokenRules.ts"
import { TokenSigner } from "../token/TokenSigner.ts"
import * as Foundation from "./Foundation.ts"
import * as Installed from "./Installed.ts"
import { ada, presentedWith, scopesNamed } from "./Samples.ts"

const ByKey = Layer.effectDiscard(
  Features.add([
    ConfirmationKinds.entry("key", {
      scheme: "DPoP",
      confirms: (value, { call }) => Effect.succeed(call.proofs["key"] === value),
    }),
    TokenRules.entry("key", ({ presented }) => {
      const key = presented.proofs["key"]
      if (key === "refused") return new InvalidGrant({ description: "a rule refused it" })

      return Effect.succeed(key === undefined ? {} : { bound: { key }, response: { by: key } })
    }),
  ]),
)

export const layer = (options: Foundation.Options = {}) =>
  TokenIssuer.layer.pipe(
    Layer.provideMerge(IdTokens.layer),
    Layer.provideMerge(
      Layer.mergeAll(
        Grants.layer,
        Confirmations.layer,
        RequestExtensions.layer,
        Scopes.layer,
        TokenSigner.layer,
        ByKey,
      ),
    ),
    Layer.provideMerge(Foundation.layer(options)),
  )

export const opened = Effect.fnUntraced(function* (
  scopes: string,
  changes: Partial<NewGrant> = {},
) {
  const grants = yield* Grants

  return yield* grants.open({
    client: ClientId.make("web"),
    signIn: { account: ada.id, at: yield* DateTime.now },
    scopes: scopesNamed(scopes),
    ...changes,
  })
})

export const exchanged = Effect.fnUntraced(function* (
  grantType: string,
  client: Client,
  parameters: Readonly<Record<string, string>>,
  proofs: Readonly<Record<string, string>> = {},
) {
  const exchange = yield* Installed.entry(GrantTypes, grantType)
  const presented = presentedWith(parameters, { proofs })

  return yield* exchange({ client, parameters: presented.parameters, presented })
})

export const refused = (...asked: Parameters<typeof exchanged>) =>
  Effect.map(Effect.flip(exchanged(...asked)), ({ _tag }) => _tag)
