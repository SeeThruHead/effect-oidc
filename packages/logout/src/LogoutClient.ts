import type { Client } from "@effect-oidc/core/Client"
import { RedirectUri } from "@effect-oidc/core/Uris"
import { Option, Schema } from "effect"

const Settings = Schema.Struct({
  post_logout_redirect_uris: Schema.optionalKey(Schema.Array(RedirectUri)),
})

const decodeSettings = Schema.decodeUnknownOption(Settings)

export const postLogoutRedirectUris = (client: Client): ReadonlyArray<RedirectUri> =>
  Option.match(decodeSettings(client.metadata), {
    onNone: () => [],
    onSome: (settings) => settings.post_logout_redirect_uris ?? [],
  })
