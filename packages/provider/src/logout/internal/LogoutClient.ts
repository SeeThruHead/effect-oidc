import type { Client } from "../../client/Client.ts"
import { RedirectUri } from "../../identifier/Uris.ts"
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
