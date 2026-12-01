import { Config, type Effect } from "effect"

export const readSignOutSettings = Config.all({
  whenDisabled: Config.Boolean("OIDC_SIGN_OUT_DISABLED").pipe(Config.withDefault(true)),
  whenCredentialsChange: Config.Boolean("OIDC_SIGN_OUT_NEW_CREDENTIALS").pipe(
    Config.withDefault(true),
  ),
  whenAccessIsLost: Config.Boolean("OIDC_SIGN_OUT_LOST_ACCESS").pipe(Config.withDefault(true)),
})

export type SignOutSettings = Effect.Success<typeof readSignOutSettings>
