import { Sessions } from "@effect-oidc/provider/session/Sessions"
import { BunServices } from "@effect/platform-bun"
import { ConfigProvider, DateTime, Effect, FileSystem, Layer } from "effect"
import { Headers } from "effect/http"
import * as AccountHandlers from "../src/api/AccountHandlers.ts"
import * as AdminHandlers from "../src/api/AdminHandlers.ts"
import * as Guards from "../src/api/Guards.ts"
import * as Server from "../src/app/Server.ts"
import { Settings } from "../src/app/Settings.ts"
import type { User } from "../src/users/User.ts"
import { Users } from "../src/users/Users.ts"
import { profile } from "./Domain.ts"

export const origin = "https://id.example"

type Configuration = Readonly<Record<string, string>>

export const configured = (changes: Configuration) =>
  Layer.unwrap(
    Effect.gen(function* () {
      const files = yield* FileSystem.FileSystem
      const directory = yield* files.makeTempDirectoryScoped()
      yield* files.writeFileString(
        `${directory}/wrapping-key`,
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
      )

      return Settings.layer.pipe(
        Layer.provide(
          ConfigProvider.layer(
            ConfigProvider.fromUnknown({
              OIDC_ISSUER: origin,
              OIDC_DATA_DIR: directory,
              OIDC_WRAPPING_KEY_FILE: `${directory}/wrapping-key`,
              ...changes,
            }),
          ),
        ),
      )
    }),
  ).pipe(Layer.provide(BunServices.layer))

export const onSettings = <E>(settings: Layer.Layer<Settings, E>) =>
  Layer.mergeAll(
    AccountHandlers.layer,
    AdminHandlers.layer,
    Guards.layerSignedIn,
    Guards.layerAdmins,
  ).pipe(
    Layer.provideMerge(Server.layerCore),
    Layer.provide(BunServices.layer),
    Layer.provideMerge(settings),
  )

export const layerWith = (changes: Configuration) => onSettings(configured(changes))

export const layer = layerWith({})

export const headersFor = Effect.fnUntraced(function* (user: User, from = origin) {
  const sessions = yield* Sessions
  const at = yield* DateTime.now
  const { token } = yield* sessions.start({ account: user.id, at })

  return { headers: Headers.fromInput({ origin: from, cookie: `__Host-oidc-session=${token}` }) }
})

export const person = Effect.fnUntraced(function* (
  name: string,
  changes: Parameters<typeof profile>[1] = {},
) {
  const users = yield* Users
  const user = yield* users.create(profile(name, changes))

  return { user, as: yield* headersFor(user) }
})
