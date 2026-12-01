import { assert, layer } from "@effect/vitest"
import { DateTime, Effect, Layer } from "effect"
import { ProviderConfig } from "../configuration/ProviderConfig.ts"
import * as Features from "../feature/Features.ts"
import { ClientId, SecretHash } from "../identifier/Ids.ts"
import { Logout, LogoutSteps } from "../logout/Logout.ts"
import * as Installed from "../testing/Installed.ts"
import { ada, aSession, clientWith, issuer } from "../testing/Samples.ts"
import { FrontChannelLogout } from "./FrontChannelLogout.ts"

const Live = FrontChannelLogout.layer.pipe(
  Layer.provide([Layer.mock(Logout, {}), ProviderConfig.layer({ issuer })]),
  Layer.provideMerge(Features.Features.layer),
)

const session = {
  id: aSession,
  token: SecretHash.make("t".repeat(43)),
  signIn: { account: ada.id, at: DateTime.makeUnsafe(0) },
  expiresAt: DateTime.makeUnsafe(1),
}

const told = (id: string, frontchannel_logout_uri: string | number) =>
  clientWith({ id: ClientId.make(id), metadata: { frontchannel_logout_uri } })

layer(Live)("apps told in the browser", (it) => {
  it.effect("each have a frame that says which session ended", () =>
    Effect.gen(function* () {
      const step = yield* Installed.entry(LogoutSteps, "frontchannel")
      const frames = yield* step({
        session,
        clients: [
          told("a", "https://a.example/out"),
          clientWith(),
          told("odd", 1),
          told("b", "https://b.example/out?kept=1"),
        ],
      })
      const about = new URLSearchParams({ iss: issuer, sid: aSession }).toString()

      assert.deepStrictEqual(frames, [
        `https://a.example/out?${about}`,
        `https://b.example/out?kept=1&${about}`,
      ])
    }),
  )

  it.effect("are so as it is announced", () =>
    Effect.gen(function* () {
      assert.deepStrictEqual(yield* Installed.announced("frontchannel_logout"), {
        frontchannel_logout_supported: true,
        frontchannel_logout_session_supported: true,
      })
    }),
  )
})
