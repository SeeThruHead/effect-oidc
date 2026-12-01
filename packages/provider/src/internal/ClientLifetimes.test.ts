import { assert, describe, it } from "@effect/vitest"
import { Duration, type Schema } from "effect"
import { defaultLifetimes } from "../configuration/ProviderConfig.ts"
import { clientWith } from "../testing/Samples.ts"
import { tokenLifetimes } from "./ClientLifetimes.ts"

describe("a client's own lifetimes", () => {
  it.each<readonly [Schema.JsonObject, number, number]>([
    [{}, 3600, 14 * 86_400],
    [{ access_token_lifetime: 60, refresh_token_lifetime: 600 }, 60, 600],
    [{ access_token_lifetime: 999_999_999 }, 3600, 14 * 86_400],
    [{ refresh_token_lifetime: 5 }, 3600, 5],
    [{ access_token_lifetime: 0 }, 3600, 14 * 86_400],
    [{ access_token_lifetime: "1" }, 3600, 14 * 86_400],
  ])("%o never outlast the provider's", (metadata, access, refreshed) => {
    const own = tokenLifetimes(clientWith({ metadata }), defaultLifetimes)

    assert.strictEqual(Duration.toSeconds(own.accessToken), access)
    assert.strictEqual(Duration.toSeconds(own.refreshToken), refreshed)
  })
})
