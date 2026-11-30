import { BunCrypto, BunRuntime, BunServices } from "@effect/platform-bun"
import { Config, Effect } from "effect"
import * as FapiKeys from "../src/FapiKeys.ts"

const program = Effect.gen(function* () {
  const path = yield* Config.String("FAPI_KEYS")

  yield* FapiKeys.write(path)
})

BunRuntime.runMain(program.pipe(Effect.provide([BunServices.layer, BunCrypto.layer])))
