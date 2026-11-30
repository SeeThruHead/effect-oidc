import { BunHttpServer, BunRuntime } from "@effect/platform-bun"
import { Layer } from "effect"
import { HttpRouter } from "effect/http"
import * as Routes from "./Routes.ts"

BunRuntime.runMain(
  Layer.launch(
    HttpRouter.serve(Routes.layer).pipe(Layer.provide(BunHttpServer.layer({ port: 3000 }))),
  ),
)
