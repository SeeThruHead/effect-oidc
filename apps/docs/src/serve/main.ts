import { BunHttpServer, BunRuntime } from "@effect/platform-bun"
import { Config, Effect, Layer } from "effect"
import { HttpRouter } from "effect/http"
import * as Server from "../Server.ts"

const settings = Config.all({
  port: Config.Int("PORT").pipe(Config.withDefault(8080)),
  root: Config.String("DOCS_DIR").pipe(Config.withDefault("/site")),
})

const Served = Layer.unwrap(
  Effect.map(settings, ({ port, root }) =>
    HttpRouter.serve(Server.layer(root)).pipe(Layer.provide(BunHttpServer.layer({ port }))),
  ),
)

BunRuntime.runMain(Layer.launch(Served))
