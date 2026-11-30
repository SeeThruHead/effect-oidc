import { Layer } from "effect"
import { HttpRouter, HttpServer } from "effect/http"
import * as Routes from "../router/Routes.ts"

export const make = () =>
  HttpRouter.toWebHandler(Routes.layer.pipe(Layer.provide(HttpServer.layerServices)))
