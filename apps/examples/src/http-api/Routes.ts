import * as OidcApi from "@effect-oidc/provider/http-api/OidcApi"
import { Layer } from "effect"
import { HttpServer } from "effect/http"
import { HttpApiBuilder, HttpApiScalar } from "effect/http-api"
import * as Provider from "../Provider.ts"

const Api = HttpApiBuilder.layer(OidcApi.OidcApi, { openapiPath: "/openapi.json" }).pipe(
  Layer.provide(OidcApi.layer),
)

const Docs = HttpApiScalar.layer(OidcApi.OidcApi, { path: "/docs" })

export const layer = Layer.mergeAll(Api, Docs, Provider.layerPages).pipe(
  Layer.provide([Provider.layer, Provider.layerOptions, HttpServer.layerServices]),
)
