import * as HttpEndpoints from "@effect-oidc/provider/http/HttpEndpoints"
import { Layer } from "effect"
import * as Provider from "../Provider.ts"

export const layer = Layer.mergeAll(HttpEndpoints.layer, Provider.layerPages).pipe(
  Layer.provide([Provider.layer, Provider.layerOptions]),
)
