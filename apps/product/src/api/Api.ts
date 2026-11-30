import { Layer } from "effect"
import { RpcSerialization, RpcServer } from "effect/rpc"
import * as AccountHandlers from "./AccountHandlers.ts"
import * as AdminHandlers from "./AdminHandlers.ts"
import { AccountRpcs, AdminRpcs } from "./Contract.ts"
import * as Guards from "./Guards.ts"

export class ProductRpcs extends AccountRpcs.merge(AdminRpcs) {}

export const layer = RpcServer.layerHttp({
  group: ProductRpcs,
  path: "/api/rpc",
  protocol: "http",
}).pipe(
  Layer.provide([AccountHandlers.layer, AdminHandlers.layer]),
  Layer.provide([Guards.layerSignedIn, Guards.layerAdmins]),
  Layer.provide(RpcSerialization.layerNdjson),
)
