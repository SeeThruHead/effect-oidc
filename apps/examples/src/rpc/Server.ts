import { Logout } from "@effect-oidc/provider/logout/Logout"
import * as EndpointRpcs from "@effect-oidc/provider/rpc/EndpointRpcs"
import * as SessionRpcs from "@effect-oidc/provider/rpc/SessionRpcs"
import { Layer } from "effect"
import { RpcSerialization, RpcServer } from "effect/rpc"
import * as Provider from "../Provider.ts"

class AdminRpcs extends EndpointRpcs.EndpointRpcs.merge(SessionRpcs.SessionRpcs) {}

export const layer = RpcServer.layerHttp({
  group: AdminRpcs,
  path: "/admin/rpc",
  protocol: "http",
}).pipe(
  Layer.provide([EndpointRpcs.layer, SessionRpcs.layer.pipe(Layer.provide(Logout.layer))]),
  Layer.provide(RpcSerialization.layerNdjson),
  Layer.provide(Provider.layer),
)
