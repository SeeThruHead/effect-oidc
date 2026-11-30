import type { Method } from "@effect-oidc/core/Endpoint"
import { HttpServerResponse } from "effect/http"

type Response = HttpServerResponse.HttpServerResponse

export const open = (response: Response): Response =>
  HttpServerResponse.setHeaders(response, {
    "access-control-allow-origin": "*",
    "access-control-expose-headers": "www-authenticate, dpop-nonce",
  })

export const preflight = (methods: ReadonlyArray<Method>): Response =>
  HttpServerResponse.empty({
    status: 204,
    headers: {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": methods.join(", "),
      "access-control-allow-headers": "authorization, content-type, dpop",
      "access-control-max-age": "86400",
    },
  })
