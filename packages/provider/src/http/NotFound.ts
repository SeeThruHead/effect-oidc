import { HttpRouter, HttpServerResponse } from "effect/http"

export const layer = HttpRouter.use((router) =>
  router.add("*", "/*", HttpServerResponse.empty({ status: 404 }), { redactedParams: ["*"] }),
)
