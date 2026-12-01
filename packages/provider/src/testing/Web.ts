import { Context, Effect, Layer } from "effect"
import {
  HttpRouter,
  HttpServerRequest,
  HttpServerRespondable,
  HttpServerResponse,
} from "effect/http"
import { issuer } from "./Samples.ts"

export type Seen = {
  readonly status: number
  readonly headers: Headers
  readonly cookies: ReadonlyArray<string>
  readonly body: string
}

export class Web extends Context.Service<
  Web,
  { readonly send: (path: string, init?: RequestInit) => Effect.Effect<Seen> }
>()("@effect-oidc/provider/testing/Web") {
  static readonly serving = <E>(routes: Layer.Layer<never, E, HttpRouter.HttpRouter>) =>
    Layer.effect(
      Web,
      Effect.gen(function* () {
        const app = yield* HttpRouter.toHttpEffect(routes)

        const send = Effect.fnUntraced(function* (path: string, init: RequestInit = {}) {
          const request = HttpServerRequest.fromWeb(new Request(new URL(path, issuer), init))
          const response = yield* app.pipe(
            Effect.provideService(HttpServerRequest.HttpServerRequest, request),
            Effect.scoped,
            Effect.catch((error) =>
              HttpServerRespondable.toResponseOrElse(
                error,
                HttpServerResponse.empty({ status: 500 }),
              ),
            ),
          )
          const web = HttpServerResponse.toWeb(response)
          const body = yield* Effect.promise(() => web.text())

          return {
            status: web.status,
            headers: web.headers,
            cookies: web.headers.getSetCookie(),
            body,
          }
        })

        return Web.of({ send })
      }),
    )
}

export const send = (path: string, init: RequestInit = {}) =>
  Effect.flatMap(Web, (web) => web.send(path, init))

export const post = (
  path: string,
  fields: ReadonlyArray<readonly [string, string]> = [],
  headers: Readonly<Record<string, string>> = {},
) =>
  send(path, {
    method: "POST",
    headers,
    body: new URLSearchParams(fields.map(([name, value]) => [name, value])),
  })
