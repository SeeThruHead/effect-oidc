import { formOf } from "@effect-oidc/provider/http/HttpEndpoints"
import { Pages } from "@effect-oidc/provider/pages/Pages"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { Effect, Layer, Option, Schema } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http"
import { valueOf } from "../admin/Forms.ts"
import { PictureId, Pictures, type Picture } from "../users/Pictures.ts"
import * as PictureScript from "./PictureScript.ts"
import { Visitors } from "./Visitors.ts"

const decodePath = Schema.decodeUnknownOption(Schema.Struct({ id: PictureId }))

const back = HttpServerResponse.redirect("/account", { status: 303 })

const missing = HttpServerResponse.empty({ status: 404 })

const headers = {
  "cache-control": "public, max-age=86400, immutable",
  "content-security-policy": "default-src 'none'; sandbox",
  "cross-origin-resource-policy": "cross-origin",
  "x-content-type-options": "nosniff",
}

const answerWith = ({ bytes, type }: Picture) =>
  HttpServerResponse.uint8Array(bytes, { contentType: type, headers })

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const pages = yield* Pages
    const pictures = yield* Pictures
    const visitors = yield* Visitors
    const route = Problems.shown(pages)

    const me = Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      yield* visitors.fromOurPages
      const { user } = yield* visitors.signedIn(request)

      return { request, user }
    })

    const show = Effect.gen(function* () {
      const parameters = yield* HttpRouter.params
      const path = decodePath(parameters)
      const found = yield* Effect.transposeOption(Option.map(path, ({ id }) => pictures.find(id)))

      return Option.match(Option.flatten(found), {
        onNone: () => missing,
        onSome: answerWith,
      })
    })

    const set = Effect.gen(function* () {
      const { request, user } = yield* me
      const fields = yield* formOf(request)
      yield* pictures.set(user.id, valueOf(fields, "picture"))

      return back
    })

    const remove = Effect.gen(function* () {
      const { user } = yield* me
      yield* pictures.remove(user.id)

      return back
    })

    yield* router.add("GET", "/pictures/:id", route(show))
    yield* router.add("POST", "/account/picture", route(set))
    yield* router.add("POST", "/account/picture/remove", route(remove))
    yield* router.add(
      "GET",
      PictureScript.PATH,
      HttpServerResponse.text(PictureScript.script, {
        contentType: "text/javascript; charset=utf-8",
        headers: { "cache-control": "public, max-age=3600", "x-content-type-options": "nosniff" },
      }),
    )
  }),
)
