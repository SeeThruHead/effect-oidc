import { Effect, Layer } from "effect"
import { HttpRouter, HttpServerResponse } from "effect/http"
import type { Picture } from "../app/BrandingSettings.ts"
import { Settings } from "../app/Settings.ts"

const headers = {
  "cache-control": "public, max-age=3600",
  "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
  "x-content-type-options": "nosniff",
}

const answerWith = ({ bytes, type }: Picture) =>
  HttpServerResponse.uint8Array(bytes, { contentType: type, headers })

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const router = yield* HttpRouter.HttpRouter
    const { branding } = yield* Settings

    yield* Effect.forEach(
      branding.pictures,
      (picture) => router.add("GET", picture.path, answerWith(picture)),
      { discard: true },
    )
  }),
)
