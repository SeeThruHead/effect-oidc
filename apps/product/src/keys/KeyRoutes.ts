import { escape } from "@effect-oidc/provider/http/Html"
import * as Problems from "@effect-oidc/provider/pages/Problems"
import { Array, DateTime, Effect, Layer, Schema } from "effect"
import { HttpRouter, HttpServerResponse } from "effect/http"
import { Jwk } from "effect/jose"
import { makeAdminGuard } from "../admin/AdminGuard.ts"
import * as Layout from "../pages/Layout.ts"
import { SigningKeys, type KeyState, type KeyView } from "./SigningKeys.ts"

const PATH = "/admin/keys"

const rotatePath = HttpRouter.schemaPathParams(
  Schema.Struct({ algorithm: Jwk.AsymmetricAlgorithm }),
)

const stateTexts: { readonly [S in KeyState]: string } = {
  next: "announced, will sign next",
  signing: "signs now",
  retired: "only checks older tokens",
}

const keyRow = ({ activeFrom, algorithm, kid, state }: KeyView): ReadonlyArray<string> => [
  algorithm,
  stateTexts[state],
  DateTime.formatIso(activeFrom),
  `<code>${escape(kid)}</code>`,
]

const rotateAction = (algorithm: string): string =>
  Layout.action(`${PATH}/${algorithm}/rotate`, `Rotate ${algorithm}`)

export const keysPage = (frame: Layout.Frame, keys: ReadonlyArray<KeyView>): string =>
  Layout.layout(
    frame,
    "Signing keys",
    Layout.section(
      "Keys",
      Layout.table(["Algorithm", "State", "From (UTC)", "Key id"], keys.map(keyRow), "None yet."),
    ) +
      Layout.section(
        "Rotate early",
        `<p>Keys rotate by themselves every 90 days. A new key is announced for a day before it signs, so apps that keep a copy of the keys have time to notice.</p><div class="actions">${Array.dedupe(
          keys.map(({ algorithm }) => algorithm),
        )
          .map(rotateAction)
          .join("")}</div>`,
      ),
  )

export const layer = Layer.effectDiscard(
  Effect.gen(function* () {
    const guard = yield* makeAdminGuard
    const keys = yield* SigningKeys
    const frame = guard.frame(PATH)

    const rotate = Effect.gen(function* () {
      const by = yield* guard.by
      const { algorithm } = yield* rotatePath
      yield* keys.rotate(by, algorithm)

      return HttpServerResponse.redirect(PATH, { status: 303 })
    })

    yield* guard.view(
      PATH,
      Effect.map(keys.list, (all) => Problems.html(keysPage(frame, all), 200)),
    )
    yield* guard.change("/admin/keys/:algorithm/rotate", rotate)
  }),
)
