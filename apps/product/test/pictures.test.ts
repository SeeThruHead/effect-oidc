import { AccountProvider } from "@effect-oidc/provider/account/AccountProvider"
import { assert, describe, it, layer } from "@effect/vitest"
import { Effect, Option } from "effect"
import { Base64 } from "effect/encoding"
import { Administration } from "../src/admin/Administration.ts"
import { PictureId, Pictures, pictureFrom } from "../src/users/Pictures.ts"
import * as Product from "./Product.ts"

const encoded = (text: string): string =>
  Base64.encode(Uint8Array.from(text, (character) => character.codePointAt(0) ?? 0))

const webp = encoded("RIFF\u0001\n\u0000\u0000WEBPVP8 ")

const png = encoded("\u0089PNG\r\n\u001a\nrest")

describe("a picture", () => {
  it.each([
    ["WebP", webp, "image/webp"],
    ["PNG", png, "image/png"],
    ["JPEG", encoded("ÿØÿà"), "image/jpeg"],
    ["SVG", encoded("<svg onload=alert(1)>"), undefined],
    ["HTML after a newline", encoded("x\nRIFF1234WEBP"), undefined],
    ["nothing", "", undefined],
    ["not base64", "%%%%", undefined],
    ["too much", webp.padEnd(140_004, "A"), undefined],
  ])("that is %s is known by how it starts", (_, text, type) => {
    const found = pictureFrom(text)

    assert.strictEqual(Option.getOrUndefined(found)?.type, type)
  })
})

const idIn = (address: Option.Option<string>): PictureId =>
  PictureId.make(new URL(Option.getOrThrow(address)).pathname.split("/").at(-1) ?? "")

layer(Product.layer)("a person's picture", (test) => {
  test.effect("is in their claims, at an address that changes with it", () =>
    Effect.gen(function* () {
      const accounts = yield* AccountProvider
      const admin = yield* Administration
      const pictures = yield* Pictures
      const { user } = yield* Product.person("pictured")
      const before = Option.getOrThrow(yield* accounts.find(user.id))
      yield* pictures.set(user.id, webp)
      const first = yield* pictures.addressFor(user.id)
      const account = Option.getOrThrow(yield* accounts.find(user.id))
      const preview = yield* admin.previewClaims(user.id)
      yield* pictures.set(user.id, png)
      const second = yield* pictures.addressFor(user.id)
      const old = yield* pictures.find(idIn(first))
      const shown = yield* pictures.find(idIn(second))

      assert.notProperty(before.claims, "picture")
      assert.strictEqual(account.claims["picture"], Option.getOrThrow(first))
      assert.strictEqual(preview["picture"], Option.getOrThrow(first))
      assert.notDeepEqual(first, second)
      assert.isTrue(Option.isNone(old))
      assert.strictEqual(Option.getOrThrow(shown).type, "image/png")
    }),
  )

  test.effect("goes when it is removed, or the person is", () =>
    Effect.gen(function* () {
      const admin = yield* Administration
      const pictures = yield* Pictures
      const { user } = yield* Product.person("fleeting")
      yield* pictures.set(user.id, webp)
      yield* pictures.remove(user.id)
      const removed = yield* pictures.addressFor(user.id)
      yield* pictures.set(user.id, webp)
      const address = yield* pictures.addressFor(user.id)
      yield* admin.removePerson(user.id, user.id)
      const gone = yield* pictures.find(idIn(address))

      assert.isTrue(Option.isNone(removed))
      assert.isTrue(Option.isNone(gone))
    }),
  )

  test.effect("is refused when it is none", () =>
    Effect.gen(function* () {
      const pictures = yield* Pictures
      const { user } = yield* Product.person("trickster")
      const refused = yield* Effect.flip(pictures.set(user.id, encoded("<html>")))

      assert.strictEqual(refused._tag, "Refused")
    }),
  )
})
