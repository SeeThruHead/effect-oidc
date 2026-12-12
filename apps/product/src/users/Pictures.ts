import { AccountId } from "@effect-oidc/provider/identifier/Ids"
import { Secrets } from "@effect-oidc/provider/storage/Secrets"
import * as Table from "@effect-oidc/provider/storage/Table"
import { Array, Context, Effect, Layer, Option, Result, Schema } from "effect"
import { Base64, Hex } from "effect/encoding"
import { Refused } from "../api/Contract.ts"
import { Settings } from "../app/Settings.ts"

const MOST_TEXT = 140_000

export const PictureId = Schema.String.check(Schema.isUUID(7)).pipe(Schema.brand("PictureId"))
export type PictureId = typeof PictureId.Type

const PictureType = Schema.Literals(["image/jpeg", "image/png", "image/webp"])
type PictureType = typeof PictureType.Type

const Stored = Schema.Struct({
  id: PictureId,
  account: AccountId,
  type: PictureType,
  base64: Schema.String,
})

export type Picture = { readonly type: PictureType; readonly bytes: Uint8Array }

export class PicturesUnavailable extends Schema.TaggedError<
  PicturesUnavailable,
  { readonly brand: unique symbol }
>()("PicturesUnavailable", { cause: Schema.Defect() }) {}

const unavailable = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.mapError(effect, (cause) => new PicturesUnavailable({ cause }))

const opening = (bytes: Uint8Array): string => Hex.encode(bytes.slice(0, 12))

const signatures: ReadonlyArray<readonly [PictureType, RegExp]> = [
  ["image/png", /^89504e470d0a1a0a/],
  ["image/jpeg", /^ffd8ff/],
  ["image/webp", /^52494646.{8}57454250/],
]

export const pictureFrom = (base64: string): Option.Option<Picture> => {
  if (base64.length > MOST_TEXT) return Option.none()

  return Option.gen(function* () {
    const bytes = yield* Result.getSuccess(Base64.decode(base64))
    const [type] = yield* Array.findFirst(signatures, ([, start]) => start.test(opening(bytes)))

    return { type, bytes }
  })
}

const idTag = (id: PictureId): string => `id:${id}`

export class Pictures extends Context.Service<
  Pictures,
  {
    readonly set: (
      account: AccountId,
      base64: string,
    ) => Effect.Effect<void, PicturesUnavailable | Refused>
    readonly remove: (account: AccountId) => Effect.Effect<void, PicturesUnavailable>
    readonly addressFor: (
      account: AccountId,
    ) => Effect.Effect<Option.Option<string>, PicturesUnavailable>
    readonly find: (id: PictureId) => Effect.Effect<Option.Option<Picture>, PicturesUnavailable>
  }
>()("@effect-oidc/product/Pictures") {
  static readonly layer = Layer.effect(
    Pictures,
    Effect.gen(function* () {
      const { issuer } = yield* Settings
      const secrets = yield* Secrets
      const table = yield* Table.make("pictures", Stored)

      const set = Effect.fn("Pictures.set")(function* (account: AccountId, base64: string) {
        const picture = pictureFrom(base64)
        if (Option.isNone(picture))
          return yield* new Refused({ reason: "send a JPEG, PNG or WebP picture of up to 100 KB" })

        const id = yield* secrets.mintId((text) => PictureId.make(text))
        const { type } = picture.value
        yield* unavailable(table.put(account, { id, account, type, base64 }, { tags: [idTag(id)] }))
      })

      return Pictures.of({
        set,
        remove: (account) => unavailable(Effect.asVoid(table.remove(account))),
        addressFor: (account) =>
          table
            .find(account)
            .pipe(Effect.map(Option.map(({ id }) => `${issuer}/pictures/${id}`)), unavailable),
        find: (id) =>
          table.tagged(idTag(id)).pipe(
            Effect.map((found) =>
              Option.flatMap(Array.head(found), ({ base64 }) => pictureFrom(base64)),
            ),
            unavailable,
          ),
      })
    }),
  )
}
