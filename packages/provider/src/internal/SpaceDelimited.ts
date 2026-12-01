import { Array, Schema, SchemaGetter } from "effect"

export const words = (text: string): ReadonlyArray<string> =>
  Array.dedupe(text.split(" ").filter((word) => word !== ""))

const joined = (items: ReadonlyArray<string>): string => items.join(" ")

export const spaceDelimited = <S extends Schema.ConstraintCodec<unknown, string>>(item: S) =>
  Schema.String.pipe(
    Schema.decodeTo(Schema.Array(item), {
      decode: SchemaGetter.transform(words),
      encode: SchemaGetter.transform(joined),
    }),
  )
