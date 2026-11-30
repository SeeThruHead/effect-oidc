import { Schema, Array, Option } from "effect"
import * as Ber from "@effect-oidc/ber/Ber"

const tags = {
  and: 0xa0,
  or: 0xa1,
  not: 0xa2,
  equal: 0xa3,
  substrings: 0xa4,
  atLeast: 0xa5,
  atMost: 0xa6,
  present: 0x87,
} as const

const parts = { initial: 0x80, any: 0x81, final: 0x82 } as const

type Filter = Uint8Array

type Read = { readonly filter: Filter; readonly rest: string }

type Comparison = (attribute: string, value: string) => Option.Option<Filter>

const ESCAPED = /\\([0-9a-fA-F]{2})/g

const ITEM = /^([A-Za-z0-9.;-]+)(=|>=|<=)([^()]*)$/

const DEEPEST = 20

const utf8 = (value: string): Uint8Array => new TextEncoder().encode(value)

const bytesOf = (value: string): Option.Option<Uint8Array> => {
  if (value.replaceAll(ESCAPED, "").includes("\\")) return Option.none()
  const pieces = value.split(ESCAPED)

  return Option.some(
    Ber.join(
      pieces.map((piece, index) =>
        index % 2 === 0 ? utf8(piece) : Uint8Array.from([Number.parseInt(piece, 16)]),
      ),
    ),
  )
}

const compare =
  (tag: number): Comparison =>
  (attribute, value) =>
    Option.map(bytesOf(value), (bytes) => Ber.element(tag, Ber.text(attribute), Ber.octets(bytes)))

const partTag = (index: number, count: number): number => {
  if (index === 0) return parts.initial

  return index === count - 1 ? parts.final : parts.any
}

const substrings: Comparison = (attribute, value) => {
  const pieces = value.split("*")
  const encoded = pieces.map((piece, index) =>
    Option.map(bytesOf(piece), (bytes) =>
      bytes.length === 0 ? new Uint8Array() : Ber.octets(bytes, partTag(index, pieces.length)),
    ),
  )

  return Option.map(Option.all(encoded), (all) =>
    Ber.element(tags.substrings, Ber.text(attribute), Ber.sequence(...all)),
  )
}

const equal: Comparison = (attribute, value) => {
  if (value === "*") return Option.some(Ber.text(attribute, tags.present))

  return value.includes("*") ? substrings(attribute, value) : compare(tags.equal)(attribute, value)
}

const comparisons: Readonly<Record<string, Comparison>> = {
  "=": equal,
  ">=": compare(tags.atLeast),
  "<=": compare(tags.atMost),
}

const item = (text: string): Option.Option<Filter> => {
  const [, attribute = "", operator = "", value = ""] = ITEM.exec(text) ?? []

  return Option.flatMap(Option.fromUndefinedOr(comparisons[operator]), (encode) =>
    encode(attribute, value),
  )
}

const combined: Readonly<Record<string, number>> = { "&": tags.and, "|": tags.or }

const list = (
  text: string,
  depth: number,
  read: ReadonlyArray<Filter> = [],
): Option.Option<{ readonly filters: ReadonlyArray<Filter>; readonly rest: string }> => {
  if (!text.startsWith("(")) return Option.some({ filters: read, rest: text })

  return Option.flatMap(filterAt(text, depth), ({ filter, rest }) =>
    list(rest, depth, [...read, filter]),
  )
}

const closed = (filter: Filter, rest: string): Option.Option<Read> =>
  rest.startsWith(")") ? Option.some({ filter, rest: rest.slice(1) }) : Option.none()

const itemAt = (text: string): Option.Option<Read> => {
  const end = text.indexOf(")")

  return Option.flatMap(item(text.slice(0, Math.max(end, 0))), (filter) =>
    closed(filter, text.slice(end)),
  )
}

const combinedAt = (tag: number, text: string, depth: number): Option.Option<Read> =>
  Option.flatMap(list(text, depth), ({ filters, rest }) =>
    Array.isReadonlyArrayNonEmpty(filters)
      ? closed(Ber.element(tag, ...filters), rest)
      : Option.none(),
  )

const filterAt = (text: string, depth: number): Option.Option<Read> => {
  if (!text.startsWith("(") || depth > DEEPEST) return Option.none()
  const inner = text.slice(1)
  const tag = combined[inner.charAt(0)]
  if (tag !== undefined) return combinedAt(tag, inner.slice(1), depth + 1)
  if (!inner.startsWith("!")) return itemAt(inner)

  return Option.flatMap(filterAt(inner.slice(1), depth + 1), ({ filter, rest }) =>
    closed(Ber.element(tags.not, filter), rest),
  )
}

export const encode = (text: string): Option.Option<Filter> =>
  Option.flatMap(filterAt(text, 0), ({ filter, rest }) =>
    rest === "" ? Option.some(filter) : Option.none(),
  )

const isFilter = (text: string): boolean => Option.isSome(encode(text))

export const FilterText = Schema.String.check(
  Schema.makeFilter(isFilter, { expected: "an LDAP filter, such as (objectClass=person)" }),
).pipe(Schema.brand("FilterText"))
export type FilterText = typeof FilterText.Type
