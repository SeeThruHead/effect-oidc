import * as Ber from "@effect-oidc/ber/Ber"
import { Effect, Option, Result, Schema } from "effect"
import { Digest } from "effect/crypto"
import { Base64, Base64Url, Hex } from "effect/encoding"

const VERSION = 0xa0

const EXTENSIONS = 0xa3

const ALTERNATIVE_NAMES = "551d11"

const SUBJECT = 4

const MARKERS = /-----(?:BEGIN|END) CERTIFICATE-----/g

const attributes: Readonly<Record<string, string>> = {
  "550403": "CN",
  "550406": "C",
  "550407": "L",
  "550408": "ST",
  "550409": "STREET",
  "55040a": "O",
  "55040b": "OU",
  "0992268993f22c640119": "DC",
  "0992268993f22c640101": "UID",
}

const kinds: Readonly<Record<number, "dns" | "email" | "ip" | "uri">> = {
  0x81: "email",
  0x82: "dns",
  0x86: "uri",
  0x87: "ip",
}

export class CertificateInvalid extends Schema.TaggedError<
  CertificateInvalid,
  { readonly brand: unique symbol }
>()("CertificateInvalid", { cause: Schema.Defect() }) {}

export type AlternativeName = {
  readonly kind: "dns" | "email" | "ip" | "uri"
  readonly value: string
}

export type Certificate = {
  readonly der: string
  readonly thumbprint: string
  readonly subject: string
  readonly alternativeNames: ReadonlyArray<AlternativeName>
}

const unescaped = (text: string): Option.Option<string> =>
  text.includes("%") ? Option.liftThrowable(decodeURIComponent)(text) : Option.some(text)

const firstIn = (text: string): string => text.replace(/,.*$/s, "")

const bareBase64 = (text: string): string =>
  text.replaceAll(MARKERS, "").replaceAll(/\s+/g, "").replaceAll(/^:|:$/g, "")

export const bytesIn = (header: string): Option.Option<Uint8Array> =>
  unescaped(firstIn(header)).pipe(
    Option.map(bareBase64),
    Option.filter((text) => text !== ""),
    Option.flatMap((text) => Result.getSuccess(Base64.decode(text))),
  )

const special = /[,+"\\<>;=]/g

const quoted = (value: string): string =>
  value
    .replaceAll(special, (character) => `\\${character}`)
    .replace(/^[ #]/, (character) => `\\${character}`)
    .replace(/ $/, "\\ ")

export const spaceless = (name: string): string => name.replaceAll(/(?<!\\)\s*([,+=])\s*/g, "$1")

const canonicalAddress = (address: string): string => {
  const url = `http://[${address}]`

  return URL.canParse(url) ? new URL(url).hostname : address
}

const groupsOf = (content: Uint8Array): string =>
  Hex.encode(content).replaceAll(/.{4}(?=.)/g, "$&:")

const addressIn = (content: Uint8Array): string =>
  content.length === 4 ? content.join(".") : canonicalAddress(groupsOf(content))

export const sameAddress = (one: string, other: string): boolean =>
  canonicalAddress(one) === canonicalAddress(other)

const attributeIn = Effect.fnUntraced(function* (content: Uint8Array) {
  const [type, value] = yield* Ber.readAll(content)
  const oid = Hex.encode(Ber.contentOf(type))

  return `${attributes[oid] ?? oid}=${quoted(Ber.textIn(Ber.contentOf(value)))}`
})

const relativeNameIn = Effect.fnUntraced(function* (content: Uint8Array) {
  const pairs = yield* Ber.readAll(content)
  const parts = yield* Effect.forEach(pairs, (pair) => attributeIn(pair.content))

  return parts.join("+")
})

const nameIn = Effect.fnUntraced(function* (content: Uint8Array) {
  const sets = yield* Ber.readAll(content)
  const names = yield* Effect.forEach(sets, (set) => relativeNameIn(set.content))

  return names.toReversed().join(",")
})

const alternativeNameIn = ({ content, tag }: Ber.Element): ReadonlyArray<AlternativeName> => {
  const kind = kinds[tag]
  if (kind === undefined) return []

  return [{ kind, value: kind === "ip" ? addressIn(content) : Ber.textIn(content) }]
}

const alternativeNamesIn = Effect.fnUntraced(function* (value: Uint8Array) {
  const [names] = yield* Ber.readAll(value)
  const all = yield* Ber.readAll(Ber.contentOf(names))

  return all.flatMap(alternativeNameIn)
})

const extensionIn = Effect.fnUntraced(function* (content: Uint8Array) {
  const parts = yield* Ber.readAll(content)
  const oid = Hex.encode(Ber.contentOf(parts[0]))

  return oid === ALTERNATIVE_NAMES ? yield* alternativeNamesIn(Ber.contentOf(parts.at(-1))) : []
})

const extensionsIn = Effect.fnUntraced(function* (content: Uint8Array) {
  const [list] = yield* Ber.readAll(content)
  const all = yield* Ber.readAll(Ber.contentOf(list))
  const names = yield* Effect.forEach(all, (extension) => extensionIn(extension.content))

  return names.flat()
})

const sequenceIn = (found: Ber.Element | undefined) =>
  Effect.flatMap(Ber.expect(found, Ber.tags.sequence), (content) => Ber.readAll(content))

const fieldsOf = Effect.fnUntraced(function* (der: Uint8Array) {
  const [certificate] = yield* Ber.readAll(der)
  const [signed] = yield* sequenceIn(certificate)
  const fields = yield* sequenceIn(signed)

  return fields[0]?.tag === VERSION ? fields.slice(1) : fields
})

export const read = Effect.fn("Certificate.read")(
  function* (der: Uint8Array) {
    const digest = yield* Digest.Digest
    const fields = yield* fieldsOf(der)
    const subject = yield* Ber.expect(fields[SUBJECT], Ber.tags.sequence)
    const extensions = fields.find(({ tag }) => tag === EXTENSIONS)
    const hash = yield* digest.digest(Digest.sha256, der)
    const certificate: Certificate = {
      der: Base64.encode(der),
      thumbprint: Base64Url.encode(hash),
      subject: yield* nameIn(subject),
      alternativeNames: yield* extensionsIn(Ber.contentOf(extensions)),
    }

    return certificate
  },
  Effect.mapError((cause) => new CertificateInvalid({ cause })),
)
