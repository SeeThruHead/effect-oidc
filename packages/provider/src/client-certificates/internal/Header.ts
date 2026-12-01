import { Option, Result } from "effect"
import { Base64 } from "effect/encoding"

const MARKERS = /-----(?:BEGIN|END) CERTIFICATE-----/g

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
