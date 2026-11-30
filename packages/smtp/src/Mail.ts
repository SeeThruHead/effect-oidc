import { Schema } from "effect"
import { Base64 } from "effect/encoding"

export const MailAddress = Schema.String.check(
  Schema.isPattern(/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$/),
  Schema.isMaxLength(254),
).pipe(Schema.brand("MailAddress"))
export type MailAddress = typeof MailAddress.Type

export const HeaderText = Schema.String.check(
  Schema.isPattern(/^\P{Cc}*$/u),
  Schema.isMaxLength(200),
).pipe(Schema.brand("HeaderText"))
export type HeaderText = typeof HeaderText.Type

export const Mail = Schema.Struct({
  from: Schema.Struct({ name: HeaderText, address: MailAddress }),
  to: MailAddress,
  subject: HeaderText,
  text: Schema.String,
})
export type Mail = typeof Mail.Type

const BYTES_PER_WORD = 45

const LINE = /.{1,76}/g

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text)

const startsOf = (text: string): ReadonlyArray<string> =>
  Array.from(text).reduce<ReadonlyArray<string>>((words, character) => {
    const last = words.at(-1) ?? ""
    const joined = last + character

    return utf8(joined).length > BYTES_PER_WORD
      ? [...words, character]
      : [...words.slice(0, -1), joined]
  }, [])

const encodedWord = (word: string): string => `=?utf-8?B?${Base64.encode(utf8(word))}?=`

const headerText = (text: HeaderText): string => startsOf(text).map(encodedWord).join("\r\n ")

const wrapped = (text: string): string => (text.match(LINE) ?? []).join("\r\n")

export const render = (
  mail: Mail,
  stamp: { readonly id: string; readonly date: string },
): string => {
  const host = mail.from.address.slice(mail.from.address.indexOf("@") + 1)

  return [
    `Date: ${stamp.date}`,
    `Message-ID: <${stamp.id}@${host}>`,
    `From: ${headerText(mail.from.name)} <${mail.from.address}>`,
    `To: <${mail.to}>`,
    `Subject: ${headerText(mail.subject)}`,
    "Auto-Submitted: auto-generated",
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: base64",
    "",
    wrapped(Base64.encode(utf8(mail.text))),
    "",
  ].join("\r\n")
}
