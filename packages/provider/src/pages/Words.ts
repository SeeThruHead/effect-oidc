import { Array, Option, Record, Schema } from "effect"
import { escape } from "../http/Html.ts"

const Said = Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(300))

export const Words = Schema.Struct({
  signIn: Said,
  toContinueTo: Said,
  signInAgain: Said,
  stillYou: Said,
  username: Said,
  password: Said,
  continueAs: Said,
  cancel: Said,
  privacy: Said,
  terms: Said,
  allowTitle: Said,
  allowAsks: Said,
  alsoAsks: Said,
  allow: Said,
  deny: Said,
  allowAccess: Said,
  connectDevice: Said,
  deviceHelp: Said,
  code: Said,
  next: Said,
  deviceAllowed: Said,
  deviceAllowedText: Said,
  deviceDenied: Said,
  deviceDeniedText: Said,
  tooLate: Said,
  deviceTooLateText: Said,
  approvalAllowed: Said,
  approvalAllowedText: Said,
  approvalDenied: Said,
  approvalDeniedText: Said,
  approvalTooLateText: Said,
  signOut: Said,
  signOutAsk: Said,
  signOutHelp: Said,
  signingOut: Said,
  signedOutTitle: Said,
  signedOut: Said,
  closePage: Said,
  goOn: Said,
  somethingWrong: Said,
})
export type Words = typeof Words.Type

export const SomeWords = Schema.Struct(
  Record.map(Words.fields, (field) => Schema.optionalKey(field)),
)
export type SomeWords = typeof SomeWords.Type

export const english: Words = {
  signIn: "Sign in",
  toContinueTo: "to continue to {app}",
  signInAgain: "Please sign in again",
  stillYou: "You are signed in as {account}. {app} asks you to confirm it is still you.",
  username: "Username",
  password: "Password",
  continueAs: "Continue as {account}",
  cancel: "Cancel",
  privacy: "Privacy policy",
  terms: "Terms of service",
  allowTitle: "Allow {app}?",
  allowAsks: "It asks to use this from {account}.",
  alsoAsks: "It also asks for this:",
  allow: "Allow",
  deny: "Deny",
  allowAccess: "Allow access",
  connectDevice: "Connect a device",
  deviceHelp: "Enter the code your device shows. Only go on if you are holding that device.",
  code: "Code",
  next: "Continue",
  deviceAllowed: "Your device is connected",
  deviceAllowedText: "You can go back to it.",
  deviceDenied: "Your device was not connected",
  deviceDeniedText: "You can close this page.",
  tooLate: "That took too long",
  deviceTooLateText: "Start again on your device.",
  approvalAllowed: "You allowed it",
  approvalAllowedText: "You can go back to the app.",
  approvalDenied: "You did not allow it",
  approvalDeniedText: "You can close this page.",
  approvalTooLateText: "Start again in the app.",
  signOut: "Sign out",
  signOutAsk: "Sign out?",
  signOutHelp: "This also signs you out of your other apps.",
  signingOut: "Signing out",
  signedOutTitle: "Signed out",
  signedOut: "You are signed out",
  closePage: "You can close this page.",
  goOn: "Go on",
  somethingWrong: "Something went wrong",
}

export const Language = Schema.String.check(
  Schema.isPattern(/^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/),
).pipe(Schema.brand("Language"))
export type Language = typeof Language.Type

export type Speech = { readonly lang: string; readonly words: Words }

const baseOf = (tag: string): string => tag.replace(/-.*$/, "")

export const chosen = (
  languages: Readonly<Record<string, SomeWords>>,
  base: Speech,
  asked: ReadonlyArray<string>,
): Speech => {
  const known = Object.keys(languages)
  const match = Array.findFirst(asked, (tag) => known.includes(tag) || known.includes(baseOf(tag)))

  return Option.match(match, {
    onNone: () => base,
    onSome: (tag) => {
      const lang = known.includes(tag) ? tag : baseOf(tag)

      return { lang, words: { ...base.words, ...languages[lang] } }
    },
  })
}

export const fill = (text: string, values: Readonly<Record<string, string>>): string =>
  Object.entries(values).reduce((said, [name, value]) => said.replaceAll(`{${name}}`, value), text)

export const say = (text: string, values: Readonly<Record<string, string>> = {}): string =>
  escape(fill(text, values))
