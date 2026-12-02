import { Option, Schema } from "effect"
import { Email, type User } from "./User.ts"

export const VerifiedEmail = Email.pipe(Schema.brand("VerifiedEmail"))
export type VerifiedEmail = typeof VerifiedEmail.Type

export const of = ({ email, emailVerified }: Pick<User, "email" | "emailVerified">) =>
  Option.map(
    Option.filter(Option.fromUndefinedOr(email), () => emailVerified),
    (address) => VerifiedEmail.make(address),
  )
