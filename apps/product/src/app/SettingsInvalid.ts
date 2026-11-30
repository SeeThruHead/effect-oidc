import { Schema } from "effect"

export class SettingsInvalid extends Schema.TaggedError<
  SettingsInvalid,
  { readonly brand: unique symbol }
>()("SettingsInvalid", { setting: Schema.String, cause: Schema.Defect() }) {
  override get message() {
    return `${this.setting} cannot be used: ${String(this.cause)}`
  }
}
