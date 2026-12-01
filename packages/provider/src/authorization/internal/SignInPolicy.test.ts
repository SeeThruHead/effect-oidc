import { assert, describe, it } from "@effect/vitest"
import { Schema } from "effect"
import { decide } from "../../rule/Rule.ts"
import { signIn } from "./SignInPolicy.ts"

describe("sign-in policy", () => {
  it.prop(
    "prompt=none never asks, and nobody proceeds without a session and consent",
    [
      Schema.Struct({
        signedIn: Schema.Boolean,
        tooOld: Schema.Boolean,
        otherSubject: Schema.Boolean,
        promptNone: Schema.Boolean,
        promptLogin: Schema.Boolean,
        promptSelect: Schema.Boolean,
        promptConsent: Schema.Boolean,
        loginDone: Schema.Boolean,
        selectDone: Schema.Boolean,
        consentDone: Schema.Boolean,
        consentCovers: Schema.Boolean,
      }),
    ],
    ([facts]) => {
      const { outcome } = decide(signIn, facts)

      if (facts.promptNone && !facts.promptSelect) assert.notInclude(outcome, "Ask")
      if (outcome !== "Proceed") return
      assert.isTrue(facts.signedIn && facts.consentCovers && !facts.otherSubject)
      assert.isTrue(facts.loginDone || !(facts.promptLogin || facts.tooOld))
    },
  )
})
