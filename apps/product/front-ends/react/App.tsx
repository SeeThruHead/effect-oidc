import type { Step } from "@effect-oidc/provider/steps/Step"
import { useEffect, useReducer, type FormEvent, type ReactNode } from "react"

type Shown = typeof Step.Encoded

type Given =
  | {
      readonly _tag: "Password"
      readonly username: string
      readonly password: string
      readonly code?: string
    }
  | { readonly _tag: "Code"; readonly code: string }
  | { readonly _tag: "EmailLink"; readonly address: string }
  | { readonly _tag: "Passkey"; readonly assertion: unknown }
  | { readonly _tag: "PasskeyOptions" | "KeepAccount" | "OtherAccount" | "Deny" }
  | { readonly _tag: "Consent"; readonly scopes: ReadonlyArray<string> }

type Asked = Exclude<Shown, { readonly _tag: "Continue" | "Gone" | "Failed" }>

type State = { readonly step: Shown | undefined }

const API = "/api/v1/interactions/"

const reasons: Readonly<Record<string, string>> = {
  first: "",
  prompt_login: "The app asks you to sign in again.",
  max_age: "It has been a while; sign in again.",
  again: "Confirm it is still you.",
}

const idOf = (step: Shown | undefined): string | undefined =>
  step !== undefined && "id" in step ? step.id : undefined

const valuesOf = (event: FormEvent<HTMLFormElement>): Readonly<Record<string, string>> =>
  Object.fromEntries(
    [...new FormData(event.currentTarget).entries()].map(([name, value]) => [name, String(value)]),
  )

const Problem = ({ step }: { readonly step: Shown }): ReactNode =>
  "problem" in step && step.problem !== undefined ? <p role="alert">{step.problem.words}</p> : null

const Field = (props: {
  readonly name: string
  readonly label: string
  readonly type?: string
  readonly autoComplete?: string
}): ReactNode => (
  <label>
    {props.label}
    <input
      name={props.name}
      type={props.type ?? "text"}
      autoComplete={props.autoComplete ?? "off"}
    />
  </label>
)

const SignIn = ({
  answer,
  step,
}: {
  readonly answer: (given: Given) => void
  readonly step: Extract<Shown, { readonly _tag: "SignIn" }>
}): ReactNode => {
  const has = (method: string) => step.methods.some((each) => each === method)
  const password = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const { code = "", password: secret = "", username = "" } = valuesOf(event)
    answer({ _tag: "Password", username, password: secret, ...(code === "" ? {} : { code }) })
  }
  const link = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    answer({ _tag: "EmailLink", address: valuesOf(event)["address"] ?? "" })
  }

  return (
    <>
      <h1>Sign in</h1>
      <p>to continue to {step.app.name}</p>
      <p>{reasons[step.reason]}</p>
      <Problem step={step} />
      {has("passkey") ? (
        <button type="button" className="main" onClick={() => answer({ _tag: "PasskeyOptions" })}>
          Sign in with a passkey
        </button>
      ) : null}
      {has("password") ? (
        <form onSubmit={password}>
          <Field name="username" label="Username" autoComplete="username" />
          <Field name="password" label="Password" type="password" autoComplete="current-password" />
          {has("code") ? (
            <Field name="code" label="Code, if you have set one up" autoComplete="one-time-code" />
          ) : null}
          <button className="main">Sign in with a password</button>
        </form>
      ) : null}
      {has("email_link") ? (
        <form onSubmit={link}>
          <Field name="address" label="Email" type="email" autoComplete="email" />
          <button>Email me a link</button>
        </form>
      ) : null}
      <button type="button" onClick={() => answer({ _tag: "Deny" })}>
        Cancel
      </button>
    </>
  )
}

const Asking = ({
  answer,
  step,
}: {
  readonly answer: (given: Given) => void
  readonly step: Asked
}): ReactNode => {
  if (step._tag === "SignIn") return <SignIn answer={answer} step={step} />
  if (step._tag === "SecondFactor")
    return (
      <form
        onSubmit={(event) => {
          event.preventDefault()
          answer({ _tag: "Code", code: valuesOf(event)["code"] ?? "" })
        }}
      >
        <h1>One more step</h1>
        <Problem step={step} />
        <Field name="code" label="Code" autoComplete="one-time-code" />
        <button className="main">Continue</button>
      </form>
    )
  if (step._tag === "ChooseAccount")
    return (
      <>
        <h1>You are signed in{step.name === undefined ? "" : ` as ${step.name}`}</h1>
        <p>Go on with the account you are signed in to, or use another.</p>
        <button type="button" className="main" onClick={() => answer({ _tag: "KeepAccount" })}>
          Continue with this account
        </button>
        <button type="button" onClick={() => answer({ _tag: "OtherAccount" })}>
          Use another account
        </button>
      </>
    )
  if (step._tag === "Consent")
    return (
      <>
        <h1>Allow {step.app.name}?</h1>
        <p>It asks to use this from {step.name ?? step.account}.</p>
        <ul>
          {step.scopes.map((scope) => (
            <li key={scope}>{scope}</li>
          ))}
        </ul>
        <button
          type="button"
          className="main"
          onClick={() => answer({ _tag: "Consent", scopes: step.scopes })}
        >
          Allow
        </button>
        <button type="button" onClick={() => answer({ _tag: "Deny" })}>
          Deny
        </button>
      </>
    )
  if (step._tag === "LinkSent")
    return (
      <>
        <h1>Check your mail</h1>
        <p>If that address has an account, a link is on its way.</p>
      </>
    )

  return (
    <>
      <h1>Use your passkey</h1>
      <p>Follow what your browser asks.</p>
    </>
  )
}

const Shown = ({
  answer,
  step,
}: {
  readonly answer: (given: Given) => void
  readonly step: Shown | undefined
}): ReactNode => {
  if (step === undefined) return <p>One moment…</p>
  if (step._tag === "Gone")
    return (
      <>
        <h1>This sign-in is over</h1>
        {step.next === undefined ? (
          <p>Go back to the app to start again.</p>
        ) : (
          <p>
            <a href={step.next}>Start again</a>
          </p>
        )}
      </>
    )
  if (step._tag === "Failed")
    return (
      <>
        <h1>Something went wrong</h1>
        <p role="alert">{step.problem.words}</p>
      </>
    )
  if (step._tag === "Continue") return <p>Going on…</p>

  return <Asking answer={answer} step={step} />
}

const isRequest = (value: unknown): value is PublicKeyCredentialRequestOptionsJSON =>
  typeof value === "object" && value !== null && "challenge" in value

const assertionOf = (credential: Credential | null, challenge: string) => {
  if (!(credential instanceof PublicKeyCredential)) return Promise.reject(new Error("no passkey"))
  const { id, response } = credential.toJSON()
  if (!("signature" in response)) return Promise.reject(new Error("not an assertion"))
  const { authenticatorData, clientDataJSON, signature } = response

  return Promise.resolve({ challenge, id, authenticatorData, clientDataJSON, signature })
}

export const App = ({ interaction }: { readonly interaction: string }): ReactNode => {
  const [state, dispatch] = useReducer((_: State, step: Shown): State => ({ step }), {
    step: undefined,
  })
  const call = (init: RequestInit): Promise<void> =>
    fetch(`${API}${encodeURIComponent(interaction)}`, {
      credentials: "include",
      headers: { "content-type": "application/json" },
      ...init,
    })
      .then((reply) => reply.json())
      .then(dispatch)
  const answer = (given: Given) => {
    void call({ method: "POST", body: JSON.stringify({ step: idOf(state.step), answer: given }) })
  }

  useEffect(() => {
    void call({ method: "GET" })
  }, [interaction])

  useEffect(() => {
    const { step } = state
    if (step?._tag === "Continue") location.assign(step.location)
    if (step?._tag !== "PasskeyChallenge") return
    const { options } = step
    if (!isRequest(options)) return
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options)
    void navigator.credentials
      .get({ publicKey })
      .then((credential) => assertionOf(credential, options.challenge))
      .then((assertion) =>
        call({
          method: "POST",
          body: JSON.stringify({ step: step.id, answer: { _tag: "Passkey", assertion } }),
        }),
      )
      .catch(() => call({ method: "GET" }))
  }, [state])

  return (
    <main aria-live="polite">
      <Shown answer={answer} step={state.step} />
    </main>
  )
}
