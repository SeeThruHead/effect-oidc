const API = "/api/v1/interactions/"

const main = document.querySelector("main")

const interaction = new URLSearchParams(location.hash.slice(1)).get("interaction") ?? ""

history.replaceState(null, "", location.pathname)

const escape = (text) =>
  String(text).replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`)

const said = (problem) => (problem ? `<p role="alert">${escape(problem.words)}</p>` : "")

const button = (answer, text, kind = "", id = "") =>
  `<button type="button" class="${kind}"${id ? ` id="${id}"` : ""} data-answer='${escape(JSON.stringify(answer))}'>${escape(text)}</button>`

const field = (name, text, type = "text", autocomplete = "off") =>
  `<label>${escape(text)}<input name="${name}" type="${type}" autocomplete="${autocomplete}"></label>`

const reasons = {
  first: "",
  prompt_login: "The app asks you to sign in again.",
  max_age: "It has been a while; sign in again.",
  again: "Confirm it is still you.",
}

const passwordForm = (step) =>
  step.methods.includes("password")
    ? `<form data-form="Password">${field("username", "Username", "text", "username")}${field("password", "Password", "password", "current-password")}${step.methods.includes("code") ? field("code", "Code, if you have set one up", "text", "one-time-code") : ""}<button class="main" id="sign-in">Sign in with a password</button></form>`
    : ""

const linkForm = (step) =>
  step.methods.includes("email_link")
    ? `<form data-form="EmailLink">${field("address", "Email", "email", "email")}<button>Email me a link</button></form>`
    : ""

const passkeyButton = (step) =>
  step.methods.includes("passkey")
    ? button({ _tag: "PasskeyOptions" }, "Sign in with a passkey", "main")
    : ""

const pages = {
  SignIn: (step) =>
    `<h1>Sign in</h1><p>to continue to ${escape(step.app.name)}</p><p>${escape(reasons[step.reason] ?? "")}</p>${said(step.problem)}${passkeyButton(step)}${passwordForm(step)}${linkForm(step)}${button({ _tag: "Deny" }, "Cancel")}`,
  SecondFactor: (step) =>
    `<h1>One more step</h1>${said(step.problem)}<form data-form="Code">${field("code", "Code", "text", "one-time-code")}<button class="main">Continue</button></form>`,
  PasskeyChallenge: () => `<h1>Use your passkey</h1><p>Follow what your browser asks.</p>`,
  LinkSent: () =>
    `<h1>Check your mail</h1><p>If that address has an account, a link is on its way.</p>`,
  ChooseAccount: (step) =>
    `<h1>You are signed in${step.name ? ` as ${escape(step.name)}` : ""}</h1><p>Go on with the account you are signed in to, or use another.</p>${button({ _tag: "KeepAccount" }, "Continue with this account", "main")}${button({ _tag: "OtherAccount" }, "Use another account")}`,
  Consent: (step) =>
    `<h1>Allow ${escape(step.app.name)}?</h1><p>It asks to use this from ${escape(step.name ?? step.account)}.</p><ul>${step.scopes.map((scope) => `<li>${escape(scope)}</li>`).join("")}</ul>${button({ _tag: "Consent", scopes: step.scopes }, "Allow", "main", "allow")}${button({ _tag: "Deny" }, "Deny")}`,
  Gone: (step) =>
    `<h1>This sign-in is over</h1>${step.next ? `<p><a href="${escape(step.next)}">Start again</a></p>` : "<p>Go back to the app to start again.</p>"}`,
  Failed: (step) => `<h1>Something went wrong</h1>${said(step.problem)}`,
}

const call = (init) =>
  fetch(`${API}${encodeURIComponent(interaction)}`, {
    credentials: "include",
    headers: { "content-type": "application/json" },
    ...init,
  }).then((reply) => reply.json())

const show = (step) => {
  if (step._tag === "Continue") return location.assign(step.location)
  main.dataset.step = step.id ?? ""
  if (step._tag === "PasskeyChallenge") return withPasskey(step)
  main.innerHTML = (pages[step._tag] ?? pages.Failed)(step)
}

const answer = (given) =>
  call({ method: "POST", body: JSON.stringify({ step: main.dataset.step, answer: given }) }).then(
    show,
  )

const withPasskey = (step) => {
  main.innerHTML = pages.PasskeyChallenge(step)
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(step.options)

  return navigator.credentials
    .get({ publicKey })
    .then((credential) => {
      const { id, response } = credential.toJSON()
      const { authenticatorData, clientDataJSON, signature } = response

      return answer({
        _tag: "Passkey",
        assertion: {
          challenge: step.options.challenge,
          id,
          authenticatorData,
          clientDataJSON,
          signature,
        },
      })
    })
    .catch(() => call({ method: "GET", headers: {} }).then(show))
}

const fromForm = (form) => {
  const values = Object.fromEntries(new FormData(form))
  const code = values.code ? { code: values.code } : {}
  const kinds = {
    Password: () => ({
      _tag: "Password",
      username: values.username,
      password: values.password,
      ...code,
    }),
    Code: () => ({ _tag: "Code", code: values.code }),
    EmailLink: () => ({ _tag: "EmailLink", address: values.address }),
  }

  return kinds[form.dataset.form]()
}

main.addEventListener("click", (event) => {
  const target = event.target.closest("[data-answer]")
  if (target) answer(JSON.parse(target.dataset.answer))
})

main.addEventListener("submit", (event) => {
  event.preventDefault()
  answer(fromForm(event.target))
})

call({ method: "GET", headers: {} }).then(show)
