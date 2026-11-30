import { Config, Effect, FileSystem } from "effect"
import * as FapiKeys from "../src/FapiKeys.ts"
import { registrations } from "../src/Fixtures.ts"
import { browser, discoveryUrl, override, resourceUrl } from "./browser.ts"

export const ALIAS = "effect-oidc"

const client = (id: string) => {
  const found = registrations.find((each) => each.id === id)

  return { client_id: found?.id ?? "", client_secret: found?.secret ?? "" }
}

export const configuration = {
  alias: ALIAS,
  description: "effect-oidc",
  server: { discoveryUrl, login_hint: "foo" },
  client: client("first"),
  client2: client("second"),
  client_secret_post: client("posted"),
  browser,
  override,
}

const fapiClient = (name: (typeof FapiKeys.names)[number], keys: FapiKeys.FapiKeys) => ({
  client_id: `fapi-${name}`,
  scope: "openid offline_access",
  jwks: { keys: [keys[name]] },
})

const CIBA = "fapi-ciba-id1-test-plan"

const approvalUrl =
  "https://op.test:9443/conformance/ciba?auth_req_id={auth_req_id}&action={action}"

const certificateOf = Effect.fnUntraced(function* (name: (typeof FapiKeys.names)[number]) {
  const files = yield* FileSystem.FileSystem

  return {
    cert: yield* files.readFileString(`.data/${name}.crt`),
    key: yield* files.readFileString(`.data/${name}.key`),
  }
})

const cibaConfiguration = Effect.fnUntraced(function* (keys: FapiKeys.FapiKeys) {
  const person = { hint_type: "login_hint", hint_value: "foo", acr_value: "1" }

  return {
    ...configuration,
    automated_ciba_approval_url: approvalUrl,
    client: { ...fapiClient("first", keys), ...person },
    client2: { ...fapiClient("second", keys), ...person },
    mtls: yield* certificateOf("first"),
    mtls2: yield* certificateOf("second"),
    resource: { resourceUrl },
  }
})

export const variantFor = Effect.fnUntraced(function* (plan: string) {
  if (plan !== CIBA) return plans[plan] ?? {}

  return {
    ciba_mode: yield* Config.String("CIBA_MODE"),
    client_auth_type: "private_key_jwt",
    client_registration: "static_client",
    fapi_ciba_profile: "plain_fapi",
  }
})

export const configurationFor = Effect.fnUntraced(function* (plan: string) {
  if (!plan.startsWith("fapi")) return configuration

  const path = yield* Config.String("FAPI_KEYS")
  const keys = yield* FapiKeys.read(path)
  if (plan === CIBA) return yield* cibaConfiguration(keys)

  return {
    ...configuration,
    client: fapiClient("first", keys),
    client2: fapiClient("second", keys),
    resource: { resourceUrl },
  }
})

const fapi = {
  client_auth_type: "private_key_jwt",
  sender_constrain: "dpop",
  openid: "openid_connect",
  fapi_profile: "plain_fapi",
  authorization_request_type: "simple",
  grant_management: "disabled",
}

export const plans: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  "fapi2-security-profile-final-test-plan": fapi,
  "fapi2-message-signing-final-test-plan": {
    ...fapi,
    fapi_request_method: "signed_non_repudiation",
    fapi_response_mode: "jarm",
  },
  "oidcc-basic-certification-test-plan": {
    server_metadata: "discovery",
    client_registration: "static_client",
  },
  "oidcc-rp-initiated-logout-certification-test-plan": {
    response_type: "code",
    client_registration: "static_client",
  },
  "oidcc-backchannel-rp-initiated-logout-certification-test-plan": {
    response_type: "code",
    client_registration: "static_client",
  },
  "oidcc-frontchannel-rp-initiated-logout-certification-test-plan": {
    response_type: "code",
    client_registration: "static_client",
  },
  "oidcc-session-management-certification-test-plan": {
    response_type: "code",
    client_registration: "static_client",
  },
  "oidcc-dynamic-certification-test-plan": { response_type: "code" },
  "oidcc-implicit-certification-test-plan": {
    server_metadata: "discovery",
    client_registration: "dynamic_client",
  },
  "oidcc-hybrid-certification-test-plan": {
    server_metadata: "discovery",
    client_registration: "dynamic_client",
  },
  "oidcc-config-certification-test-plan": {},
}
