# The product

Sign-in for your apps: people, groups, passkeys and admin pages in one image. Settings are environment variables. A
secret is always in a file that a setting names.

## Starting it

```sh
docker run --rm effect-oidc-product wrapping-key > config/wrapping-key
docker run -p 8080:8080 -v ./config:/config:ro -v data:/data -e OIDC_ISSUER=https://id.example effect-oidc-product
```

Put it behind a proxy that terminates TLS. On the first start it writes two files to the data directory: `setup-link`,
which signs the first admin in once, and `admin-token`, an API key to move to a secrets store. `/healthz` answers 503 until
the server has started, which it goes on trying, and when the database does not answer.

## Settings

| Setting                         | Default                       | What                                                                                                                                   |
| ------------------------------- | ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `OIDC_ISSUER`                   | required                      | the address people and apps use, without a trailing slash                                                                              |
| `OIDC_APP_NAME`                 | `Sign in`                     | the name on pages, in mail and beside passkeys                                                                                         |
| `OIDC_ADMIN`                    | `admin`                       | the username of the first admin                                                                                                        |
| `OIDC_DATA_DIR`                 | `/data`                       | where its files are kept                                                                                                               |
| `OIDC_DATABASE_URL`             | `sqlite:<data>/product.db`    | `sqlite:<file>` or `postgres://...`                                                                                                    |
| `OIDC_WRAPPING_KEY_FILE`        | `/config/wrapping-key`        | the key that wraps signing keys, TOTP secrets and SCIM tokens at rest                                                                  |
| `PORT`                          | `8080`                        | where it listens                                                                                                                       |
| `OIDC_TRUSTED_PROXIES`          | `0`                           | how many proxies of yours are in front; people's addresses are taken that far from the right of `x-forwarded-for`                      |
| `OIDC_TRUST_PROXY`              | `false`                       | the older way to say so; `true` needs `OIDC_TRUSTED_PROXIES`                                                                           |
| `OIDC_FRONT_END`                | none, the product's own pages | the address of a sign-in front end of your own, on the issuer's host or one beside it under the same domain; see security.md           |
| `OIDC_ALLOWED_NETWORKS`         | none                          | private networks it may call apps on, such as `192.168.0.0/16,172.16.0.0/12`                                                           |
| `OTEL_EXPORTER_OTLP_ENDPOINT`   | off                           | where to send telemetry                                                                                                                |
| `OIDC_PASSWORDS`                | `false`                       | let people set a password, with or without a one-time code                                                                             |
| `OIDC_EMAIL_SIGN_IN`            | `false`                       | let people ask for a sign-in link by mail, sent only to an address that is verified; opening an invite verifies the address it went to |
| `OIDC_OPEN_SIGN_UP`             | `false`                       | let anyone sign up; links made by an admin work either way                                                                             |
| `OIDC_SIGN_IN_NOTICES`          | `false`                       | mail people about a sign-in from a new address or browser                                                                              |
| `OIDC_SIGN_IN_TIME`             | `1 hour`                      | how long a sign-in page is good for; one that finishes later is held for the app's next request                                        |
| `OIDC_SIGN_OUT_DISABLED`        | `true`                        | disabling someone signs them out of everything                                                                                         |
| `OIDC_SIGN_OUT_NEW_CREDENTIALS` | `true`                        | a changed password, code app or removed passkey ends every other sign-in                                                               |
| `OIDC_SIGN_OUT_LOST_ACCESS`     | `true`                        | losing access to an app ends what it was given                                                                                         |
| `OIDC_MCP`                      | `false`                       | serve the actions as MCP tools at `/api/mcp`, for API keys only                                                                        |

The server calls an app to sign someone out, to fetch its keys and to give it people. It calls public addresses over
HTTPS only: whatever an app's name resolves to is checked, the connection is made to the address that was checked, and
no redirect is followed. Apps on your own network need `OIDC_ALLOWED_NETWORKS`, with the networks their names resolve to
from inside the container. Mail, LDAP and telemetry are your own settings and are not checked.

### Locations

The audit pages can show roughly where an address is. Nothing is looked up over the network and nothing more is kept.
The file is read into memory, about 120 MB for DB-IP's. The pages credit whoever made it, as its licence asks.

| Setting                       | Default | What                                                                                                                 |
| ----------------------------- | ------- | -------------------------------------------------------------------------------------------------------------------- |
| `OIDC_LOCATIONS_DBIP_FILE`    | off     | [DB-IP's IP to City Lite](https://db-ip.com/db/download/ip-to-city-lite) MMDB, unpacked; free, CC BY 4.0, no account |
| `OIDC_LOCATIONS_MAXMIND_FILE` | off     | MaxMind's GeoLite2 City MMDB instead, for those with a licence                                                       |

### Looks

| Setting                | Default   | What                                                                 |
| ---------------------- | --------- | -------------------------------------------------------------------- |
| `OIDC_ACCENT`          | `#3056d3` | accent colour; refused if it cannot be read on white                 |
| `OIDC_ACCENT_DARK`     | `#8aa5ff` | the same on dark pages                                               |
| `OIDC_LOGO_FILE`       | none      | png, jpg, webp or svg, up to 2 MB                                    |
| `OIDC_BACKGROUND_FILE` | none      | the same, behind the sign-in pages                                   |
| `OIDC_THEME_DIR`       | none      | a folder with `theme.json` and `theme.css`, either or both, as below |

`theme.json` sets any of these; what it leaves out stays as above. The product does not start on a theme whose text,
links, buttons or errors cannot be read on its card (4.5:1), or whose lines cannot be seen (3:1).

```json
{
  "light": {
    "back": "#f4f5f7",
    "panel": "#ffffff",
    "text": "#16181d",
    "soft": "#5b6270",
    "line": "#8a909c",
    "accent": "#3056d3",
    "danger": "#b3261e"
  },
  "dark": { "accent": "#8aa5ff" },
  "shape": { "font": "Georgia, serif", "radius": 0.5, "spacing": 1, "layout": "center" },
  "links": [{ "text": "Help", "href": "https://help.example/" }],
  "lang": "en",
  "words": { "signIn": "Log in", "toContinueTo": "to go on to {app}" },
  "languages": { "fr": { "signIn": "Se connecter", "toContinueTo": "pour aller vers {app}" } },
  "apps": {
    "grafana": { "light": { "accent": "#c4161c" }, "words": { "signIn": "Sign in to Grafana" } }
  }
}
```

`theme.css` is served from the product's own address after its own styles, so it can change anything they set; pages
allow no stylesheet from anywhere else, and no script of yours. The words of every page are in
`packages/provider/src/pages/Words.ts`; the sign-in and consent pages use the language the app asks for in `ui_locales`,
then `lang`. Under `apps`, an app's id gets its own colours, words and links on its sign-in and consent pages. An admin
sees every page in every state with the theme, for every app, at `/admin/theme`.

### Mail

Off unless `OIDC_SMTP_HOST` is set. A password is never sent without TLS.

| Setting                   | Default    | What                             |
| ------------------------- | ---------- | -------------------------------- |
| `OIDC_SMTP_HOST`          | off        | the mail server                  |
| `OIDC_SMTP_PORT`          | `587`      |                                  |
| `OIDC_SMTP_SECURITY`      | `starttls` | `starttls`, `implicit` or `none` |
| `OIDC_SMTP_USER`          | none       |                                  |
| `OIDC_SMTP_PASSWORD_FILE` | with user  | a file with the password         |
| `OIDC_MAIL_FROM`          | with host  | the address mail comes from      |

### Directory (LDAP)

Off unless `OIDC_LDAP_HOST` is set. The admin pages show what a sync would change before it runs. It never takes over a
local account by its name or email, disables rather than deletes whoever is gone, and changes nothing when the directory
is empty or cannot be reached.

| Setting                     | Default                       | What                                      |
| --------------------------- | ----------------------------- | ----------------------------------------- |
| `OIDC_LDAP_HOST`            | off                           | the directory server                      |
| `OIDC_LDAP_SECURITY`        | `starttls`                    | `starttls`, `implicit` or `none`          |
| `OIDC_LDAP_PORT`            | 389, or 636 for `implicit`    |                                           |
| `OIDC_LDAP_BIND_DN`         | with host                     | who to sign in as                         |
| `OIDC_LDAP_PASSWORD_FILE`   | with host                     | a file with the password                  |
| `OIDC_LDAP_BASE`            | with host                     | where to search                           |
| `OIDC_LDAP_PEOPLE`          | `(objectClass=inetOrgPerson)` | the filter for people                     |
| `OIDC_LDAP_GROUPS`          | `(objectClass=groupOfNames)`  | the filter for groups                     |
| `OIDC_LDAP_PERSON_ID`       | `entryUUID`                   | attribute that never changes for a person |
| `OIDC_LDAP_USERNAME`        | `uid`                         | attribute with the username               |
| `OIDC_LDAP_EMAIL`           | `mail`                        | attribute with the email                  |
| `OIDC_LDAP_FIRST_NAME`      | `givenName`                   | attribute with the first name             |
| `OIDC_LDAP_LAST_NAME`       | `sn`                          | attribute with the last name              |
| `OIDC_LDAP_GROUP_ID`        | `entryUUID`                   | attribute that never changes for a group  |
| `OIDC_LDAP_GROUP_NAME`      | `cn`                          | attribute with the group's name           |
| `OIDC_LDAP_MEMBER`          | `member`                      | attribute with its members                |
| `OIDC_LDAP_ADMIN_GROUP`     | none                          | the group whose members are admins        |
| `OIDC_LDAP_EMAILS_VERIFIED` | `false`                       | trust the directory's email addresses     |
| `OIDC_LDAP_EVERY_MINUTES`   | `60`                          | how often to sync                         |

## Apps

An app's page has its secrets, who may use it, and what it requires: pushed requests, a fresh sign-in, a passkey or a
second factor, shorter tokens. An app can also be given people and groups over SCIM, or prove itself with a token of its
own platform. That one is a JSON list:

```json
[
  {
    "issuer": "https://token.actions.githubusercontent.com",
    "subject": "repo:me/app:ref:refs/heads/main",
    "audience": "https://id.example",
    "jwks_uri": "https://token.actions.githubusercontent.com/.well-known/jwks"
  }
]
```

The subject is exact. Key addresses must be public or on an allowed network; for any other, put the keys in `jwks` instead.

## APIs

An API has an identifier and scopes that no other API has. Tick the scopes an app may use on the app's page. The app asks
for them like any scope and, with `resource` set to the identifier, gets a token for that API alone. Two more settings
on the app's page: it may use APIs as itself, with nobody signed in, and its access tokens can be JWTs the API checks
with the keys at `/jwks`.

## The admin API

Every action is at `POST /api/v1/<area>/<action>`, described by `/api/openapi.json`, and is also an RPC at `/api/rpc`.
Send an API key as a bearer token. A key acts as the person who made it, with that person's rights; an admin's key can do
what the admin pages do for people, groups, apps, APIs and the audit log, and anyone's key can do what their account page
does. `admin-token` is the first admin's.

What the admin pages do that the API does not yet: offering and withdrawing sign-up links, the directory's status and
syncing it now, listing and rotating signing keys, the apps provisioned over SCIM, sending a person a sign-in link or a
test mail, and the theme preview. Those are pages only for now.

## Backups

```sh
effect-oidc-product backup /data/backup
OIDC_DATABASE_URL=sqlite:/data/new.db effect-oidc-product restore /data/backup
```

A backup holds what lasts, and works between SQLite and PostgreSQL. Sessions and tokens are left out, so everyone signs
in again after a restore. Things removed since the backup come back with it, API keys included. The wrapping key is not
in it; without that key the signing keys cannot be opened. A restore needs an empty database, so run it before the
server's first start.

## One server at a time

A sync waits for another in the same server, not in a second one. Run one server for each database.
