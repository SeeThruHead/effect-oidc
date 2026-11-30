# Moving from Pocket ID

`effect-oidc-product import-pocket-id <file>` reads a copy of Pocket ID's SQLite database. It moves people, groups,
passkeys and apps, keeps their ids and secrets, and prints a line for everything it could not keep. Running it again
changes nothing. Read the source through an online backup, never the live file.

## Switch-over checklist

A rehearsal on another host name cannot show the first two, because passkeys and apps are bound to Pocket ID's host
name. Do them first, before anything else, and go back if either fails.

1. **Passkey sign-in.** A person signs in on Pocket ID's host name with a passkey that was moved, not a new one.
2. **A real app's sign-in.** An app that was not touched signs a person in with the client secret it already holds, and
   shows the same person, with their data.
3. Every line the import printed has been dealt with.
4. Each remaining app signs a person in, including one that only a group may use, tried by a member and by someone else.
5. Signing out of the product ends the sign-in of an app with a back-channel address.
6. The admin signs in to the admin pages, and the `admin-token` is in the secrets store and gone from the data
   directory.

## Before

- Stop Pocket ID, take a last backup of its database and data, and import that one.
- Keep the issuer exactly as it was, with the same host name and no trailing slash.
- Set `OIDC_ALLOWED_NETWORKS` to the networks that apps with a back-channel address or SCIM are on, if those are private.
  Without it they are not called.
- Keep Pocket ID's container and data as they are, so going back is pointing the host name at it again.

## Not moved

- Sign-ins and refresh tokens: people sign in to each app once more, and agree to share their details once unless the
  app skipped that.
- Signing keys: an app that caches keys picks up the new ones from discovery.
- Uploaded logos, branding, profile pictures, API keys, the audit log, and token lifetimes per app.
