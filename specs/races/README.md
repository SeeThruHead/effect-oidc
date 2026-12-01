# Races over one grant

`Races.lean` models any number of requests that each read a grant, decide, and commit with a compare-and-swap on its
version; a request whose commit loses reads again. It proves, for every order of reads and commits:

- a code is redeemed at most once
- a refresh token is rotated at most once
- a revoked grant stays revoked and issues nothing

The decisions mirror `packages/provider/src/grant/Lifecycle.ts`; what each of them may decide is proved by Z3 in `packages/proofs`.
The model exports every interleaving of seven scenarios as `races.json`. `packages/end-to-end/test/races.replay.test.ts` drives
each one through the real `Grants` service on every store, holding each read and commit until the model says it happens.

Change the model, run `specs/check.sh`, commit the results. The replay suite fails when the exports are older than the model.
