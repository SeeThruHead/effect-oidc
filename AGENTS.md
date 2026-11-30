# effect-oidc

An OpenID Connect provider for Effect. Read `docs/design.md` first.

| Path            | What                                       |
| --------------- | ------------------------------------------ |
| `packages/core` | protocol rules, transport and storage free |
| `packages/lint` | house lint rules and the attribution guard |

## Commands

Everything runs through package scripts wrapped by moon. Never call a tool binary directly, and run one heavy command
at a time.

- `bun install`, then `bun run check` for everything.
- `bun run moon run core:check` for one project.

## Rules

- Shipped packages depend on `effect` and `@effect/*` only.
- `packages/core/src` imports nothing from `effect/http`, `effect/http-api`, `effect/rpc` or `effect/sql` (lint).
- No comments, loops, mutation, casts, `interface`, nested `if` (lint).
- A lifecycle rule is a clause in `core/Rule` form, never an `if` in a handler, so the proofs cover it.
- Coverage is 100% and every test asserts behaviour.
