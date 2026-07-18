# Bartolomeo — Cloudflare DNS + Zero Trust Access CLI

Built on the official SDK ([cloudflare-typescript](https://github.com/cloudflare/cloudflare-typescript),
`cloudflare@7`).

## Requirements

- **Node.js 18+**
- `npm install` in this directory once (installs the `cloudflare` SDK).

Scope is deliberately narrow: prove a token works, look at DNS, point a hostname at a box,
rehearse a DNS-01 challenge, and see which Access application guards which hostname. `cf raw`
is the escape hatch for everything else.

## Why this exists

Two Cloudflare behaviours cost real time to diagnose, and **neither produces an honest error
message**. Both are now encoded in `cf verify`:

1. **Token ownership decides which verify endpoint answers — and the wrong one lies.** An
   **account-owned** token 401s on `GET /user/tokens/verify` by design; a **user-owned** token is
   rejected at `GET /accounts/<id>/tokens/verify`, equally by design. Neither rejection, on its
   own, says anything about validity. `cf verify` tries both and only fails when *both* refuse.
   (Tokens created under **My Profile → API Tokens** are user-owned; under **Manage Account → API
   Tokens**, account-owned.)

2. **A token with `DNS:Edit` but no `Zone:Read` verifies as `active` and then sees zero zones.**
   Zone lookup is by *name*, so without `Zone:Read` every DNS operation silently resolves
   nothing — and cert-manager fails much later with an error that points somewhere else
   entirely. `Zone:Read` is not optional, and the dashboard does not tell you that.

`cf verify` checks both and says which one is wrong.

## Usage

```sh
node cf.mjs verify                    # token good? WHICH ZONES can it see?  <- run this first
node cf.mjs zones
node cf.mjs dns                       # records — the CLOUD column is the one that matters
node cf.mjs dns-set ide.example.com 203.0.113.10 --proxied --yes
node cf.mjs dns-rm  old.example.com --yes
node cf.mjs probe   ide.example.com    # rehearse an ACME DNS-01 challenge (self-cleaning)
node cf.mjs access apps               # which hostnames are gated, by which policy
node cf.mjs access idps               # identity providers (Google, …)
node cf.mjs raw GET /zones
node cf.mjs raw DELETE /accounts/<id>/tokens/<token-id> --yes   # write verbs need --yes
```

⚠ **From Git Bash / WSL, prefix `raw` with `MSYS_NO_PATHCONV=1`.** MSYS rewrites any
argument that looks like a Unix path, so `/zones` is silently handed to the SDK as
`C:/Program Files/Git/zones`. The request then fails as **`Connection error`** — which
reads like a network fault and is nothing of the kind. PowerShell is unaffected.

```bash
MSYS_NO_PATHCONV=1 node cf.mjs raw GET /zones
```

Add `--json` to any listing command for machine-readable output.

## Safety

- **Writes to public DNS require `--yes`.** Without it, `dns-set` / `dns-rm` print exactly what
  they *would* do and exit non-zero. DNS is an outward-facing surface: confirm the content with
  the operator before running with `--yes`.
- **`dns-set` refuses to guess the orange cloud.** You must pass `--proxied` or `--dns-only`.
  Defaulting either way is dangerous: `--dns-only` silently publishes the origin IP, and
  `--proxied` silently breaks a record that must not be proxied (an SSH or ACME endpoint).
  **A grey-cloud record bypasses Cloudflare Access completely** — an Access-protected app on an
  unproxied record is simply unprotected.
- `probe` is self-cleaning: it deletes its `_acme-challenge` TXT record even when the read-back
  fails.
- **`.env` is git-ignored and holds a credential — never print or commit it.**

## Credentials

In order of precedence: `--token` / `--account` → `$CF_API_TOKEN` / `$CF_ACCOUNT_ID` → `.env`.

The safest option is to keep **no copy of the token on disk**: export `CF_API_TOKEN` (and
`CF_ACCOUNT_ID` for `cf access`) from your password/secret manager for the duration of a
command, e.g.

```sh
CF_API_TOKEN=$(your-secret-manager get cloudflare-token) node cf.mjs verify
```

Copy `.env.example` → `.env` only if the convenience is worth a copy on disk (it is git-ignored).

### Token permissions

DNS + DNS-01 certificate issuance — **both lines are required**:

```
Zone → DNS   → Edit
Zone → Zone  → Read      <-- omit this and the token sees ZERO zones
```

Additionally, for `cf access`:

```
Account → Access: Apps and Policies                         → Read
Account → Access: Organizations, Identity Providers, Groups → Read
```

Scope the policy to the specific zone, not the whole account. If `cf access` fails with an
authentication error, that is the missing permission — the tool names it for you.

## Tests

```powershell
npm test
```

15 tests, no token, no network, no live DNS. `test/mock-cloudflare.mjs` is a local fake of
`api.cloudflare.com`; the SDK accepts a `baseURL`, so the **real** `cf.mjs` and the **real** SDK
run against it — pagination, error envelopes and all.

The mock reproduces the failures worth guarding against: the account-owned-token 401, the
`no-zone-read` token that is active but blind, a token that cannot write DNS, and a token
without Access permissions. It also asserts that `probe` always deletes the TXT record it
created, and that `dns-set` refuses to write without `--yes`.

Two traps to know if you extend the mock: the SDK **auto-paginates**, so a mock endpoint that
returns the same rows for every `?page=` will loop for ever; and the mock server shares a
process with the tests, so the test harness must call the CLI **asynchronously** — a blocking
`execFileSync` freezes the event loop and the mock can never answer.

## License

MIT — see [LICENSE](LICENSE).
