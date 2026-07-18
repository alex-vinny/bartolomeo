# cf — worked examples

Transcripts below use the placeholder domain `example.com`, a documentation IP
(`203.0.113.10`), and a fake zone id. Define a short alias so the examples read cleanly:

```sh
alias cf='node cf.mjs'
# or, to keep the token off disk, inject it per-command from your secret manager:
#   CF_API_TOKEN=$(your-secret-manager get cloudflare-token) node cf.mjs ...
```

## 1. Is the token any good? (always start here)

```
> cf verify
token:    active   (account-owned — /user/tokens/verify 401s by design)
ZONE         ID                                STATUS
example.com  0123456789abcdef0123456789abcdef  active

1 zone(s) visible — DNS operations will resolve.
```

`1 zone(s) visible` is the line that matters. A token can be `active` and still see nothing.

### The failure this command exists to catch

```
> cf verify
token:    active   (account-owned — /user/tokens/verify 401s by design)
zones:    NONE VISIBLE

The token is valid but can see no zones. This is the trap: DNS:Edit alone is
not enough — resolving a zone by name needs Zone:Read, and without it every
DNS operation (and cert-manager's DNS-01 solver) fails with a misleading error.

Fix: Cloudflare dashboard → Manage Account → API Tokens → edit this token →
add a policy scoped to the zone with BOTH:
    Zone → DNS      → Edit
    Zone → Zone     → Read
```

Without this, the symptom appears hours later as a cert-manager failure that looks like an
ACME problem. It is not — it is a permissions problem.

## 2. What is published, and what is actually behind Cloudflare?

```
> cf dns
TYPE  NAME             CONTENT        CLOUD     TTL   COMMENT
A     ai.example.com   203.0.113.10   DNS only  auto
A     api.example.com  203.0.113.10   DNS only  auto
A     ide.example.com  203.0.113.10   proxied   auto  code-server
A     example.com      203.0.113.10   proxied   auto
A     ssh.example.com  203.0.113.10   proxied   auto
A     www.example.com  203.0.113.10   proxied   auto
```

**`CLOUD` is the security-relevant column.** `DNS only` publishes the origin IP to the world and
routes around Cloudflare entirely — including Access. Any hostname you believe is protected by
Access **must** read `proxied` here.

## 3. Point a hostname at a box

```
> cf dns-set ide.example.com 203.0.113.10 --proxied
CREATE  A ide.example.com -> 203.0.113.10  (proxied)

Refusing to change public DNS without --yes.
```

A dry run by default. Re-run with `--yes` to apply:

```
> cf dns-set ide.example.com 203.0.113.10 --proxied --yes --comment "code-server"
created: A ide.example.com -> 203.0.113.10  proxied=true
```

Running it again **updates in place** rather than creating a duplicate record.

Omitting the cloud flag is an error, on purpose:

```
> cf dns-set ide.example.com 203.0.113.10 --yes
Say which one explicitly: --proxied (behind Cloudflare; required for Access)
                          --dns-only (grey cloud; exposes the origin IP)
```

## 4. Rehearse a certificate before building anything on it

`probe` writes the exact TXT record Let's Encrypt would look for, reads it back, and deletes it.
If this passes, DNS-01 issuance will work; if it fails, fix the token before blaming
cert-manager.

```
> cf probe ide.example.com
zone resolved     example.com -> 0123456789abcdef0123456789abcdef
TXT created       _acme-challenge.ide.example.com
TXT read back     ok
TXT deleted       _acme-challenge.ide.example.com  (no leftovers)

DNS-01 works in this zone. cert-manager can issue certificates for *.example.com.
```

This needs **no application, no A record and no running service** — proving domain control is
purely a DNS operation. That is precisely why DNS-01 works for hostnames sitting behind
Cloudflare Access, where an HTTP-01 challenge would be intercepted at the edge and never reach
the origin.

Self-cleaning: the TXT record is deleted even if the read-back fails.

## 5. Which hostnames are actually gated?

```
> cf access apps
APP  HOSTNAME         TYPE         POLICIES      SESSION
ide  ide.example.com  self_hosted  login-google  24h
```

An app with **no** policy is called out, because it looks perfectly healthy in the dashboard
while protecting nothing:

```
APP        HOSTNAME         TYPE         POLICIES                    SESSION
wide-open  old.example.com  self_hosted  NO POLICY — open to anyone! 24h
```

If the token lacks Access permissions, the tool says which one to add rather than dumping a
stack trace:

```
> cf access apps
Cannot list Access apps: Authentication error (code 10000)

This needs a token with:  Account → Access: Apps and Policies → Read
```

## 6. Anything else

```
> cf raw GET /zones/0123456789abcdef0123456789abcdef/settings/ssl
```

## Cross-checking a hostname end to end

A hostname is only genuinely protected when several things agree at once — check them together:

- the DNS record says `proxied` (`cf dns`),
- the Access app has a policy (`cf access apps`),
- and, if you terminate TLS at your own cluster/ingress, the route resolves and the certificate
  on the listener is the one you expect.

If any one of those is off, the hostname is not protected the way you think it is.
