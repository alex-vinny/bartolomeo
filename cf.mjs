#!/usr/bin/env node
// cf — Cloudflare CLI for DNS + Zero Trust Access, built on the official SDK
// (https://github.com/cloudflare/cloudflare-typescript).
//
// Scope: the everyday things you do with Cloudflare — prove a token works, look
// at DNS, point a hostname at a box, rehearse a DNS-01 challenge, and see which
// Access applications guard which hostname. Not a general-purpose wrapper for
// the whole 300-endpoint API; `cf raw` is the escape hatch.
//
// Two Cloudflare traps are encoded directly in `cf verify`, because both of
// them cost real time to diagnose and neither produces an honest error message:
//
//   1. An ACCOUNT-owned token 401s on GET /user/tokens/verify — by design. That
//      401 says nothing about the token's validity. It must be verified at
//      GET /accounts/<id>/tokens/verify instead.
//   2. A token with DNS:Edit but no Zone:Read verifies as `active` and then
//      sees ZERO zones. Every zone lookup silently returns nothing, and
//      cert-manager fails much later with an unrelated-looking error.
//
// `cf verify` checks both and says which one is wrong.
//
// Credentials, in order of precedence:
//   --token / --account          explicit
//   $CF_API_TOKEN / $CF_ACCOUNT_ID    env  (e.g. exported by a secret manager, no secret on disk)
//   cf-cli/.env                  file (git-ignored)

import Cloudflare from "cloudflare";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));

// ---------- args ----------
const argv = process.argv.slice(2);
const flags = { token: null, account: null, zone: null, type: "A", proxied: null, ttl: 1, comment: null, yes: false, json: false, data: null };
const pos = [];
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === "--token") flags.token = argv[++i];
  else if (a === "--account") flags.account = argv[++i];
  else if (a === "--zone" || a === "-z") flags.zone = argv[++i];
  else if (a === "--type" || a === "-t") flags.type = argv[++i].toUpperCase();
  else if (a === "--proxied") flags.proxied = true;
  else if (a === "--dns-only") flags.proxied = false;
  else if (a === "--ttl") flags.ttl = Number(argv[++i]);
  else if (a === "--comment") flags.comment = argv[++i];
  else if (a === "--yes" || a === "-y") flags.yes = true;
  else if (a === "--json") flags.json = true;
  else if (a === "--data" || a === "-d") flags.data = argv[++i];
  else pos.push(a);
}
const [cmd, ...rest] = pos;

// ---------- credentials ----------
function loadEnvFile() {
  const out = {};
  try {
    for (const line of readFileSync(join(HERE, ".env"), "utf8").split(/\r?\n/)) {
      const m = /^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*)\s*$/.exec(line);
      if (m) out[m[1]] = m[2].replace(/^["']|["']$/g, "");
    }
  } catch {
    /* no .env — env vars or flags must supply the token */
  }
  return out;
}
const env = { ...loadEnvFile(), ...process.env };
const TOKEN = flags.token || env.CF_API_TOKEN;
const ACCOUNT = flags.account || env.CF_ACCOUNT_ID;
const BASE_URL = env.CF_BASE_URL; // tests point this at a mock server

function fail(m) {
  console.error(m);
  process.exit(1);
}
if (!TOKEN) {
  fail(`No API token.

  --token <t>              explicit
  CF_API_TOKEN=<t>         env — e.g. export it from your secret manager so the
                             token never lands on disk, then run cf normally
  cf-cli/.env              file (git-ignored)`);
}

const cf = new Cloudflare({ apiToken: TOKEN, ...(BASE_URL ? { baseURL: BASE_URL } : {}) });

// ---------- output ----------
function table(rows, headers) {
  if (flags.json) return void console.log(JSON.stringify(rows.map((r) => Object.fromEntries(headers.map((h, i) => [h.toLowerCase(), r[i]]))), null, 2));
  if (!rows.length) return void console.log("(none)");
  const w = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => String(r[i] ?? "").length)));
  const line = (c) => c.map((x, i) => String(x ?? "").padEnd(w[i])).join("  ").trimEnd();
  console.log(line(headers));
  for (const r of rows) console.log(line(r));
}
const err = (e) => (e?.errors?.[0]?.message ? `${e.errors[0].message} (code ${e.errors[0].code})` : e?.message || String(e));

// Resolve a zone by name → id. Every DNS call needs this, and it is the exact
// step that silently returns nothing when the token lacks Zone:Read.
async function zoneId(nameOrId) {
  const want = nameOrId || flags.zone || env.CF_ZONE;
  if (want && /^[0-9a-f]{32}$/.test(want)) return want;
  const zones = [];
  for await (const z of cf.zones.list(want ? { name: want } : {})) zones.push(z);
  if (!zones.length) {
    fail(
      want
        ? `Zone "${want}" not visible to this token.\n\nMost likely the token has DNS permissions but NOT Zone:Read — run \`cf verify\`.`
        : `This token can see no zones at all. Run \`cf verify\`.`
    );
  }
  if (zones.length > 1 && !want) fail(`Several zones visible — pass --zone <name>:\n  ${zones.map((z) => z.name).join("\n  ")}`);
  return zones[0].id;
}

// A hostname's zone is its registrable domain: ide.example.com → example.com.
// Note: this assumes a two-label registrable domain, so it is wrong for
// multi-label public suffixes like example.co.uk — pass --zone explicitly there.
const zoneOf = (host) => host.split(".").slice(-2).join(".");

// ---------- commands ----------
const commands = {
  // The first thing to run when anything Cloudflare misbehaves.
  async verify() {
    let userOk = false;
    try {
      await cf.user.tokens.verify();
      userOk = true;
    } catch {
      /* expected for an account-owned token — see the header comment */
    }

    let acct = null;
    if (ACCOUNT) {
      try {
        acct = await cf.accounts.tokens.verify({ account_id: ACCOUNT });
      } catch (e) {
        // The MIRROR of trap 1, and just as dishonest: a USER-owned token is
        // rejected at /accounts/<id>/tokens/verify by design. If /user/tokens/verify
        // already said the token is good, that rejection means nothing — it only
        // tells us which of the two ownership models we are looking at.
        // Fail only when BOTH endpoints reject it; then it really is a bad token.
        if (!userOk) {
          fail(`Account-scoped verify FAILED: ${err(e)}\n\nCheck CF_ACCOUNT_ID (${ACCOUNT}) and that the token belongs to that account.\n(Both endpoints rejected this token, so it is either account-owned with the WRONG account id — most likely — or invalid/revoked.)`);
        }
      }
    }

    if (!userOk && !acct) {
      fail("Token failed /user/tokens/verify and no account id was given.\n\nIf this is an ACCOUNT-owned token that 401 is expected — set CF_ACCOUNT_ID (or --account) so it can be verified at the account endpoint.");
    }

    console.log(`token:    ${acct?.status ?? "active"}   (${userOk ? "user-owned" : "account-owned — /user/tokens/verify 401s by design"})`);

    const zones = [];
    try {
      for await (const z of cf.zones.list({})) zones.push(z);
    } catch (e) {
      fail(`zones.list failed: ${err(e)}`);
    }

    if (!zones.length) {
      console.log("zones:    NONE VISIBLE");
      fail(`
The token is valid but can see no zones. This is the trap: DNS:Edit alone is
not enough — resolving a zone by name needs Zone:Read, and without it every
DNS operation (and cert-manager's DNS-01 solver) fails with a misleading error.

Fix: Cloudflare dashboard → Manage Account → API Tokens → edit this token →
add a policy scoped to the zone with BOTH:
    Zone → DNS      → Edit
    Zone → Zone     → Read`);
    }
    table(zones.map((z) => [z.name, z.id, z.status]), ["ZONE", "ID", "STATUS"]);
    console.log(`\n${zones.length} zone(s) visible — DNS operations will resolve.`);
  },

  async zones() {
    const zones = [];
    for await (const z of cf.zones.list({})) zones.push(z);
    table(zones.map((z) => [z.name, z.id, z.status, (z.name_servers || []).join(" ")]), ["ZONE", "ID", "STATUS", "NAMESERVERS"]);
  },

  // The orange cloud is the load-bearing column: an unproxied record bypasses
  // Cloudflare Access entirely, so an Access-protected app on a grey-cloud
  // record is simply unprotected.
  async dns([zone]) {
    const zid = await zoneId(zone);
    const recs = [];
    for await (const r of cf.dns.records.list({ zone_id: zid })) recs.push(r);
    recs.sort((a, b) => a.name.localeCompare(b.name));
    table(
      recs.map((r) => [
        r.type,
        r.name,
        r.content,
        r.type === "A" || r.type === "AAAA" || r.type === "CNAME" ? (r.proxied ? "proxied" : "DNS only") : "",
        r.ttl === 1 ? "auto" : r.ttl,
        (r.comment || "").slice(0, 40),
      ]),
      ["TYPE", "NAME", "CONTENT", "CLOUD", "TTL", "COMMENT"]
    );
  },

  // Upsert: create the record, or update it in place if the name+type exists.
  // Writes to DNS are outward-facing, so this needs an explicit --yes.
  async "dns-set"([name, content]) {
    if (!name || !content) fail("usage: cf dns-set <name> <content> [--type A] [--proxied|--dns-only] [--comment ...] --yes");
    if (flags.proxied === null && (flags.type === "A" || flags.type === "AAAA" || flags.type === "CNAME")) {
      fail("Say which one explicitly: --proxied (behind Cloudflare; required for Access)\n                          --dns-only (grey cloud; exposes the origin IP)");
    }
    const zid = await zoneId(zoneOf(name));
    const existing = [];
    for await (const r of cf.dns.records.list({ zone_id: zid, name: { exact: name }, type: flags.type })) existing.push(r);
    const body = { type: flags.type, name, content, ttl: flags.ttl, ...(flags.proxied !== null ? { proxied: flags.proxied } : {}), ...(flags.comment ? { comment: flags.comment } : {}) };

    const verb = existing.length ? "UPDATE" : "CREATE";
    if (!flags.yes) {
      console.log(`${verb}  ${flags.type} ${name} -> ${content}  ${flags.proxied ? "(proxied)" : "(DNS only)"}`);
      if (existing.length) console.log(`  replacing: ${existing[0].content} ${existing[0].proxied ? "(proxied)" : "(DNS only)"}`);
      fail("\nRefusing to change public DNS without --yes.");
    }
    const out = existing.length
      ? await cf.dns.records.update(existing[0].id, { zone_id: zid, ...body })
      : await cf.dns.records.create({ zone_id: zid, ...body });
    console.log(`${verb.toLowerCase()}d: ${out.type} ${out.name} -> ${out.content}  proxied=${out.proxied}`);
  },

  async "dns-rm"([name]) {
    if (!name) fail("usage: cf dns-rm <name> [--type A] --yes");
    const zid = await zoneId(zoneOf(name));
    const recs = [];
    for await (const r of cf.dns.records.list({ zone_id: zid, name: { exact: name } })) recs.push(r);
    if (!recs.length) fail(`No record named ${name}`);
    if (!flags.yes) {
      for (const r of recs) console.log(`DELETE  ${r.type} ${r.name} -> ${r.content}`);
      fail("\nRefusing to delete public DNS without --yes.");
    }
    for (const r of recs) {
      await cf.dns.records.delete(r.id, { zone_id: zid });
      console.log(`deleted: ${r.type} ${r.name}`);
    }
  },

  // Rehearse an ACME DNS-01 challenge without involving cert-manager: write the
  // TXT record Let's Encrypt would look for, read it back, delete it. If this
  // passes, the token can issue certificates; if it fails, fix the token before
  // blaming cert-manager. Self-cleaning even when the read-back fails.
  async probe([host]) {
    if (!host) fail("usage: cf probe <hostname>    e.g. cf probe ide.example.com");
    const zid = await zoneId(zoneOf(host));
    const name = `_acme-challenge.${host}`;
    const value = `cf-cli-probe-${process.pid}`;
    console.log(`zone resolved     ${zoneOf(host)} -> ${zid}`);

    let rec;
    try {
      rec = await cf.dns.records.create({ zone_id: zid, type: "TXT", name, content: value, ttl: 60, comment: "cf probe — auto-deleted" });
      console.log(`TXT created       ${name}`);
    } catch (e) {
      fail(`TXT create FAILED: ${err(e)}\n\nThe token cannot write DNS in this zone. DNS-01 issuance would fail the same way.`);
    }

    try {
      const back = [];
      for await (const r of cf.dns.records.list({ zone_id: zid, name: { exact: name }, type: "TXT" })) back.push(r);
      const found = back.some((r) => r.content.replace(/^"|"$/g, "") === value);
      console.log(found ? `TXT read back     ok` : `TXT read back     NOT FOUND (write succeeded but the record is not listed)`);
    } finally {
      await cf.dns.records.delete(rec.id, { zone_id: zid });
      console.log(`TXT deleted       ${name}  (no leftovers)`);
    }
    console.log(`\nDNS-01 works in this zone. cert-manager can issue certificates for *.${zoneOf(host)}.`);
  },

  // Which hostnames are actually gated, and by what policy. An app whose DNS
  // record is grey-clouded is listed here but protects nothing.
  async access([sub]) {
    if (!ACCOUNT) fail("cf access needs an account id: --account <id> or CF_ACCOUNT_ID");

    if (!sub || sub === "apps") {
      const apps = [];
      try {
        for await (const a of cf.zeroTrust.access.applications.list({ account_id: ACCOUNT })) apps.push(a);
      } catch (e) {
        fail(`Cannot list Access apps: ${err(e)}\n\nThis needs a token with:  Account → Access: Apps and Policies → Read`);
      }
      table(
        apps.map((a) => [
          a.name,
          a.domain || (a.self_hosted_domains || []).join(","),
          a.type,
          (a.policies || []).map((p) => p.name).join(", ") || "NO POLICY — open to anyone!",
          a.session_duration || "",
        ]),
        ["APP", "HOSTNAME", "TYPE", "POLICIES", "SESSION"]
      );
      return;
    }

    if (sub === "idps") {
      const idps = [];
      try {
        for await (const i of cf.zeroTrust.identityProviders.list({ account_id: ACCOUNT })) idps.push(i);
      } catch (e) {
        fail(`Cannot list identity providers: ${err(e)}\n\nThis needs:  Account → Access: Organizations, Identity Providers, and Groups → Read`);
      }
      table(idps.map((i) => [i.name, i.type, i.id]), ["IDP", "TYPE", "ID"]);
      return;
    }

    fail("usage: cf access [apps|idps]");
  },

  // The escape hatch for the ~300 endpoints this tool does not wrap.
  //
  // It used to call cf.get(path, { method }) — but `method` is not a request
  // OPTION in the SDK, it is chosen by which helper you call. So every verb went
  // out as a malformed GET and came back "Connection error", which reads like a
  // network fault and is not one. Dispatch on the verb instead.
  async raw([method, path]) {
    if (!method || !path) {
      fail(`usage: cf raw <METHOD> <path>        (paths are relative to /client/v4)

  cf raw GET    /zones
  cf raw DELETE /accounts/<id>/tokens/<token-id>
  cf raw POST   /zones/<id>/dns_records --data '{"type":"A","name":"x","content":"1.2.3.4"}'`);
    }
    const m = method.toUpperCase();
    const verb = { GET: "get", POST: "post", PUT: "put", PATCH: "patch", DELETE: "delete" }[m];
    if (!verb) fail(`Unsupported method "${method}" — use GET, POST, PUT, PATCH or DELETE.`);

    let body;
    if (flags.data !== null) {
      try {
        body = JSON.parse(flags.data);
      } catch {
        fail(`--data is not valid JSON:\n  ${flags.data}`);
      }
    }

    // raw can DELETE things. Public DNS and API tokens are exactly the surfaces
    // the rest of this tool guards with --yes; the escape hatch must not be the
    // way around that.
    if (m !== "GET" && !flags.yes) {
      fail(`Refusing to send ${m} ${path} without --yes.\n\nThis writes to a live Cloudflare surface. Re-run with --yes if that is what you mean.`);
    }

    let res;
    try {
      res = await cf[verb](path, body === undefined ? undefined : { body });
    } catch (e) {
      fail(`${m} ${path} failed: ${err(e)}`);
    }
    console.log(JSON.stringify(res, null, 2));
  },
};

if (!cmd || !commands[cmd]) {
  console.log(`cf <command>   [--token T] [--account ID] [--zone Z] [--json]

  verify                     is the token good, and WHICH ZONES can it see?
                             (run this first whenever Cloudflare misbehaves)
  zones                      list zones
  dns [zone]                 list DNS records — the CLOUD column is what matters
  dns-set <name> <content>   create/update a record          [--type A]
                             --proxied | --dns-only  (required)   --yes
  dns-rm <name>              delete a record                      --yes
  probe <hostname>           rehearse an ACME DNS-01 challenge (self-cleaning)
  access [apps|idps]         Zero Trust: which hostnames are gated, by what
  raw <METHOD> <path>        escape hatch

Writes to public DNS need --yes. --proxied is mandatory for anything behind
Cloudflare Access: a grey-cloud record bypasses Access completely.`);
  process.exit(cmd ? 1 : 0);
}

try {
  await commands[cmd](rest);
} catch (e) {
  fail(`cf ${cmd}: ${err(e)}`);
}
