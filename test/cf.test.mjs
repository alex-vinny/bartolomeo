// Tests for cf — run with:  npm test   (in the cf-cli directory)
//
// Every test drives the real cf.mjs and the real Cloudflare SDK against a local
// mock of api.cloudflare.com (test/mock-cloudflare.mjs). No token, no account,
// no network, no live DNS — but the CLI, the SDK, pagination and the error
// shapes are all genuinely exercised.
//
// The tests that matter most are the ones that reproduce the two failures that
// actually happened: an account-owned token 401ing on /user/tokens/verify, and
// a DNS:Edit-without-Zone:Read token that verifies fine and then sees no zones.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { startMock } from "./mock-cloudflare.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const CF = join(HERE, "..", "cf.mjs");

let mock;
before(async () => {
  mock = await startMock();
});
after(() => mock.close());

// Run cf as a child process against the mock.
//
// This MUST be async. The mock HTTP server lives in this same process, so a
// blocking execFileSync would freeze the event loop, the mock could never
// answer the child, and every test would hang until the timeout killed it.
// (It did, for a while.) execFile + await keeps the loop free to serve.
//
// Returns {code, out} rather than throwing: "this command must refuse" is the
// assertion in several tests, so a non-zero exit is an expected outcome.
function cf(args, { server = mock, account = "acct123" } = {}) {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [CF, ...args],
      { encoding: "utf8", timeout: 15000, env: { ...process.env, CF_API_TOKEN: "test-token", CF_ACCOUNT_ID: account, CF_BASE_URL: server.url } },
      (e, stdout, stderr) => resolve({ code: e ? (e.code ?? 1) : 0, out: (stdout || "") + (stderr || "") })
    );
  });
}

test("verify: an account-owned token passes, and says why /user 401s", async () => {
  const { code, out } = await cf(["verify"]);
  assert.equal(code, 0);
  assert.match(out, /token:\s+active/);
  assert.match(out, /account-owned — \/user\/tokens\/verify 401s by design/);
  assert.match(out, /example\.com/);
  assert.match(out, /1 zone\(s\) visible/);
});

test("verify: a token that sees NO zones fails loudly and names the missing permission", async () => {
  // The exact bug: DNS:Edit without Zone:Read. The token is 'active', so every
  // naive check passes — and then cert-manager fails hours later.
  const blind = await startMock({ mode: "no-zone-read" });
  const { code, out } = await cf(["verify"], { server: blind });
  blind.close();

  assert.equal(code, 1, "must exit non-zero — this token cannot do DNS-01");
  assert.match(out, /NONE VISIBLE/);
  assert.match(out, /Zone:Read/, "must name the permission that is missing");
  assert.match(out, /Zone\s+→\s+Zone\s+→ Read|Zone → Zone     → Read/, "must give the fix");
});

test("verify: a USER-owned token passes even when an account id is set (the mirror trap)", async () => {
  // Cloudflare rejects a USER-owned token at /accounts/<id>/tokens/verify by
  // design — the exact mirror of the account-owned 401 above. cf used to treat
  // that rejection as fatal whenever CF_ACCOUNT_ID was set, so a perfectly good
  // token was reported as invalid. Both ownership models must verify cleanly.
  const userOwned = await startMock({ mode: "user-owned" });
  const { code, out } = await cf(["verify"], { server: userOwned });
  userOwned.close();

  assert.equal(code, 0, "a valid user-owned token must not fail verify");
  assert.match(out, /token:\s+active/);
  assert.match(out, /user-owned/);
  assert.match(out, /1 zone\(s\) visible/, "zone listing must still run");
});

test("verify: a wrong account id is reported as such, not as a bad token", async () => {
  const { code, out } = await cf(["verify"], { account: "wrong-account" });
  assert.equal(code, 1);
  assert.match(out, /Account-scoped verify FAILED/);
  assert.match(out, /wrong-account/);
});

test("raw: GET returns the parsed body (the escape hatch actually works)", async () => {
  // raw had NO test and had rotted: it called cf.get(path, { method }), but the
  // verb is chosen by WHICH helper you call, not by a request option — so every
  // verb went out malformed.
  const { code, out } = await cf(["raw", "GET", "/zones"]);
  assert.equal(code, 0);
  assert.match(out, /example\.com/);
});

test("raw: a write verb is refused without --yes", async () => {
  // The escape hatch must not be the way around the --yes guard that protects
  // public DNS and API tokens everywhere else in this tool.
  const { code, out } = await cf(["raw", "DELETE", "/zones/abc/dns_records/xyz"]);
  assert.equal(code, 1);
  assert.match(out, /Refusing to send DELETE/);
  assert.match(out, /--yes/);
});

test("raw: an unsupported verb is named, not silently coerced", async () => {
  const { code, out } = await cf(["raw", "FETCH", "/zones"]);
  assert.equal(code, 1);
  assert.match(out, /Unsupported method "FETCH"/);
});

test("dns: lists records and shows proxied vs DNS-only", async () => {
  const { code, out } = await cf(["dns"]);
  assert.equal(code, 0);
  assert.match(out, /A\s+example\.com\s+203\.0\.113\.10\s+proxied/);
  assert.match(out, /A\s+api\.example\.com\s+203\.0\.113\.10\s+DNS only/);
});

test("dns-set: refuses to touch public DNS without --yes, but shows what it would do", async () => {
  const { code, out } = await cf(["dns-set", "new.example.com", "1.2.3.4", "--proxied"]);
  assert.equal(code, 1);
  assert.match(out, /CREATE\s+A new\.example\.com -> 1\.2\.3\.4\s+\(proxied\)/);
  assert.match(out, /Refusing to change public DNS without --yes/);
  assert.equal(mock.state.created.length, 0, "nothing may be written");
});

test("dns-set: refuses to guess the orange cloud", async () => {
  // Defaulting this either way is dangerous: --dns-only silently exposes the
  // origin IP, --proxied silently breaks a record that must not be proxied.
  const { code, out } = await cf(["dns-set", "new.example.com", "1.2.3.4", "--yes"]);
  assert.equal(code, 1);
  assert.match(out, /--proxied.*required for Access/s);
  assert.match(out, /--dns-only.*exposes the origin IP/s);
});

test("dns-set: creates a proxied record with --yes", async () => {
  const { code, out } = await cf(["dns-set", "ide.example.com", "203.0.113.10", "--proxied", "--yes", "--comment", "code-server"]);
  assert.equal(code, 0);
  assert.match(out, /created: A ide\.example\.com -> 203\.0\.113\.10\s+proxied=true/);
  const rec = mock.state.created.find((r) => r.name === "ide.example.com");
  assert.equal(rec.proxied, true);
  assert.equal(rec.comment, "code-server");
});

test("dns-set: a second call UPDATES in place instead of creating a duplicate", async () => {
  const before = mock.state.records.filter((r) => r.name === "ide.example.com").length;
  const { code, out } = await cf(["dns-set", "ide.example.com", "5.6.7.8", "--proxied", "--yes"]);
  assert.equal(code, 0);
  assert.match(out, /updated: A ide\.example\.com -> 5\.6\.7\.8/);
  const after = mock.state.records.filter((r) => r.name === "ide.example.com").length;
  assert.equal(after, before, "must not create a duplicate record");
});

test("probe: rehearses DNS-01 and always cleans up its TXT record", async () => {
  const m = await startMock();
  const { code, out } = await cf(["probe", "ide.example.com"], { server: m });

  assert.equal(code, 0);
  assert.match(out, /TXT created\s+_acme-challenge\.ide\.example\.com/);
  assert.match(out, /TXT read back\s+ok/);
  assert.match(out, /TXT deleted/);
  assert.match(out, /DNS-01 works in this zone/);

  const txt = m.state.created.find((r) => r.type === "TXT");
  assert.ok(txt, "a TXT record was created");
  assert.ok(m.state.deleted.includes(txt.id), "and it was deleted again");
  assert.equal(m.state.records.filter((r) => r.type === "TXT").length, 0, "no leftovers");
  m.close();
});

test("probe: a token that cannot write DNS fails with the reason, not a stack trace", async () => {
  const m = await startMock({ mode: "no-dns-write" });
  const { code, out } = await cf(["probe", "ide.example.com"], { server: m });
  m.close();
  assert.equal(code, 1);
  assert.match(out, /TXT create FAILED/);
  assert.match(out, /DNS-01 issuance would fail the same way/);
});

test("access apps: shows which hostname is gated by which policy", async () => {
  const { code, out } = await cf(["access", "apps"]);
  assert.equal(code, 0);
  assert.match(out, /ide\s+ide\.example\.com\s+self_hosted\s+login-google/);
});

test("access apps: an application with NO policy is called out as open", async () => {
  // An Access app with zero policies does not protect anything. It looks
  // perfectly healthy in the dashboard list.
  const { code, out } = await cf(["access", "apps"]);
  assert.equal(code, 0);
  assert.match(out, /wide-open.*NO POLICY — open to anyone!/);
});

test("access apps: a token without Access permissions says which permission to add", async () => {
  const m = await startMock({ mode: "no-access-read" });
  const { code, out } = await cf(["access", "apps"], { server: m });
  m.close();
  assert.equal(code, 1);
  assert.match(out, /Cannot list Access apps/);
  assert.match(out, /Access: Apps and Policies → Read/);
});

test("access idps: lists identity providers", async () => {
  const { code, out } = await cf(["access", "idps"]);
  assert.equal(code, 0);
  assert.match(out, /Google\s+google/);
});

test("no token at all: explains how to supply one, including the keep-it-off-disk path", async () => {
  // A bare env: no CF_API_TOKEN inherited, and no .env in the tool dir.
  const { code, out } = await new Promise((resolve) => {
    execFile(
      process.execPath,
      [CF, "zones"],
      { encoding: "utf8", timeout: 15000, env: { PATH: process.env.PATH, CF_BASE_URL: mock.url } },
      (e, stdout, stderr) => resolve({ code: e ? (e.code ?? 1) : 0, out: (stdout || "") + (stderr || "") })
    );
  });
  assert.equal(code, 1);
  assert.match(out, /No API token/);
  assert.match(out, /secret manager/, "points at the keep-it-off-disk path");
});
