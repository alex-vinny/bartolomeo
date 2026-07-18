// A minimal fake of api.cloudflare.com, good enough to drive cf.mjs end to end.
//
// The SDK accepts a baseURL, so the tests start this server and set CF_BASE_URL.
// That means the REAL cf.mjs and the REAL Cloudflare SDK run — pagination,
// error shapes, envelope parsing — and only the network is fake. No token, no
// account, no live DNS.
//
// It reproduces the two behaviours that made this tool worth writing:
//   * /user/tokens/verify 401s for an account-owned token
//   * a token without Zone:Read sees an EMPTY zone list (mode: "no-zone-read")
import { createServer } from "node:http";

const ok = (result, extra = {}) => JSON.stringify({ success: true, errors: [], messages: [], result, ...extra });
const no = (code, message) => JSON.stringify({ success: false, errors: [{ code, message }], messages: [], result: null });

// The SDK auto-paginates: it keeps asking for page+1 until a page comes back
// short. A mock that ignores ?page and always returns the same rows makes it
// loop forever — which is exactly what happened the first time. So paginate for
// real: page 1 has the items, page 2 is empty.
function paged(items, url) {
  const page = Number(url.searchParams.get("page") || 1);
  const perPage = Number(url.searchParams.get("per_page") || 50);
  const slice = items.slice((page - 1) * perPage, page * perPage);
  return ok(slice, {
    result_info: { page, per_page: perPage, count: slice.length, total_count: items.length, total_pages: Math.max(1, Math.ceil(items.length / perPage)) },
  });
}

export function startMock({ mode = "ok", accountId = "acct123" } = {}) {
  // state the tests can inspect afterwards — especially to prove `probe` deletes
  // the TXT record it created, even when the read-back fails
  const state = {
    records: [
      { id: "r1", type: "A", name: "example.com", content: "203.0.113.10", proxied: true, ttl: 1, comment: "apex" },
      { id: "r2", type: "A", name: "api.example.com", content: "203.0.113.10", proxied: false, ttl: 1, comment: "" },
    ],
    created: [],
    deleted: [],
    seq: 100,
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    const p = url.pathname.replace(/^\/client\/v4/, "");
    let body = "";
    for await (const c of req) body += c;
    const json = body ? JSON.parse(body) : {};
    res.setHeader("content-type", "application/json");

    // --- token verification -------------------------------------------------
    // An account-owned token is REJECTED here. This is not a bug in the mock:
    // it is what Cloudflare really does, and it is the trap cf verify explains.
    if (p === "/user/tokens/verify") {
      // The other ownership model: a USER-owned token verifies here and is
      // rejected at the account endpoint — the exact mirror of the trap above.
      if (mode === "user-owned") {
        res.writeHead(200);
        return res.end(ok({ id: "tok1", status: "active" }));
      }
      res.writeHead(401);
      return res.end(no(1000, "Invalid API Token"));
    }
    if (p === `/accounts/${accountId}/tokens/verify`) {
      if (mode === "user-owned") {
        res.writeHead(403);
        return res.end(no(9109, "Unauthorized to access requested resource"));
      }
      res.writeHead(200);
      return res.end(ok({ id: "tok1", status: "active" }));
    }
    if (/^\/accounts\/[^/]+\/tokens\/verify$/.test(p)) {
      res.writeHead(403);
      return res.end(no(9109, "Unauthorized to access requested resource"));
    }

    // --- zones --------------------------------------------------------------
    if (p === "/zones") {
      // A token with DNS:Edit but no Zone:Read: valid, active, and blind.
      if (mode === "no-zone-read") {
        res.writeHead(200);
        return res.end(paged([], url));
      }
      const name = url.searchParams.get("name");
      const zones = [{ id: "a".repeat(32), name: "example.com", status: "active", name_servers: ["ns1.cf.com", "ns2.cf.com"] }];
      res.writeHead(200);
      return res.end(paged(zones.filter((z) => !name || z.name === name), url));
    }

    // --- dns records --------------------------------------------------------
    const dns = /^\/zones\/([^/]+)\/dns_records(?:\/([^/]+))?$/.exec(p);
    if (dns) {
      const [, , recId] = dns;

      if (req.method === "GET" && !recId) {
        const exact = url.searchParams.get("name.exact") || url.searchParams.get("name");
        const type = url.searchParams.get("type");
        let items = state.records;
        if (exact) items = items.filter((r) => r.name === exact);
        if (type) items = items.filter((r) => r.type === type);
        res.writeHead(200);
        return res.end(paged(items, url));
      }

      if (req.method === "POST") {
        if (mode === "no-dns-write") {
          res.writeHead(403);
          return res.end(no(9109, "Unauthorized to access requested resource"));
        }
        const rec = { id: `n${state.seq++}`, ttl: 1, proxied: false, ...json };
        state.records.push(rec);
        state.created.push(rec);
        res.writeHead(200);
        return res.end(ok(rec));
      }

      if ((req.method === "PATCH" || req.method === "PUT") && recId) {
        const rec = state.records.find((r) => r.id === recId);
        Object.assign(rec, json);
        res.writeHead(200);
        return res.end(ok(rec));
      }

      if (req.method === "DELETE" && recId) {
        state.records = state.records.filter((r) => r.id !== recId);
        state.deleted.push(recId);
        res.writeHead(200);
        return res.end(ok({ id: recId }));
      }
    }

    // --- zero trust ---------------------------------------------------------
    if (p === `/accounts/${accountId}/access/apps`) {
      if (mode === "no-access-read") {
        res.writeHead(403);
        return res.end(no(9109, "Unauthorized to access requested resource"));
      }
      res.writeHead(200);
      // Access lists paginate exactly like the DNS ones do — returning the same
      // rows for every page makes the SDK's auto-pagination loop for ever.
      return res.end(
        paged(
          [
            { id: "app1", name: "ide", domain: "ide.example.com", type: "self_hosted", session_duration: "24h", policies: [{ name: "login-google" }] },
            { id: "app2", name: "wide-open", domain: "old.example.com", type: "self_hosted", session_duration: "24h", policies: [] },
          ],
          url
        )
      );
    }
    if (p === `/accounts/${accountId}/access/identity_providers`) {
      res.writeHead(200);
      return res.end(paged([{ id: "idp1", name: "Google", type: "google" }], url));
    }

    res.writeHead(404);
    res.end(no(7003, `No route for ${req.method} ${p}`));
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({ url: `http://127.0.0.1:${server.address().port}/client/v4`, state, close: () => server.close() });
    });
  });
}
