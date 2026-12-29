import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const upstream = "http://127.0.0.1:5679/webhook/secops-dashboard";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const types = { ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8" };

export function validQuery(params) {
  const op = params.get("operation");
  if (!["overview", "cases", "inspect", "mock_ticket"].includes(op)) return false;
  const allowed = op === "cases" ? ["operation", "offset"] :
    ["inspect", "mock_ticket"].includes(op) ? ["operation", "case_id"] : ["operation"];
  if ([...params.keys()].some(k => !allowed.includes(k) || params.getAll(k).length !== 1)) return false;
  if (op === "cases") return /^(0|[1-9]\d{0,5})$/.test(params.get("offset") ?? "0");
  if (op === "inspect" || op === "mock_ticket") return UUID.test(params.get("case_id") ?? "");
  return true;
}

export function createDashboardServer({
  key, port = 5173, fetchImpl = fetch,
  dist = fileURLToPath(new URL("./dist/", import.meta.url))
}) {
  if (typeof key !== "string" || key.length < 24 || key.startsWith("replace_")) {
    throw new Error("Set SOC_DASHBOARD_KEY in .env.local (unique secret, at least 24 characters).");
  }
  const hosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);
  return createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    res.setHeader("X-Frame-Options", "DENY");
    const json = (code, payload) => {
      res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(payload));
    };
    if (!hosts.has(req.headers.host) ||
        (req.headers.origin && req.headers.origin !== `http://${req.headers.host}`)) {
      return json(403, { error: "Local dashboard access only." });
    }
    if (req.method !== "GET") {
      res.setHeader("Allow", "GET");
      return json(405, { error: "Read-only dashboard: only GET is permitted." });
    }
    const url = new URL(req.url ?? "/", `http://${req.headers.host}`);
    if (url.pathname === "/api/soc") {
      if (req.headers["sec-fetch-site"] === "cross-site") return json(403, { error: "Local dashboard access only." });
      if (!validQuery(url.searchParams)) return json(400, { error: "Unsupported dashboard request." });
      const target = new URL(upstream);
      target.search = url.searchParams.toString();
      try {
        const response = await fetchImpl(target, {
          method: "GET",
          headers: { "X-SecOps-Dashboard-Key": key, Accept: "application/json" },
          redirect: "error",
          signal: AbortSignal.timeout(20000)
        });
        if (!response.ok) {
          if (response.status === 404) return json(404, { error: "Workflow endpoint or requested case not found. Check publication and case ID." });
          return json(502, { error: "Dashboard workflow rejected the request. Check Workflow 22 and its credentials." });
        }
        const body = await response.text();
        if (body.length > 4 * 1024 * 1024) return json(502, { error: "Dashboard response exceeds the lab size limit." });
        const parsed = JSON.parse(body);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return json(502, { error: "Unexpected workflow response." });
        return json(200, parsed);
      } catch {
        return json(502, { error: "Unable to reach the dashboard workflow. Check n8n and Workflow 22." });
      }
    }
    // Only the compiled frontend and its JS/CSS assets are served.
    let file = "", type = "";
    if (url.pathname === "/") { file = "index.html"; type = "text/html; charset=utf-8"; }
    else if (/^\/assets\/[A-Za-z0-9_-]+\.(js|css)$/.test(url.pathname)) {
      file = url.pathname.slice(1);
      type = types[file.slice(file.lastIndexOf("."))];
    } else return json(404, { error: "Not found." });
    try {
      const content = await readFile(join(dist, file));
      res.writeHead(200, { "Content-Type": type });
      res.end(content);
    } catch { json(404, { error: "Frontend not built. Run npm run build first." }); }
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const port = 5173;
  const server = createDashboardServer({ key: process.env.SOC_DASHBOARD_KEY, port });
  server.listen(port, "127.0.0.1", () => console.log(`SecOps AI SOC Dashboard: http://127.0.0.1:${port}`));
}
