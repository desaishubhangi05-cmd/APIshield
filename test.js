// Run: npm test  (starts the server locally and checks the practice API and the permission endpoint)
const { spawn } = require("child_process"), assert = require("assert");
const KEY = "test-key-123456", B = "http://localhost:3111", T = { Viewer: "viewer-demo", User: "user-demo", Analyst: "analyst-demo", Admin: "admin-demo" };
const srv = spawn("node", ["server.js"], { env: { ...process.env, PORT: "3111", APP_KEY: KEY, ALLOWED_HOSTS: "localhost", ALLOW_HTTP: "1" }, stdio: "ignore" });
const get = (p, t) => fetch(B + p, { headers: t ? { authorization: "Bearer " + t } : {} }).then(r => r.status);
const post = (p, body, key = KEY) => fetch(B + p, { method: "POST", headers: { "x-app-key": key, "content-type": "application/json" }, body: JSON.stringify(body) });
(async () => {
  await new Promise(r => setTimeout(r, 800));
  assert.equal(await get("/demo/gap/admin"), 401, "1 guest denied");
  assert.equal(await get("/demo/gap/profile", T.User), 200, "2 user allowed");
  assert.equal(await get("/demo/gap/admin", T.Viewer), 403, "3 viewer denied admin");
  assert.equal(await get("/demo/gap/admin", T.Admin), 200, "4 admin allowed");
  assert.equal(await get("/demo/gap/export", T.Viewer), 200, "5 misconfigured endpoint is open to viewer");
  const ok = await post("/api/permissions", { base: B, endpoints: [{ method: "GET", path: "/demo/gap/admin" }, { method: "DELETE", path: "/demo/gap/users/1" }], tokens: T });
  const txt = await ok.text(), d = JSON.parse(txt);
  assert.deepEqual(d.results[0].roles.Viewer.codes, [403, 403], "6 observed access");
  assert.deepEqual(d.results[0].roles.Admin.codes, [200, 200]);
  assert.equal(d.results[1].roles.Admin.codes, null, "write methods are never sent");
  assert(!txt.includes("admin-demo"), "10 tokens never returned");
  assert.equal((await post("/api/permissions", { base: "https://evil.example.com", endpoints: [{ method: "GET", path: "/x" }], tokens: {} })).status, 403, "8 unauthorized host");
  assert.equal((await post("/api/permissions", { base: B, endpoints: [], tokens: {} }, "wrong-key-123456")).status, 401, "9 wrong key");
  assert.equal((await post("/api/policy-draft", { endpoints: ["rm -rf /"] })).status, 400, "draft input is validated");
  assert.equal((await post("/api/policy-draft", { endpoints: ["GET /api/x"] })).status, 503, "draft needs the Gemini key on the server");
  console.log("All checks passed");
})().catch(e => { console.error("FAILED:", e.message); process.exitCode = 1; }).finally(() => srv.kill());
