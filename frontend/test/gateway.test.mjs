import { test } from "node:test";
import assert from "node:assert/strict";
import { createDashboardServer, validQuery } from "../server.mjs";
const key = "test-only-non-secret-123456789";
const caseId = "e2f50349-c463-4252-a437-f0ea9b3fee4c";
const params = s => new URLSearchParams(s);

test("only four read operations and bounded input are accepted", () => {
  for (const s of ["operation=overview", "operation=cases&offset=25", "operation=inspect&case_id="+caseId, "operation=mock_ticket&case_id="+caseId]) assert.equal(validQuery(params(s)),true,s);
  for (const s of ["operation=simulate", "operation=overview&operation=cases", "operation=inspect&case_id=../../secret", "operation=cases&offset=-1", "operation=cases&offset=1000000", "operation=overview&url=http://example.com"]) assert.equal(validQuery(params(s)),false,s);
});

test("requires private server-side credential", () => {
  assert.throws(()=>createDashboardServer({key:""}), /SOC_DASHBOARD_KEY/);
});

test("gateway attaches header only to fixed n8n webhook and blocks writes", async () => {
  const calls = [];
  const port = 18743;
  const s = createDashboardServer({key,port,fetchImpl:async (url,opts)=>{
    calls.push({url:String(url),opts});
    return new Response(JSON.stringify({scope:"synthetic_lab",read_only:true}),{headers:{"Content-Type":"application/json"}});
  }});
  await new Promise(resolve=>s.listen(port,"127.0.0.1",resolve));
  try {
    const base = `http://127.0.0.1:${port}`;
    const res = await fetch(base+"/api/soc?operation=overview");
    assert.equal(res.status,200);
    assert.deepEqual(await res.json(),{scope:"synthetic_lab",read_only:true});
    assert.equal(calls[0].opts.headers["X-SecOps-Dashboard-Key"],key);
    assert.equal(calls[0].url,"http://127.0.0.1:5679/webhook/secops-dashboard?operation=overview");
    assert.equal((await fetch(base+"/api/soc?operation=simulate")).status,400);
    assert.equal((await fetch(base+"/api/soc?operation=overview",{method:"POST"})).status,405);
    assert.equal((await fetch(base+"/api/soc?operation=overview",{headers:{Origin:"https://other.invalid"}})).status,403);
    assert.equal((await fetch(base+"/.env.local")).status,404);
    assert.equal(calls.length,1);
  }finally{await new Promise(resolve=>s.close(resolve));}
});

test("upstream refusal is surfaced without leaking the response body", async ()=>{
  const port=18744;
  const s=createDashboardServer({key,port,fetchImpl:async()=>new Response("private upstream details",{status:403})});
  await new Promise(resolve=>s.listen(port,"127.0.0.1",resolve));
  try{
    const r=await fetch(`http://127.0.0.1:${port}/api/soc?operation=overview`);
    assert.equal(r.status,502);
    assert.ok(!(await r.text()).includes("private upstream details"));
  }finally{await new Promise(resolve=>s.close(resolve));}
});
