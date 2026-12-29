import { createRoot } from "react-dom/client";
import { useCallback, useEffect, useMemo, useState } from "react";
import "./style.css";

type Obj = Record<string, unknown>;
type Snapshot = {
  scope: string; read_only: boolean; observed_at: string;
  incident_totals: Record<string, number>;
  priority_distribution: { priority: string; count: number }[];
  lifecycle_distribution: { lifecycle_state: string; count: number }[];
  service_metrics: { service: string; scrape_status: string }[];
  monitoring_status: string;
};
type CaseRow = {
  case_id: string; priority?: string; case_status?: string; lifecycle_state?: string;
  analysis_status?: string | null; updated_at?: string;
  [key: string]: unknown;
};
type Page = { items: CaseRow[]; count: number; limit: number; offset: number };
type CaseDetail = { case: CaseRow; timeline?: unknown[]; [key: string]: unknown };

const PAGE_SIZE = 25;
const labels: Record<string, string> = {
  cases: "Cases", alerts: "Alerts", evidence: "Evidence", analyses: "AI analyses",
  proposals: "Proposals", approvals: "Approvals", simulations: "Mock responses",
};
const serviceNames: Record<string, string> = {
  "secops-api": "SecOps API", "n8n-main": "n8n main", "n8n-worker": "n8n worker",
};
function isObj(x: unknown): x is Obj { return !!x && typeof x === "object" && !Array.isArray(x); }
function str(x: unknown): string {
  if (x === null || x === undefined || x === "") return "Not recorded";
  if (typeof x === "boolean") return x ? "Yes" : "No";
  return typeof x === "object" ? JSON.stringify(x) : String(x);
}
function date(x: unknown): string {
  if (typeof x !== "string") return "Not recorded";
  const stamp = new Date(x);
  return Number.isNaN(stamp.getTime()) ? x : stamp.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
function title(x: unknown) { return str(x).replaceAll("_", " "); }
function tone(x: unknown) {
  const v = String(x).toLowerCase();
  if (["critical","high","down","failed","reject"].includes(v)) return "danger";
  if (["medium","needs_evidence","manual_review","insufficient_evidence"].includes(v)) return "amber";
  if (["up","simulated","validated","approve","low"].includes(v)) return "green";
  return "neutral";
}
function Pill({ value }: { value: unknown }) {
  return <span className={`pill ${tone(value)}`}>{title(value)}</span>;
}
async function request<T>(operation: string, args: Record<string, string> = {}): Promise<T> {
  const response = await fetch(`/api/soc?${new URLSearchParams({ operation, ...args })}`, { cache: "no-store" });
  let data: unknown;
  try { data = await response.json(); } catch { throw new Error("Invalid dashboard response."); }
  if (!response.ok) throw new Error(isObj(data) && typeof data.error === "string" ? data.error : `Request failed (${response.status}).`);
  if (!isObj(data)) throw new Error("Unexpected dashboard response.");
  return data as T;
}
function errText(e: unknown) { return e instanceof Error ? e.message : "Request failed."; }
function validateSnapshot(x: Snapshot): Snapshot {
  if (x.scope !== "synthetic_lab" || x.read_only !== true || !isObj(x.incident_totals) ||
      !Array.isArray(x.priority_distribution) || !Array.isArray(x.lifecycle_distribution) ||
      !Array.isArray(x.service_metrics)) throw new Error("Workflow 21 returned an unexpected snapshot.");
  return x;
}
function validatePage(x: Page): Page {
  if (!Array.isArray(x.items) || x.items.some(c => !c || typeof c.case_id !== "string")) throw new Error("Unexpected case-list contract.");
  return x;
}
function Distribution({ name, rows }: { name: string; rows: { label: string; count: number }[] }) {
  const total = rows.reduce((s, r) => s + r.count, 0);
  return <section className="panel distribution"><h2>{name}</h2>
    {!rows.length ? <p className="subtle">No distribution recorded.</p> :
      rows.map((r) => <div className="bar-row" key={r.label}>
        <div className="bar-label"><span>{title(r.label)}</span><strong>{r.count}</strong></div>
        <div className="track" role="meter" aria-label={r.label} aria-valuemin={0} aria-valuemax={Math.max(total, 1)} aria-valuenow={r.count}>
          <div className={`fill ${tone(r.label)}`} style={{ width: `${total ? 100 * r.count / total : 0}%` }} />
        </div>
      </div>)}
  </section>;
}
function Fields({ data, fields }: {data: Obj; fields: string[]}) {
  return <dl className="fields">{fields.map(k => <div key={k}><dt>{title(k)}</dt><dd>{k.endsWith("_at") ? date(data[k]) : str(data[k])}</dd></div>)}</dl>;
}
function Records({ data, empty }: {data: unknown; empty: string}) {
  const items = Array.isArray(data) ? data : data === null || data === undefined ? [] : [data];
  if (items.length === 0) return <p className="subtle">{empty}</p>;
  return <div className="records">{items.map((item,i) => <article className="record" key={i}>
    {isObj(item) ? <>
      <strong>{title(item.evidence_type ?? item.type ?? item.event_type ?? item.analysis_status ?? item.stage ?? item.source_system ?? "Recorded item")}</strong>
      {typeof item.summary === "string" && <p>{item.summary}</p>}
      <details><summary>Record details</summary><pre>{JSON.stringify(item, null, 2)}</pre></details>
    </> : <pre>{str(item)}</pre>}
  </article>)}</div>;
}
function Ticket({ caseId }: {caseId: string}) {
  const [data, setData] = useState<Obj | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  async function load() {
    setLoading(true); setError(""); setData(null);
    try { setData(await request<Obj>("mock_ticket", {case_id:caseId})); }
    catch(e) {setError(errText(e));}
    finally {setLoading(false);}
  }
  return <section className="ticket">
    <div className="section-heading"><h3>Mock Jira adapter</h3><button disabled={loading} onClick={load}>{loading ? "Retrieving…" : "Retrieve mock ticket"}</button></div>
    <p className="subtle">Reads a stored simulation through Workflow 20. Nothing is sent to Jira.</p>
    {error && <div className="notice error" role="alert">{error}</div>}
    {data && <><Pill value={data.routing_status} /><Fields data={data} fields={["ticket_reference", "integration_mode", "external_delivery", "jira_issue_created", "action_authorized"]}/>
      {!!data.jira_payload && <details open><summary>Jira-shaped payload</summary><pre>{JSON.stringify(data.jira_payload,null,2)}</pre></details>}</>}
  </section>;
}
function IncidentDetail({ caseId, close }: {caseId: string; close: () => void}) {
  const [detail, setDetail] = useState<CaseDetail | null>(null);
  const [error,setError] = useState("");
  const [tab,setTab] = useState("Overview");
  useEffect(() => {
    let active = true;
    setDetail(null);setError("");setTab("Overview");
    request<CaseDetail>("inspect",{case_id:caseId}).then(d=>{
      if (!d.case || d.case.case_id.toLowerCase()!==caseId.toLowerCase()) throw new Error("Case detail does not match the request.");
      if(active)setDetail(d);
    }).catch(e=>{if(active)setError(errText(e));});
    return ()=>{active=false;};
  },[caseId]);
  return <section id="case-workspace" className="panel detail" aria-label="Incident detail">
    <div className="section-heading"><div><p className="eyebrow">Case workspace</p><h2>Incident detail</h2></div><button onClick={close}>Close</button></div>
    <p className="mono case-id">{caseId}</p>
    {error && <div className="notice error" role="alert">{error}</div>}
    {!detail && !error && <p role="status">Loading stored incident…</p>}
    {detail && <>
      <div className="pill-row"><Pill value={detail.case.priority}/><Pill value={detail.case.lifecycle_state}/><Pill value={detail.case.analysis_status}/></div>
      <div role="tablist" aria-label="Case information" className="tabs">{["Overview","Timeline","Evidence","Investigation","Governance"].map(t=><button key={t} role="tab" aria-selected={tab===t} onClick={()=>setTab(t)}>{t}</button>)}</div>
      <div role="tabpanel">
        {tab==="Overview" && <><Fields data={detail.case} fields={["case_status","priority","revision","created_at","updated_at","lifecycle_state"]}/><h3>Linked alerts</h3><Records data={detail.alert_links ?? detail.alerts ?? detail.case_alerts} empty="No linked alerts returned by the read API."/></>}
        {tab==="Timeline" && <div className="timeline">{Array.isArray(detail.timeline) && detail.timeline.length ? detail.timeline.map((event,i)=>isObj(event)?<article key={i}><strong>{title(event.stage)}</strong><time>{date(event.occurred_at)}</time><span className="mono">{str(event.record_id)}</span></article>:<article key={i}>{str(event)}</article>):<p className="subtle">No timeline events returned.</p>}</div>}
        {tab==="Evidence" && <Records data={detail.evidence ?? detail.evidence_records} empty="No evidence records returned by the read API."/>}
        {tab==="Investigation" && <><Fields data={detail.case} fields={["analysis_id","analysis_status","validation_status"]}/><Records data={detail.analyses ?? detail.analysis} empty="No detailed analysis returned by the read API."/></>}
        {tab==="Governance" && <><Fields data={detail.case} fields={["proposal_id","approval_id","review_decision","expires_at","approval_unexpired","action_id","result_reference"]}/><Records data={detail.approvals ?? detail.reviews} empty="No additional review history returned."/><Ticket key={caseId} caseId={caseId}/></>}
      </div>
    </>}
  </section>;
}
function App() {
  const [snapshot,setSnapshot]=useState<Snapshot|null>(null);
  const [page,setPage]=useState<Page|null>(null);
  const [offset,setOffset]=useState(0);
  const [selected,setSelected]=useState<string|null>(null);
  const [search,setSearch]=useState("");
  const [priority,setPriority]=useState("all");
  const [snapError,setSnapError]=useState("");
  const [pageError,setPageError]=useState("");
  const [loading,setLoading]=useState(false);
  const [refresh,setRefresh]=useState(0);
  const [pageLoading,setPageLoading]=useState(false);

  useEffect(()=>{
    let live=true;setLoading(true);setSnapError("");
    request<Snapshot>("overview").then(validateSnapshot).then(s=>{if(live)setSnapshot(s);})
      .catch(e=>{if(live){setSnapshot(null);setSnapError(errText(e));}})
      .finally(()=>{if(live)setLoading(false);});
    return()=>{live=false;};
  },[refresh]);
  useEffect(()=>{
    let live=true;setPageLoading(true);setPageError("");setPage(null);
    request<Page>("cases",{offset:String(offset)}).then(validatePage).then(p=>{if(live)setPage(p);})
      .catch(e=>{if(live)setPageError(errText(e));}).finally(()=>{if(live)setPageLoading(false);});
    return()=>{live=false;};
  },[offset,refresh]);
  useEffect(()=>{ if(selected) document.getElementById("case-workspace")?.scrollIntoView({block:"start",behavior:"smooth"}); },[selected]);
  const reload = useCallback(()=>setRefresh(v=>v+1),[]);
  const rows = useMemo(()=> (page?.items ?? []).filter(c=>
    (priority==="all" || c.priority===priority) &&
    [c.case_id,c.priority,c.lifecycle_state,c.case_status,c.analysis_status].join(" ").toLowerCase().includes(search.trim().toLowerCase())
  ),[page,priority,search]);
  const serviceRows = ["secops-api","n8n-main","n8n-worker"].map(name=>({name,status:snapshot?.service_metrics.find(s=>s.service===name)?.scrape_status ?? "unknown"}));

  return <div className="shell">
    <aside className="sidebar">
      <a href="#overview" className="brand"><span className="brand-mark" aria-hidden="true">S</span><span>SECOPS<span className="brand-accent"> AI</span><small>OPERATIONS CONSOLE</small></span></a>
      <nav aria-label="Dashboard navigation">
        <a href="#overview">Overview</a><a href="#incidents">Incident queue</a><a href="#monitoring">Service monitoring</a>
        <a href="http://localhost:3001" target="_blank" rel="noreferrer">Grafana ↗</a>
        <a href="http://localhost:5679" target="_blank" rel="noreferrer">n8n workflows ↗</a>
      </nav>
      <div className="sidebar-footer"><span className="dot neutral"/> Synthetic lab<br/><small>Read-only access</small></div>
    </aside>
    <main>
      <header id="overview"><div><p className="eyebrow">Security operations center</p><h1>Operational overview</h1><p className="subtle">Incident intelligence and platform health</p></div><div className="header-actions"><span className="lab-badge">LAB · READ ONLY</span><button className="primary" onClick={reload} disabled={loading||pageLoading}>{loading||pageLoading?"Refreshing…":"Refresh data"}</button></div></header>
      <div className="freshness"><span>{snapshot ? "Snapshot: "+date(snapshot.observed_at) : "No live snapshot loaded"}</span><span>{loading?"Refreshing from n8n…":"Manual refresh"}</span></div>
      {snapError && <div className="notice error" role="alert">{snapError} <button onClick={reload}>Retry</button></div>}
      <section className="kpi-grid" aria-label="Incident totals">{Object.keys(labels).map(k=><article className="kpi" key={k}><p>{labels[k]}</p><strong>{typeof snapshot?.incident_totals[k]==="number"?snapshot.incident_totals[k].toLocaleString():"—"}</strong></article>)}</section>
      <section className="overview-grid">
        <Distribution name="Priority distribution" rows={(snapshot?.priority_distribution??[]).map(r=>({label:r.priority,count:r.count}))}/>
        <Distribution name="Incident lifecycle" rows={(snapshot?.lifecycle_distribution??[]).map(r=>({label:r.lifecycle_state,count:r.count}))}/>
        <section className="panel monitoring" id="monitoring"><div className="section-heading"><h2>Scrape target health</h2><span className="subtle">Prometheus</span></div>
          {serviceRows.map(r=><div className="service" key={r.name}><span><span className={`dot ${tone(r.status)}`}/>{serviceNames[r.name]}</span><Pill value={r.status}/></div>)}
          <p className="subtle">Target reachability, not end-to-end readiness.</p><a className="text-link" href="http://localhost:3001" target="_blank" rel="noreferrer">Open Grafana ↗</a>
        </section>
      </section>
      <section className="panel queue" id="incidents">
        <div className="section-heading"><div><h2>Incident queue</h2><p className="subtle">Inspect persistent cases; no response actions are enabled.</p></div><span className="subtle">{page ? `${page.items.length} loaded` : "—"}</span></div>
        <div className="filters"><label>Search this page<input value={search} onChange={e=>setSearch(e.target.value)} placeholder="Case ID, lifecycle, analysis…" /></label><label>Priority<select value={priority} onChange={e=>setPriority(e.target.value)}><option value="all">All priorities</option>{["critical","high","medium","low"].map(p=><option key={p} value={p}>{p}</option>)}</select></label></div>
        {pageError && <div className="notice error" role="alert">{pageError}</div>}
        {pageLoading && <p role="status">Loading cases…</p>}
        <div className="table-scroll"><table><thead><tr><th>Case ID</th><th>Priority</th><th>Lifecycle</th><th>AI analysis</th><th>Updated</th></tr></thead>
          <tbody>{rows.map(c=><tr key={c.case_id} className={selected===c.case_id?"selected":""}><td><button title={c.case_id} className="case-link mono" onClick={()=>setSelected(c.case_id)}>{c.case_id.slice(0,8)}…</button></td><td><Pill value={c.priority}/></td><td><Pill value={c.lifecycle_state}/></td><td>{title(c.analysis_status)}</td><td>{date(c.updated_at)}</td></tr>)}</tbody>
        </table></div>
        {!pageLoading && !pageError && rows.length===0 && <p className="subtle">No cases match this page and filter.</p>}
        <div className="pagination"><span>{page?.items?.length ? `Records ${offset+1}–${offset+page.items.length}` : `Offset ${offset}`} · filters apply to loaded page</span><div><button disabled={offset===0||pageLoading} onClick={()=>setOffset(v=>Math.max(0,v-PAGE_SIZE))}>Previous</button><button disabled={!page||page.items.length<PAGE_SIZE||pageLoading||(snapshot!==null&&typeof snapshot.incident_totals.cases==="number"&&offset+page.items.length>=snapshot.incident_totals.cases)} onClick={()=>setOffset(v=>v+PAGE_SIZE)}>Next</button></div></div>
      </section>
      {selected && <IncidentDetail key={selected+":"+refresh} caseId={selected} close={()=>setSelected(null)}/>}
      <footer>SecOps AI · Synthetic security operations lab · Read-only workflow gateway</footer>
    </main>
  </div>;
}
createRoot(document.getElementById("root")!).render(<App/>);
