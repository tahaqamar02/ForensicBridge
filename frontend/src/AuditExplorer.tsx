import React, {useEffect, useState} from 'react';

type AuditEntry = {seq:number; time:string; action:string; case_id:string|null; details:string};
type Page = {entries:AuditEntry[]; next_before:number|null};
type Filters = {case_id:string; system_only:boolean; action:string; query:string};
type Props = {cases:{id:string; title:string}[]; api:(path:string,options?:RequestInit)=>Promise<Response>; refreshKey:number; title?:string; compact?:boolean};

function auditResult(details:string):string {
  try {
    const value=JSON.parse(details) as Record<string,unknown>;
    for(const key of ['result','status','valid','match']) {
      const result=value[key];
      if(typeof result==='string'||typeof result==='boolean')return String(result);
    }
  } catch { /* Old audit details can be plain text. */ }
  return '—';
}

export function AuditExplorer({cases,api,refreshKey,title='Investigation Activity',compact=false}:Props) {
  const [scope,setScope]=useState('all');const [action,setAction]=useState('');const [query,setQuery]=useState('');
  const [filters,setFilters]=useState<Filters>({case_id:'',system_only:false,action:'',query:''});
  const [cursor,setCursor]=useState<number|null>(null);const [history,setHistory]=useState<(number|null)[]>([]);
  const [page,setPage]=useState<Page|null>(null);const [loading,setLoading]=useState(false);const [error,setError]=useState('');const [revision,setRevision]=useState(0);
  useEffect(()=>{
    const controller=new AbortController();setLoading(true);setError('');
    api('/api/audit/search',{method:'POST',headers:{'Content-Type':'application/json'},signal:controller.signal,
      body:JSON.stringify({...filters,before_sequence:cursor,limit:compact?5:100})}).then(r=>r.json())
      .then(data=>{if(!controller.signal.aborted)setPage(data)})
      .catch(e=>{if(!controller.signal.aborted){setPage(null);setError((e as Error).message)}})
      .finally(()=>{if(!controller.signal.aborted)setLoading(false)});
    return ()=>controller.abort();
  },[api,filters,cursor,refreshKey,revision,compact]);
  function apply(event:React.FormEvent) {
    event.preventDefault();setCursor(null);setHistory([]);setPage(null);
    setFilters({case_id:scope==='all'||scope==='system'?'':scope,system_only:scope==='system',action,query});
  }
  return <section className={`card${compact?' audit-compact':''}`}><h3>{title}</h3>
    <form className="audit-filters" onSubmit={apply}>
      <label>Case<select aria-label="Audit case filter" value={scope} onChange={e=>setScope(e.target.value)}><option value="all">All cases and system</option><option value="system">System only</option>{cases.map(c=><option key={c.id} value={c.id}>{c.title}</option>)}</select></label>
      <label>Action contains<input aria-label="Audit action filter" maxLength={100} value={action} onChange={e=>setAction(e.target.value)}/></label>
      <label>Search<input aria-label="Search audit history" maxLength={256} value={query} onChange={e=>setQuery(e.target.value)} placeholder="Search action, details, time or ID"/></label>
      <button className="secondary compact" disabled={loading}>Apply Filters</button><button type="button" className="secondary compact" disabled={loading} onClick={()=>setRevision(value=>value+1)}>Refresh</button>
    </form>
    <p className="muted">Times are recorded in UTC. Pages follow sequence numbers; newer activity appears when you refresh the first page.</p>
    {error&&<p className="error" role="alert">{error}</p>}{loading&&<p role="status">Loading audit history…</p>}
    {compact?<table><thead><tr><th>Seq.</th><th>Time (UTC)</th><th>Action</th><th>Case</th><th>Result</th></tr></thead><tbody>{page?.entries.map(entry=><tr key={entry.seq}><td>{entry.seq}</td><td>{entry.time.replace('T',' ').slice(0,19)}</td><td>{entry.action}</td><td title={entry.case_id||undefined}>{entry.case_id?.slice(0,8)||'System'}</td><td>{auditResult(entry.details)}</td></tr>)}</tbody></table>
      :<table><thead><tr><th>Sequence</th><th>Time (UTC)</th><th>Action</th><th>Case</th><th>Details</th></tr></thead><tbody>{page?.entries.map(entry=><tr key={entry.seq}><td>{entry.seq}</td><td>{entry.time}</td><td>{entry.action}</td><td>{entry.case_id||'System'}</td><td className="detail">{entry.details}</td></tr>)}</tbody></table>}
    {page&&!page.entries.length&&!loading&&<p className="muted">No audit events match these filters.</p>}
    <div className="preview-actions"><button className="secondary compact" disabled={loading||!history.length} onClick={()=>{setCursor(history[history.length-1]);setHistory(history.slice(0,-1))}}>Previous</button><span>Page {history.length+1}</span><button className="secondary compact" disabled={loading||page?.next_before==null} onClick={()=>{if(page?.next_before!=null){setHistory([...history,cursor]);setCursor(page.next_before)}}}>Next</button></div>
  </section>;
}
