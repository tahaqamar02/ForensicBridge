import {useEffect, useState} from 'react';
import {Clock3, ShieldCheck} from 'lucide-react';

type Entry = {seq:number; time:string; action:string; case_id:string|null};
type Check = {valid:boolean; entries_checked:number; first_invalid_sequence?:number; limitation?:string};
type Props = {api:(path:string,options?:RequestInit)=>Promise<Response>; refreshKey:number; onView:()=>void};

export function AuditSummary({api,refreshKey,onView}:Props) {
  const [entries,setEntries]=useState<Entry[]|null>(null);
  const [check,setCheck]=useState<Check|null>(null);
  const [error,setError]=useState('');
  useEffect(()=>{
    const controller=new AbortController();setEntries(null);setCheck(null);setError('');
    Promise.all([api('/api/audit?limit=5',{signal:controller.signal}).then(response=>response.json()),
      api('/api/audit/verify',{signal:controller.signal}).then(response=>response.json())])
      .then(([recent,integrity])=>{if(!controller.signal.aborted){setEntries(recent);setCheck(integrity)}})
      .catch(reason=>{if(!controller.signal.aborted)setError((reason as Error).message)});
    return ()=>controller.abort();
  },[api,refreshKey]);
  return <div className="reports-audit-summary">
    <section className="card"><div className="card-title"><Clock3 size={19}/><h2>Recent Audit Events</h2></div>
      {error&&<p role="alert" className="error">Unable to load audit events: {error}</p>}
      {!entries&&!error&&<p role="status" className="muted">Loading audit events…</p>}
      {entries?.map(entry=><div className="activity" key={entry.seq}><span className="dot"/><div><b>{entry.action.replaceAll('.',' ')}</b><small>{entry.time} · {entry.case_id?'Case '+entry.case_id.slice(0,8):'System'}</small></div></div>)}
      {entries?.length===0&&<p className="empty">No recorded audit events.</p>}
      <button className="link" type="button" onClick={onView}>View All Audit Logs →</button>
    </section>
    <section className="card"><div className="card-title"><ShieldCheck size={19}/><h2>Integrity of Logs</h2></div>
      {!check&&!error&&<p role="status" className="muted">Verifying audit chain…</p>}
      {check&&<><p className={check.valid?'audit-valid':'audit-invalid'}>{check.valid?'Verified':'Verification failed'}</p>
        <div className="kv"><span>Hash algorithm</span><b>SHA-256</b></div>
        <div className="kv"><span>Entries checked</span><b>{check.entries_checked}</b></div>
        {!check.valid&&<p role="alert" className="error">First invalid sequence: {check.first_invalid_sequence??'unknown'}</p>}
        {check.limitation&&<p className="muted">{check.limitation}</p>}</>}
      <button className="link" type="button" onClick={onView}>Verify or export a checkpoint →</button>
    </section>
  </div>;
}
