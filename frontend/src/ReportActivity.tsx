import React, {useEffect, useState} from 'react';
import {Clock3} from 'lucide-react';

type Event = {seq:number; time:string; action:string};
type Props = {caseId:string; refreshKey:number; api:(path:string,options?:RequestInit)=>Promise<Response>; onView:()=>void};

export function ReportActivity({caseId,refreshKey,api,onView}:Props) {
  const [events,setEvents]=useState<Event[]|null>(null);const [error,setError]=useState('');
  useEffect(()=>{
    setEvents(null);setError('');if(!caseId)return;
    const controller=new AbortController();
    api('/api/audit/search',{method:'POST',headers:{'Content-Type':'application/json'},signal:controller.signal,body:JSON.stringify({case_id:caseId,action:'report.',limit:6})})
      .then(r=>r.json()).then(value=>{if(!controller.signal.aborted)setEvents(value.entries)})
      .catch(reason=>{if(!controller.signal.aborted)setError((reason as Error).message)});
    return ()=>controller.abort();
  },[api,caseId,refreshKey]);
  return <section className="card"><div className="card-title"><Clock3 size={19}/><h2>Recent Report Activity</h2></div>
    <p className="muted">Recorded report events for the selected case.</p>
    {!caseId&&<p className="empty">Select a case to view report activity.</p>}
    {caseId&&!events&&!error&&<p role="status" className="muted">Loading report activity…</p>}
    {error&&<p role="alert" className="error">Unable to load report activity: {error}</p>}
    {events?.map(event=><div className="activity" key={event.seq}><span className="dot"/><div><b>{event.action.replaceAll('.',' ')}</b><small>{event.time} · sequence {event.seq}</small></div></div>)}
    {events?.length===0&&<p className="empty">No report activity for this case.</p>}
    <button className="link" type="button" onClick={onView}>View Audit Logs →</button>
  </section>;
}
