import React, {useEffect, useState} from 'react';
import {BarChart3} from 'lucide-react';

type Summary = {total:number; categories:{data_type:string; count:number}[]; other_count:number};
type Props = {caseId:string; api:(path:string, options?:RequestInit)=>Promise<Response>; onView:(type:string)=>void};

export function DashboardCategories({caseId,api,onView}:Props) {
  const [summary,setSummary]=useState<Summary|null>(null);
  const [error,setError]=useState('');
  useEffect(()=>{
    setSummary(null);setError('');
    if(!caseId)return;
    const controller=new AbortController();
    api(`/api/cases/${caseId}/artifacts/summary`,{signal:controller.signal}).then(r=>r.json())
      .then(value=>{if(!controller.signal.aborted)setSummary(value)})
      .catch(reason=>{if(!controller.signal.aborted)setError((reason as Error).message)});
    return ()=>controller.abort();
  },[api,caseId]);
  const maximum=Math.max(1,...(summary?.categories.map(item=>item.count)||[]),summary?.other_count||0);
  return <section className="card"><div className="card-title"><BarChart3 size={19}/><h2>Artifact Categories Analyzed</h2><span className="card-action"><button className="link" disabled={!caseId} onClick={()=>onView('')}>View Details →</button></span></div>
    <p className="muted">Indexed records in completed runs for the selected case. Counts can include repeated processing of the same evidence.</p>
    {!caseId&&<p className="empty">Select a case to see its artifact categories.</p>}
    {caseId&&!summary&&!error&&<p role="status" className="muted">Loading artifact counts…</p>}
    {error&&<p role="alert" className="error">Unable to load artifact counts: {error}</p>}
    {summary?.total===0&&<p className="empty">No parsed records for this case.</p>}
    {summary&&summary.total>0&&<div className="category-chart" aria-label="Artifact categories">
      {summary.categories.map(item=><button className="category-row" type="button" key={item.data_type} onClick={()=>onView(item.data_type)} aria-label={`Show ${item.count} ${item.data_type} records`}>
        <span>{item.data_type.replaceAll('_',' ')}</span><span className="category-track"><span className="category-bar" style={{width:`${item.count/maximum*100}%`}}/></span><b>{item.count.toLocaleString()} <small>({(item.count/summary.total*100).toFixed(1)}%)</small></b>
      </button>)}
      {summary.other_count>0&&<div className="category-row"><span>Other types</span><span className="category-track"><span className="category-bar other" style={{width:`${summary.other_count/maximum*100}%`}}/></span><b>{summary.other_count.toLocaleString()} <small>({(summary.other_count/summary.total*100).toFixed(1)}%)</small></b></div>}
      <p className="muted">{summary.total.toLocaleString()} total indexed records.</p>
    </div>}
  </section>;
}
