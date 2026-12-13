import {useEffect, useState} from 'react';
import {Layers} from 'lucide-react';

type Summary = {total:number;categories:{data_type:string;count:number}[];other_count:number};
type Props = {caseId:string;api:(path:string,options?:RequestInit)=>Promise<Response>;onView:(type:string)=>void};

export function CaseArtifactSummary({caseId,api,onView}:Props) {
  const [summary,setSummary]=useState<Summary|null>(null);
  const [error,setError]=useState('');
  useEffect(()=>{
    setSummary(null);setError('');
    if(!caseId)return;
    const controller=new AbortController();
    api(`/api/cases/${caseId}/artifacts/summary`,{signal:controller.signal}).then(response=>response.json())
      .then(result=>{if(!controller.signal.aborted)setSummary(result)})
      .catch(reason=>{if(!controller.signal.aborted)setError((reason as Error).message)});
    return ()=>controller.abort();
  },[api,caseId]);
  return <section className="card case-artifact-summary">
    <div className="card-title"><Layers size={19}/><h2>Analyzed Artifact Types</h2><span className="card-action"><button className="link" onClick={()=>onView('')}>View All →</button></span></div>
    {!summary&&!error&&<p className="muted" role="status">Loading indexed records…</p>}
    {error&&<p className="error" role="alert">Unable to load artifact counts: {error}</p>}
    {summary&&summary.total===0&&<p className="empty">No completed parser records for this case.</p>}
    {summary&&summary.total>0&&<><table><thead><tr><th>Artifact type</th><th>Indexed records</th><th>Inspect</th></tr></thead><tbody>
      {summary.categories.map(item=><tr key={item.data_type}><td>{item.data_type.replaceAll('_',' ')}</td><td>{item.count.toLocaleString()}</td><td><button className="link" aria-label={`Inspect ${item.data_type} records`} onClick={()=>onView(item.data_type)}>Open →</button></td></tr>)}
      {summary.other_count>0&&<tr><td>Other types</td><td>{summary.other_count.toLocaleString()}</td><td>—</td></tr>}
    </tbody></table><p className="muted">{summary.total.toLocaleString()} indexed records in completed runs. Reprocessing can count records again.</p></>}
  </section>;
}
