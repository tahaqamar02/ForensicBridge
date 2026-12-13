import React, {useEffect, useState} from 'react';

type Evidence = {id:string; name:string; derivation?:{parent_evidence_id:string; member_name:string; member_index:number}|null};
type Run = {id:string; parser:string; status:string; created_at:string; finished_at:string|null; record_count:number|null; error:string|null; context?:{mode:string; collection_id?:string; host?:string}|null};
type Props = {
  caseId:string;
  selected:Evidence;
  items:Evidence[];
  api:(path:string, options?:RequestInit)=>Promise<Response>;
  onSelect:(id:string)=>void;
};

export function EvidenceRelations({caseId, selected, items, api, onSelect}:Props) {
  const [runs,setRuns] = useState<{runs:Run[];truncated:boolean}|null>(null);
  const [error,setError] = useState('');
  const parent = items.find(item => item.id === selected.derivation?.parent_evidence_id);
  const children = items.filter(item => item.derivation?.parent_evidence_id === selected.id);

  useEffect(() => {
    const controller = new AbortController();
    api(`/api/cases/${caseId}/evidence/${selected.id}/processing`, {signal:controller.signal})
      .then(response=>response.json())
      .then(data=>{if(!controller.signal.aborted)setRuns(data)})
      .catch(error=>{if(!controller.signal.aborted)setError(error.message)});
    return ()=>controller.abort();
  }, [api,caseId,selected.id]);

  return <>
    <div className="notes-head"><h4>Related Evidence</h4></div>
    {parent && <p>Parent archive · <button className="link" onClick={()=>onSelect(parent.id)}>{parent.name}</button></p>}
    {!parent && selected.derivation && <p className="muted">Parent evidence is unavailable in this case.</p>}
    {children.map(item=><div className="activity" key={item.id}><div><b>{item.derivation?.member_name}</b><small>ZIP member {item.derivation?.member_index}</small></div><button className="link history-open" onClick={()=>onSelect(item.id)}>Inspect {item.name}</button></div>)}
    {!parent && !selected.derivation && !children.length && <p className="muted">No registered parent or derived members.</p>}
    <div className="notes-head"><h4>Processing History</h4></div>
    {error && <p className="error" role="alert">{error}</p>}
    {!runs && !error && <p role="status">Loading processing history…</p>}
    {runs?.runs.length===0 && <p className="muted">No parser runs for this evidence.</p>}
    {runs?.runs.map(run=><div className="activity" key={run.id}><div><b>{run.parser} · {run.status}</b><small>{new Date(run.created_at).toLocaleString()} · {run.record_count ?? '—'} records · Run {run.id}</small>{run.context?.mode==='folder'&&<small>Folder collection {run.context.collection_id} · Host supplied by investigator: {run.context.host}</small>}{run.error&&<small>{run.error}</small>}</div></div>)}
    {runs?.truncated && <p className="muted">Showing the 100 most recent parser runs.</p>}
  </>;
}
