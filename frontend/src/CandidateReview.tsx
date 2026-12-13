import React, {useEffect, useState} from 'react';

type Candidate = {title:string; narrative:string; evidence_ids:string[]; record_ids:string[]};
type Evidence = {id:string; name:string; category:string; source:string; host:string; sha256:string; integrity:string};
type RecordDetail = {id:string; evidence_id:string; run_id:string; data_type:string; output_file:string; line:number; raw_json:string};
type Citation = {record_id:string; role:'supporting'|'contradictory'; note:string; evidence_id:string; data_type:string; output_file:string; line:number};
type Props = {candidate:Candidate; caseId:string; evidence:Evidence[]; api:(path:string,options?:RequestInit)=>Promise<Response>; onCancel:()=>void; onContinue:(evidenceIds:string[],refs:Citation[])=>void};
type Decision = 'supporting'|'contradictory'|'omit';

export function CandidateReview({candidate,caseId,evidence,api,onCancel,onContinue}:Props) {
  const [records,setRecords] = useState<RecordDetail[]|null>(null);
  const [decisions,setDecisions] = useState<Record<string,Decision>>({});
  const [evidenceIds,setEvidenceIds] = useState<string[]>([]);
  const [confirmed,setConfirmed] = useState(false);
  const [error,setError] = useState('');
  useEffect(()=>{
    const controller=new AbortController();
    Promise.all(candidate.record_ids.map(id=>api(`/api/cases/${caseId}/artifacts/${id}`,{signal:controller.signal}).then(r=>r.json())))
      .then(data=>{if(!controller.signal.aborted)setRecords(data)})
      .catch(e=>{if(!controller.signal.aborted)setError((e as Error).message)});
    return ()=>controller.abort();
  },[api,caseId,candidate]);
  const selectedEvidence = candidate.evidence_ids.map(id=>evidence.find(item=>item.id===id)).filter((item):item is Evidence=>Boolean(item));
  const allDecided = records!==null && records.every(record=>Boolean(decisions[record.id]));
  const hasSupport = evidenceIds.length>0 || Boolean(records?.some(record=>decisions[record.id]==='supporting'));
  function proceed() {
    if(!records || !allDecided || !hasSupport || !confirmed) return;
    const refs:Citation[] = records.flatMap(record=>{
      const role=decisions[record.id];
      return role==='supporting'||role==='contradictory' ? [{record_id:record.id,role,note:'',evidence_id:record.evidence_id,data_type:record.data_type,output_file:record.output_file,line:record.line}] : [];
    });
    onContinue(evidenceIds,refs);
  }
  return <div className="overlay" onMouseDown={onCancel}><div className="dialog candidate-dialog" role="dialog" aria-modal="true" aria-labelledby="candidate-review-title" onMouseDown={e=>e.stopPropagation()}>
    <div className="dialog-head"><h2 id="candidate-review-title">Review AI Candidate</h2><button className="icon-btn" aria-label="Close candidate review" onClick={onCancel}>×</button></div>
    <h3>{candidate.title}</h3><p>{candidate.narrative}</p>
    <p className="muted">AI citations are leads for review. Inspect the original records and choose how each relates to the proposed finding.</p>
    {candidate.evidence_ids.length>0&&<fieldset><legend>Evidence cited by the model</legend><p className="muted">Select any evidence items you have reviewed and want to include.</p>
      {selectedEvidence.map(item=><label className="candidate-evidence" key={item.id}><span><input type="checkbox" checked={evidenceIds.includes(item.id)} onChange={e=>setEvidenceIds(current=>e.target.checked?[...current,item.id]:current.filter(id=>id!==item.id))}/> <b>{item.name}</b> · {item.category}</span><small>Evidence {item.id} · Host {item.host||'not provided'} · Integrity {item.integrity}</small><small>Source: {item.source||'not provided'} · SHA-256: {item.sha256}</small></label>)}
      {selectedEvidence.length!==candidate.evidence_ids.length&&<p role="alert" className="error">Some cited evidence is unavailable in this case.</p>}
    </fieldset>}
    <fieldset><legend>Records cited by the model</legend>
      {!records&&!error&&<p role="status">Loading cited records…</p>}{error&&<p role="alert" className="error">Unable to load cited records: {error}</p>}
      {records?.length===0&&<p className="muted">The candidate did not cite parsed records.</p>}
      {records?.map(record=><div className="citation candidate-record" key={record.id}><b>{record.data_type}</b><small>Evidence {record.evidence_id} · Run {record.run_id} · {record.output_file}:{record.line} · Record {record.id}</small><details><summary>Inspect source record</summary><pre className="report-preview">{record.raw_json}</pre></details><label>Classification<select aria-label={`Classification for record ${record.id}`} required value={decisions[record.id]||''} onChange={e=>setDecisions({...decisions,[record.id]:e.target.value as Decision})}><option value="">Select a classification</option><option value="supporting">Supporting</option><option value="contradictory">Contradictory</option><option value="omit">Omit</option></select></label></div>)}
    </fieldset>
    <label className="consent"><input type="checkbox" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/> I reviewed the selected evidence and the classification of each cited record.</label>
    <p className="muted">Include at least one evidence item or supporting record. The finding will remain pending review.</p>
    <div className="dialog-actions"><button className="secondary" onClick={onCancel}>Cancel</button><button className="primary" disabled={!confirmed||!allDecided||!hasSupport||Boolean(error)} onClick={proceed}>Continue to Finding</button></div>
  </div></div>;
}
