import React, {useState} from 'react';

type Evidence = {id:string; name:string};
type Props = {caseId:string; evidence:Evidence[]; enabled:boolean; api:(path:string,options?:RequestInit)=>Promise<Response>; onFinished:()=>void};
export function OrcProcessing({caseId,evidence,enabled,api,onFinished}:Props) {
  const [evidenceId,setEvidenceId]=useState('');
  const [host,setHost]=useState('');
  const [orcId,setOrcId]=useState('');
  const [start,setStart]=useState('');
  const [busy,setBusy]=useState(false);
  const [status,setStatus]=useState('');
  const [error,setError]=useState('');
  async function submit(event:React.FormEvent) {
    event.preventDefault();setBusy(true);setError('');setStatus('');
    try {
      const result=await api(`/api/cases/${caseId}/processing/orc-evtx`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({evidence_id:evidenceId,host,orc_id:orcId,collection_start:start})}).then(r=>r.json());
      setStatus(`Completed run ${result.id}: ${result.record_count} event records.`);onFinished();
    } catch(e) {setError((e as Error).message);onFinished()} finally {setBusy(false)}
  }
  return <section className="card section-gap"><h3>Process DFIR-ORC Event Logs</h3>
    <p className="muted">Select a registered, unencrypted DFIR-ORC 7z archive. This operation uses a fixed EVTX mapping and a bounded worker; it does not process arbitrary ORC artifacts or outcome-file paths.</p>
    <p className="muted">The host, ORC identifier, and collection start are investigator-supplied statements. Copy them from your acquisition records and verify them independently.</p>
    <form className="investigation-form" onSubmit={submit}>
      <label>Archive<select aria-label="ORC archive" required value={evidenceId} onChange={e=>setEvidenceId(e.target.value)}><option value="">Select registered evidence</option>{evidence.map(item=><option value={item.id} key={item.id}>{item.name} ({item.id.slice(0,8)})</option>)}</select></label>
      <label>Host identifier<input aria-label="ORC host" required pattern="[A-Za-z0-9_.-]{1,64}" maxLength={64} value={host} onChange={e=>setHost(e.target.value)}/></label>
      <label>ORC collection UUID<input aria-label="ORC collection UUID" required maxLength={64} placeholder="00000000-0000-0000-0000-000000000000" value={orcId} onChange={e=>setOrcId(e.target.value)}/></label>
      <label>Collection start with timezone<input aria-label="ORC collection start" required maxLength={40} placeholder="2024-01-01T00:00:00Z" value={start} onChange={e=>setStart(e.target.value)}/></label>
      <button className="primary" disabled={!enabled||!caseId||!evidenceId||busy}>{busy?'Processing ORC archive…':'Process ORC Event Logs'}</button>
      {!enabled&&<p className="muted">Configure an updated native OGRE worker image first.</p>}
    </form>{status&&<p role="status">{status}</p>}{error&&<p role="alert" className="error">{error}</p>}
  </section>;
}
