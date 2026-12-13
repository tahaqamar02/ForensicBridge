import React, {useEffect, useState} from 'react';

type Claim = {id:string; sequence:number; sha256:string; matches_registration:boolean; note:string; recorded_at:string};
type Props = {caseId:string; evidenceId:string; api:(path:string,options?:RequestInit)=>Promise<Response>; onSaved:()=>void};
export function AcquisitionHashes({caseId,evidenceId,api,onSaved}:Props) {
  const [claims,setClaims]=useState<Claim[]|null>(null);
  const [hash,setHash]=useState('');const [note,setNote]=useState('');
  const [busy,setBusy]=useState(false);const [error,setError]=useState('');
  const endpoint=`/api/cases/${caseId}/evidence/${evidenceId}/acquisition-hashes`;
  useEffect(()=>{
    const controller=new AbortController();
    api(endpoint,{signal:controller.signal}).then(r=>r.json()).then(data=>{if(!controller.signal.aborted)setClaims(data)})
      .catch(e=>{if(!controller.signal.aborted)setError((e as Error).message)});
    return ()=>controller.abort();
  },[api,endpoint]);
  async function save(event:React.FormEvent) {
    event.preventDefault();setBusy(true);setError('');
    try {
      const claim=await api(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sha256:hash,note})}).then(r=>r.json());
      setClaims(current=>[claim,...(current||[])]);setHash('');setNote('');onSaved();
    } catch(e) {setError((e as Error).message)} finally {setBusy(false)}
  }
  return <div><h4>Acquisition Hash Claims</h4>
    <p className="muted">These hashes are investigator-supplied claims compared with the registration hash. A match does not verify the currently stored bytes or authenticate acquisition.</p>
    {!claims&&!error&&<p role="status">Loading hash claims…</p>}
    {claims?.length===0&&<p className="muted">No acquisition hash claims recorded.</p>}
    {claims?.map(claim=><div className="activity" key={claim.id}><div><b>Claim {claim.sequence} · {claim.matches_registration?'Matches registration hash':'Mismatch with registration hash'}</b><small>{claim.sha256}</small><small>{new Date(claim.recorded_at).toLocaleString()}{claim.note?` · ${claim.note}`:''}</small></div></div>)}
    <form className="artifact-annotation-form" onSubmit={save}><label>Claimed acquisition SHA-256<input aria-label="Claimed acquisition SHA-256" required pattern="[0-9a-fA-F]{64}" maxLength={64} value={hash} onChange={e=>setHash(e.target.value)}/></label><label>Claim note<input aria-label="Acquisition hash claim note" maxLength={2000} value={note} onChange={e=>setNote(e.target.value)}/></label><button className="secondary compact" disabled={busy}>Record Hash Claim</button></form>
    {error&&<p className="error" role="alert">{error}</p>}
  </div>;
}
