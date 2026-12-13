import React, {useState} from 'react';

type Evidence = {id:string; name:string};
type Props = {caseId:string; evidence:Evidence[]; enabled:boolean; api:(path:string, options?:RequestInit)=>Promise<Response>; onFinished:()=>void};
type Parser = 'evtx'|'prefetch';

export function FolderProcessing({caseId,evidence,enabled,api,onFinished}:Props) {
  const [selection,setSelection] = useState<Record<string,Parser>>({});
  const [host,setHost] = useState('');
  const [busy,setBusy] = useState(false);
  const [message,setMessage] = useState('');
  const [error,setError] = useState('');
  const selected = evidence.filter(item=>selection[item.id]);
  async function submit(event:React.FormEvent) {
    event.preventDefault(); setBusy(true); setMessage(''); setError('');
    try {
      const response = await api(`/api/cases/${caseId}/processing/folder`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({host,entries:selected.map(item=>({evidence_id:item.id,parser:selection[item.id]}))})});
      const result = await response.json();
      setMessage(`Completed ${result.runs.length} item(s). Each item has its own processing history and evidence references.`);
      setSelection({}); onFinished();
    } catch (e) {setError((e as Error).message); onFinished()} finally {setBusy(false)}
  }
  return <section className="card section-gap">
    <h3>Process a Collection</h3>
    <p className="muted">Select up to 20 registered EVTX or Prefetch items from one host. The native DFIR-OGRE folder command processes them together; select the correct parser for each item. Requires a folder-capable worker image.</p>
    {!evidence.length && <p className="muted">Select a case with registered evidence.</p>}
    <form className="investigation-form" onSubmit={submit}>
      {evidence.map(item=><div className="kv folder-entry" key={item.id}><label><input type="checkbox" checked={Boolean(selection[item.id])} disabled={busy||(!selection[item.id]&&selected.length>=20)} onChange={e=>setSelection(current=>{const next={...current}; if(e.target.checked)next[item.id]='evtx'; else delete next[item.id]; return next})}/> {item.name} ({item.id.slice(0,8)})</label>{selection[item.id]&&<select aria-label={`Parser for ${item.name} ${item.id.slice(0,8)}`} value={selection[item.id]} onChange={e=>setSelection({...selection,[item.id]:e.target.value as Parser})}><option value="evtx">EVTX</option><option value="prefetch">Prefetch</option></select>}</div>)}
      <label>Collection host<input aria-label="Collection host" required pattern="[A-Za-z0-9_.-]{1,64}" maxLength={64} value={host} onChange={e=>setHost(e.target.value)}/></label>
      <button className="primary" disabled={!enabled||!caseId||!selected.length||busy}>{busy?'Processing collection…':'Process Collection'}</button>
      {!enabled&&<p className="muted">Configure the native OGRE worker image first.</p>}
    </form>
    {message&&<p role="status">{message}</p>}{error&&<p role="alert" className="error">{error}</p>}
  </section>;
}
