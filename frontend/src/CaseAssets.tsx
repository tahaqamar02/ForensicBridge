import React, {useEffect, useState} from 'react';

type Asset = {id:string; name:string; kind:string; details:string; status:string};
type Props = {caseId:string; api:(path:string, options?:RequestInit)=>Promise<Response>; onChanged:()=>void};

export function CaseAssets({caseId, api, onChanged}:Props) {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [name, setName] = useState('');
  const [kind, setKind] = useState('host');
  const [details, setDetails] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const endpoint = `/api/cases/${caseId}/assets`;
  useEffect(()=>{
    const controller = new AbortController();
    api(endpoint, {signal:controller.signal}).then(r=>r.json()).then(setAssets)
      .catch(e=>{if (!controller.signal.aborted) setError((e as Error).message)})
      .finally(()=>{if (!controller.signal.aborted) setLoading(false)});
    return ()=>controller.abort();
  }, [api, endpoint]);
  async function add(event:React.FormEvent) {
    event.preventDefault(); setBusy(true); setError('');
    try {
      const asset = await api(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,kind,details})}).then(r=>r.json());
      setAssets(current=>[...current,asset]); setName(''); setDetails(''); onChanged();
    } catch(e) {setError((e as Error).message)} finally {setBusy(false)}
  }
  async function toggle(asset:Asset) {
    setBusy(true); setError('');
    try {
      const updated = await api(`${endpoint}/${asset.id}/status`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({status:asset.status==='active'?'archived':'active'})}).then(r=>r.json());
      setAssets(current=>current.map(item=>item.id===updated.id?updated:item)); onChanged();
    } catch(e) {setError((e as Error).message)} finally {setBusy(false)}
  }
  return <div>
    <h4>Associated Hosts and Devices</h4>
    <p className="muted">Recorded by the investigator; evidence associations are recorded separately.</p>
    {loading ? <p>Loading inventory…</p> : assets.length ? assets.map(asset=><div className="activity" key={asset.id}><div><b>{asset.name}</b><small>{asset.kind} · {asset.status}</small>{asset.details&&<small>{asset.details}</small>}</div><button className="link history-open" disabled={busy} onClick={()=>void toggle(asset)}>{asset.status==='active'?'Archive':'Reactivate'}</button></div>) : <p className="muted">No hosts or devices recorded.</p>}
    <details className="case-asset-add"><summary>Add Host or Device</summary><form className="artifact-annotation-form" onSubmit={add}>
      <label>Name<input aria-label="Host or device name" value={name} onChange={e=>setName(e.target.value)} maxLength={200} required /></label>
      <label>Type<select aria-label="Host or device type" value={kind} onChange={e=>setKind(e.target.value)}><option value="host">Host</option><option value="device">Device</option></select></label>
      <label>Details<textarea aria-label="Host or device details" value={details} onChange={e=>setDetails(e.target.value)} maxLength={2000}/></label>
      <button className="secondary compact" disabled={busy||!name.trim()}>Add Host or Device</button>
    </form></details>
    {error&&<p className="error" role="alert">{error}</p>}
  </div>;
}
