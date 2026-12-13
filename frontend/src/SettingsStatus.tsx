import {useEffect, useState} from 'react';
import {Database, ShieldCheck} from 'lucide-react';

type Capabilities = {parsers:{name:string; configured:boolean}[];
  collection_modes:{name:string; configured:boolean}[]; max_concurrent_workers:number;
  max_evidence_bytes:number; evidence_hash_algorithm:string; note:string};
type AuditCheck = {valid:boolean; entries_checked:number; first_invalid_sequence?:number; limitation?:string};
type Props = {api:(path:string,options?:RequestInit)=>Promise<Response>; onMcp:()=>void; onAudit:()=>void};

export function SettingsStatus({api,onMcp,onAudit}:Props) {
  const [capabilities,setCapabilities]=useState<Capabilities|null>(null);
  const [audit,setAudit]=useState<AuditCheck|null>(null);
  const [error,setError]=useState('');
  const [revision,setRevision]=useState(0);
  useEffect(()=>{
    const controller=new AbortController();setError('');
    Promise.all([api('/api/processing/capabilities',{signal:controller.signal}).then(response=>response.json()),
      api('/api/audit/verify',{signal:controller.signal}).then(response=>response.json())])
      .then(([configuration,integrity])=>{if(!controller.signal.aborted){setCapabilities(configuration);setAudit(integrity)}})
      .catch(reason=>{if(!controller.signal.aborted)setError((reason as Error).message)});
    return ()=>controller.abort();
  },[api,revision]);
  const configured=capabilities?.parsers.filter(parser=>parser.configured).map(parser=>parser.name)||[];
  const collections=capabilities?.collection_modes.filter(mode=>mode.configured).map(mode=>mode.name.replaceAll('_',' '))||[];
  return <>
    <section className="card"><div className="card-title"><Database size={19}/><h2>Forensic Engine & Evidence</h2></div>
      {!capabilities&&!error&&<p role="status">Loading engine configuration…</p>}
      {error&&<p role="alert" className="error">Unable to load settings status: {error}</p>}
      {capabilities&&<><div className="kv"><span>Restricted worker</span><b>{configured.length?'Configured':'Not configured'}</b></div>
        <div className="kv"><span>Parser mappings</span><b>{configured.length?configured.join(', '):'—'}</b></div>
        <div className="kv"><span>Collection modes</span><b>{collections.length?collections.join(', '):'—'}</b></div>
        <div className="kv"><span>Concurrent workers</span><b>{capabilities.max_concurrent_workers}</b></div>
        <div className="kv"><span>Maximum evidence item</span><b>{(capabilities.max_evidence_bytes/1024**3).toFixed(0)} GiB</b></div>
        <div className="kv"><span>Evidence hash</span><b>{capabilities.evidence_hash_algorithm}</b></div>
        <p className="muted">{capabilities.note}</p></>}
      <p className="muted">Worker image and parser installation are deployment settings. Update the trusted Docker image and restart the app to change them.</p>
      <button type="button" className="secondary compact" onClick={onMcp}>Inspect MCP server</button>
    </section>
    <section className="card"><div className="card-title"><ShieldCheck size={19}/><h2>Security Controls & Audit</h2></div>
      {!audit&&!error&&<p role="status">Verifying audit chain…</p>}
      {audit&&<><div className="kv"><span>Audit chain</span><b className={audit.valid?'audit-valid-inline':'audit-invalid-inline'}>{audit.valid?'Verified':'Verification failed'}</b></div>
        <div className="kv"><span>Entries checked</span><b>{audit.entries_checked}</b></div>
        {!audit.valid&&<p role="alert" className="error">First invalid sequence: {audit.first_invalid_sequence??'unknown'}</p>}
        {audit.limitation&&<p className="muted">{audit.limitation}</p>}</>}
      <div className="kv"><span>API access</span><b>Shared local bearer token</b></div>
      <div className="kv"><span>Model data transfer</span><b>Explicit consent per run</b></div>
      <div className="kv"><span>Agent parser access</span><b>Exact case, evidence, parser and host approval</b></div>
      <p className="muted">A shared token does not provide individual user identities or case-level user permissions.</p>
      <div className="preview-actions"><button type="button" className="secondary compact" onClick={()=>setRevision(value=>value+1)}>Refresh checks</button><button type="button" className="secondary compact" onClick={onAudit}>Open audit logs</button></div>
    </section>
  </>;
}
