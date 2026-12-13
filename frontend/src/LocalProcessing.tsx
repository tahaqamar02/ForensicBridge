import React, {useState} from 'react';

type Evidence = {id:string; name:string};
type Props = {caseId:string; evidence:Evidence[]; api:(path:string,options?:RequestInit)=>Promise<Response>; onFinished:()=>void};

const PARSERS: [string, string][] = [
  ['pcap', 'Network capture (pcap / pcapng)'],
  ['disk_image', 'Raw disk image (MBR / GPT partitions)'],
  ['lnk', 'Windows shortcut (LNK)'],
  ['memory', 'Memory image (triage)'],
];

export function LocalProcessing({caseId,evidence,api,onFinished}:Props) {
  const [evidenceId,setEvidenceId]=useState('');
  const [host,setHost]=useState('');
  const [parser,setParser]=useState('pcap');
  const [busy,setBusy]=useState(false);
  const [status,setStatus]=useState('');
  const [error,setError]=useState('');
  async function submit(event:React.FormEvent) {
    event.preventDefault();setBusy(true);setError('');setStatus('');
    try {
      const response=await api(`/api/cases/${caseId}/processing/local`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({evidence_id:evidenceId,host,parser})});
      if(!response.ok){const detail=await response.json().catch(()=>({detail:'Processing failed'}));throw new Error(detail.detail||'Processing failed')}
      const result=await response.json();
      setStatus(`Completed run ${result.id}: ${result.record_count} records.`);onFinished();
    } catch(e) {setError((e as Error).message);onFinished()} finally {setBusy(false)}
  }
  return <section className="card section-gap"><h3>Built-in Evidence Parsers</h3>
    <p className="muted">Parse evidence formats the DFIR-OGRE engine does not handle: network captures, raw disk images, Windows shortcuts and memory-image triage. These run in a resource-limited subprocess, not an OS sandbox; use trusted or synthetic test material.</p>
    <p className="muted">The host is an investigator-supplied label, not verified acquisition metadata. The stored evidence SHA-256 is checked before and after parsing. Memory deep analysis (process/network listing) additionally requires Volatility 3 with OS-matched symbols; triage reports the dump format and size.</p>
    <form className="investigation-form" onSubmit={submit}>
      <label>Parser<select aria-label="Built-in parser" value={parser} onChange={e=>setParser(e.target.value)}>{PARSERS.map(([id,label])=><option value={id} key={id}>{label}</option>)}</select></label>
      <label>Evidence<select aria-label="Built-in parser evidence" required value={evidenceId} onChange={e=>setEvidenceId(e.target.value)}><option value="">Select registered evidence</option>{evidence.map(item=><option value={item.id} key={item.id}>{item.name} ({item.id.slice(0,8)})</option>)}</select></label>
      <label>Host identifier<input aria-label="Built-in parser host" required pattern="[A-Za-z0-9_.-]{1,64}" maxLength={64} placeholder="e.g. HOST01" value={host} onChange={e=>setHost(e.target.value)}/></label>
      <button className="primary" disabled={!caseId||!evidenceId||busy}>{busy?'Processing…':'Run Built-in Parser'}</button>
    </form>{status&&<p role="status">{status}</p>}{error&&<p role="alert" className="error">{error}</p>}
  </section>;
}
