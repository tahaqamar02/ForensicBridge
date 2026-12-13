import React, {useState} from 'react';

export type ProcessingApproval = {evidence_id:string; parser:string; host:string};
const parsers = [
  ['evtx','Windows Event Log'], ['srum','SRUM database'], ['prefetch','Windows Prefetch'],
  ['firefox_history','Firefox history'], ['registry_search','Registry search history'],
  ['ntfs_info','NTFSInfo collection CSV']
];

export function ProcessingApprovals({evidence, ready, value, onChange}:{evidence:{id:string; name:string}[]; ready:boolean; value:ProcessingApproval[]; onChange:(value:ProcessingApproval[])=>void}) {
  const [evidenceId,setEvidenceId] = useState('');
  const [parser,setParser] = useState('evtx');
  const [host,setHost] = useState('');
  const duplicate = value.some(item=>item.evidence_id===evidenceId && item.parser===parser && item.host===host);
  const valid = evidence.some(item=>item.id===evidenceId) && /^[A-Za-z0-9_.-]{1,64}$/.test(host);
  return <fieldset><legend>Processing approvals ({value.length}/20)</legend>
    <p className="muted">Each listed operation authorizes one parser call during this investigation. Add only operations you authorize.</p>
    {value.map((item,index)=><div className="citation" key={`${item.evidence_id}:${item.parser}:${item.host}`}>
      <b>{evidence.find(entry=>entry.id===item.evidence_id)?.name || 'Evidence'} ({item.evidence_id})</b><br/>
      {parsers.find(entry=>entry[0]===item.parser)?.[1] || item.parser} · Host: {item.host}
      <button type="button" className="link" aria-label={`Remove processing approval ${index+1}`} onClick={()=>onChange(value.filter((_,i)=>i!==index))}>Remove</button>
    </div>)}
    {!value.length&&<p className="muted">No processing operations approved.</p>}
    <label>Evidence<select aria-label="Approved evidence" value={evidenceId} onChange={e=>setEvidenceId(e.target.value)}><option value="">Select evidence</option>{evidence.map(item=><option key={item.id} value={item.id}>{item.name} ({item.id.slice(0,8)})</option>)}</select></label>
    <label>Parser<select aria-label="Approved parser" value={parser} onChange={e=>setParser(e.target.value)}>{parsers.map(([id,label])=><option key={id} value={id}>{label}</option>)}</select></label>
    <label>Host identifier<input aria-label="Approved host identifier" maxLength={64} value={host} onChange={e=>setHost(e.target.value)}/></label>
    <small>Host identifiers must contain 1–64 letters, numbers, underscores, periods, or hyphens.</small>
    {duplicate&&<p className="muted">This exact operation is already approved.</p>}
    {!ready&&<p className="muted">Configure the native OGRE image before approving processing.</p>}
    <button type="button" className="secondary compact" disabled={!ready||!valid||duplicate||value.length>=20} onClick={()=>onChange([...value,{evidence_id:evidenceId,parser,host}])}>Add Processing Approval</button>
  </fieldset>;
}
