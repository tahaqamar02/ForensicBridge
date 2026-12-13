import React, {useState} from 'react';
import {Database, Plus} from 'lucide-react';

type Evidence = {id:string;name:string;category:string;source:string;size:number;integrity:string;registered_at:string};
type Props = {caseId:string;ready:boolean;evidence:Evidence[];onOpen:(id:string)=>void;onViewAll:()=>void;onAdd:()=>void};

export function CaseEvidence({caseId,ready,evidence,onOpen,onViewAll,onAdd}:Props) {
  const [query,setQuery]=useState('');
  const matches=evidence.filter(item=>`${item.id} ${item.name} ${item.category} ${item.source}`.toLowerCase().includes(query.toLowerCase()));
  return <section className="card section-gap"><div className="card-title"><Database size={19}/><h2>Case Evidence {ready?`(${evidence.length})`:''}</h2><span className="card-action"><button className="link" disabled={!caseId} onClick={onViewAll}>View All →</button> <button className="secondary compact" disabled={!caseId} onClick={onAdd}><Plus size={14}/> Add Evidence</button></span></div>
    <label className="select-label">Search case evidence <input aria-label="Search case evidence" value={query} maxLength={256} onChange={event=>setQuery(event.target.value)} placeholder="Name, ID, category or source"/></label>
    <p className="muted">Integrity is the last recorded verification result. Registration time is not an independently verified acquisition time.</p>
    {!caseId&&<p className="empty">Select a case to view its evidence.</p>}
    {caseId&&!ready&&<p role="status" className="muted">Loading case evidence…</p>}
    {caseId&&ready&&<><table><thead><tr><th>Evidence</th><th>Category</th><th>Source</th><th>Integrity</th><th>Size</th><th>Registered</th></tr></thead><tbody>
      {matches.slice(0,20).map(item=><tr key={item.id}><td><button className="link" onClick={()=>onOpen(item.id)}>{item.name}</button><small className="sub">{item.id}</small></td><td>{item.category}</td><td>{item.source||'Not provided'}</td><td>{item.integrity}</td><td>{item.size.toLocaleString()} bytes</td><td>{new Date(item.registered_at).toLocaleString()}</td></tr>)}
    </tbody></table>{!matches.length&&<p className="empty">{evidence.length?'No evidence matches this search.':'No evidence registered for this case.'}</p>}{matches.length>20&&<p className="muted">Showing the first 20 of {matches.length} matching items. Open Evidence Explorer for the full list.</p>}</>}
  </section>;
}
