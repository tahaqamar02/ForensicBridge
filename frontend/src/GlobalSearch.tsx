import {useEffect, useRef, useState} from 'react';
import {Database, FileText, Folder, Search} from 'lucide-react';

type CaseResult = {id:string;title:string;status:string};
type EvidenceResult = {id:string;case_id:string;name:string;category:string;source:string};
type ArtifactResult = {id:string;case_id:string;evidence_id:string;run_id:string;data_type:string;output_file:string;line:number;evidence_name:string};
export type SearchSelection =
  | {kind:'case';item:CaseResult}
  | {kind:'evidence';item:EvidenceResult}
  | {kind:'artifact';item:ArtifactResult};
type Results = {cases:CaseResult[];evidence:EvidenceResult[];artifacts:ArtifactResult[];scope:string};
type Props = {api:(path:string,options?:RequestInit)=>Promise<Response>;onSelect:(selection:SearchSelection)=>void};

export function GlobalSearch({api,onSelect}:Props) {
  const [query,setQuery]=useState('');
  const [results,setResults]=useState<Results|null>(null);
  const [loading,setLoading]=useState(false);
  const [error,setError]=useState('');
  const [open,setOpen]=useState(false);
  const container=useRef<HTMLDivElement>(null);
  useEffect(()=>{
    const outside=(event:PointerEvent)=>{if(!container.current?.contains(event.target as Node))setOpen(false)};
    document.addEventListener('pointerdown',outside);
    return()=>document.removeEventListener('pointerdown',outside);
  },[]);
  useEffect(()=>{
    const value=query.trim();
    if(value.length<2){setResults(null);setLoading(false);setError('');return}
    const controller=new AbortController();
    setLoading(true);setError('');
    const timer=window.setTimeout(()=>{
      api(`/api/search?${new URLSearchParams({q:value})}`,{signal:controller.signal})
        .then(response=>response.json()).then(setResults)
        .catch(reason=>{if(!controller.signal.aborted)setError((reason as Error).message)})
        .finally(()=>{if(!controller.signal.aborted)setLoading(false)});
    },250);
    return()=>{window.clearTimeout(timer);controller.abort()};
  },[api,query]);
  const choose=(selection:SearchSelection)=>{setOpen(false);setQuery('');setResults(null);onSelect(selection)};
  const count=(results?.cases.length||0)+(results?.evidence.length||0)+(results?.artifacts.length||0);
  return <div className="topsearch global-search" ref={container} role="search">
    <Search size={18}/>
    <input aria-label="Search cases, evidence, and artifacts" placeholder="Search cases, evidence, artifacts..." value={query}
      onChange={event=>{setQuery(event.target.value);setOpen(true)}} onFocus={()=>setOpen(true)}
      onKeyDown={event=>{if(event.key==='Escape')setOpen(false)}} maxLength={100}/>
    <kbd className="search-kbd">⌘K</kbd>
    {open&&query.trim().length>=2&&<div className="global-search-results">
      {loading&&<p className="muted" role="status">Searching…</p>}
      {error&&<p className="error" role="alert">{error}</p>}
      {!loading&&!error&&results&&<>
        {results.cases.map(item=><button key={`case:${item.id}`} onClick={()=>choose({kind:'case',item})}><Folder size={16}/><span><b>{item.title}</b><small>Case · {item.id.slice(0,8)} · {item.status}</small></span></button>)}
        {results.evidence.map(item=><button key={`evidence:${item.id}`} onClick={()=>choose({kind:'evidence',item})}><Database size={16}/><span><b>{item.name}</b><small>Evidence · {item.category} · {item.id.slice(0,8)}</small></span></button>)}
        {results.artifacts.map(item=><button key={`artifact:${item.id}`} onClick={()=>choose({kind:'artifact',item})}><FileText size={16}/><span><b>{item.data_type} · {item.evidence_name}</b><small>Record · {item.id.slice(0,8)} · {item.output_file}:{item.line}</small></span></button>)}
        {!count&&<p className="muted">No matches in this local workspace.</p>}
        <small className="global-search-scope">{results.scope}</small>
      </>}
    </div>}
  </div>;
}
