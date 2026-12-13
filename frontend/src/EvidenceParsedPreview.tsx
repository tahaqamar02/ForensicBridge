import {useCallback, useEffect, useState} from 'react';

type Run = {id:string;status:string;record_count:number|null};
type RecordRow = {id:string;data_type:string;output_file:string;line:number;record:unknown;content_omitted:boolean};
type Props = {caseId:string;evidenceId:string;api:(path:string,options?:RequestInit)=>Promise<Response>};

export function EvidenceParsedPreview({caseId,evidenceId,api}:Props) {
  const [rows,setRows]=useState<RecordRow[]>([]);
  const [selected,setSelected]=useState('');
  const [run,setRun]=useState<Run|null>(null);
  const [loading,setLoading]=useState(true);
  const [error,setError]=useState('');
  const [revision,setRevision]=useState(0);
  const refresh=useCallback(()=>setRevision(value=>value+1),[]);

  useEffect(()=>{
    const controller=new AbortController();
    setLoading(true);setError('');setRows([]);setSelected('');setRun(null);
    (async()=>{
      const history=await api(`/api/cases/${caseId}/evidence/${evidenceId}/processing`,{signal:controller.signal}).then(response=>response.json()) as {runs:Run[]};
      const completed=history.runs.find(item=>item.status==='completed'&&(item.record_count??0)>0);
      if(!completed){if(!controller.signal.aborted)setLoading(false);return}
      const result=await api(`/api/cases/${caseId}/artifacts?run_id=${encodeURIComponent(completed.id)}&limit=5`,{signal:controller.signal}).then(response=>response.json()) as {records:RecordRow[]};
      if(!controller.signal.aborted){
        const available=result.records.filter(item=>item.id&&item.output_file);
        setRun(completed);setRows(available);
        setSelected(available[0]?.id||'');setLoading(false);
      }
    })().catch(cause=>{if(!controller.signal.aborted){setError((cause as Error).message);setLoading(false)}});
    return()=>controller.abort();
  },[api,caseId,evidenceId,revision]);

  const current=rows.find(item=>item.id===selected);
  return <section className="card evidence-parsed-preview">
    <div className="notes-head"><h2>Preview — Parsed Records</h2><button className="link" onClick={refresh}>Refresh</button></div>
    {loading&&<p role="status">Loading parsed records…</p>}
    {error&&<p className="error" role="alert">{error}</p>}
    {!loading&&!error&&!run&&<p className="muted">No completed parser run with records for this evidence.</p>}
    {run&&<><p className="muted">Showing up to five records from completed run {run.id}. Total indexed for this run: {run.record_count??'unknown'}.</p>
      <div className="evidence-record-tabs">{rows.map((item,index)=><button key={item.id} className={item.id===selected?'secondary compact selected':'secondary compact'} onClick={()=>setSelected(item.id)}>Record {index+1}</button>)}</div>
      {current&&<><div className="kv"><span>Data type</span><b>{current.data_type}</b></div><div className="kv"><span>Source output / line</span><b>{current.output_file}:{current.line}</b></div>
        {current.content_omitted?<p className="muted">This record exceeds the list preview limit. Record ID: {current.id}.</p>:<pre className="report-preview">{JSON.stringify(current.record,null,2)}</pre>}</>}
    </>}
  </section>;
}
