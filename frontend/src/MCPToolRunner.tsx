import React, {useEffect, useState} from 'react';

type Tool = {name:string; description:string; input_schema:unknown};
const readOnly = new Set(['engine_status','list_mappings','list_cases','list_case_evidence','search_case_evidence',
  'get_evidence_acquisition_hashes','get_evidence_custody','list_zip_members','search_artifact_records',
  'get_artifact_record','get_correlations','get_timeline','get_logon_sequences','list_case_findings',
  'list_processing_runs','verify_evidence']);
type Props = {tools:Tool[]; caseId:string; api:(path:string,options?:RequestInit)=>Promise<Response>};

export function MCPToolRunner({tools,caseId,api}:Props) {
  const available=tools.filter(tool=>readOnly.has(tool.name));
  const [selected,setSelected]=useState('');
  const [argumentsText,setArgumentsText]=useState('{}');
  const [result,setResult]=useState<unknown>(null);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  const tool=available.find(item=>item.name===selected);
  useEffect(()=>{
    setResult(null);setError('');
    const schema=tool?.input_schema as {properties?:Record<string,unknown>}|undefined;
    setArgumentsText(JSON.stringify(schema?.properties?.case_id && caseId ? {case_id:caseId} : {},null,2));
  },[selected,caseId]);
  async function submit(event:React.FormEvent) {
    event.preventDefault();setError('');setResult(null);
    let value:unknown;
    try {value=JSON.parse(argumentsText);if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('Arguments must be a JSON object.');}
    catch(reason){setError(reason instanceof SyntaxError?'Arguments must be valid JSON.':(reason as Error).message);return}
    if(!tool)return;
    setBusy(true);
    try{setResult(await api(`/api/mcp/tools/${encodeURIComponent(tool.name)}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(value)}).then(response=>response.json()))}
    catch(reason){setError((reason as Error).message)}finally{setBusy(false)}
  }
  return <section className="card section-gap"><h2>Run a Read-Only MCP Function</h2>
    <p className="muted">Calls run through a local stdio MCP session. Results may contain case data and are shown here; they are not sent to the model by this control. Evidence verification updates the stored verification status; calls can add audit entries. Processing and evidence-changing functions are available in their dedicated case workflows.</p>
    <form className="investigation-form" onSubmit={submit}>
      <label>Function<select aria-label="MCP function" value={selected} onChange={e=>setSelected(e.target.value)} disabled={busy}><option value="">Select a function</option>{available.map(item=><option key={item.name} value={item.name}>{item.name}</option>)}</select></label>
      {tool&&<><p className="muted">{tool.description}</p><details><summary>Input schema</summary><pre className="report-preview">{JSON.stringify(tool.input_schema,null,2)}</pre></details>
      <label>Arguments (JSON)<textarea aria-label="MCP arguments" value={argumentsText} onChange={e=>setArgumentsText(e.target.value)} disabled={busy} maxLength={10000} rows={8}/></label></>}
      <button className="primary" disabled={!tool||busy}>{busy?'Running…':'Run MCP Function'}</button>
    </form>
    {error&&<p role="alert" className="error">{error}</p>}
    {result!==null&&<><h3>Function result</h3><p className="muted">Inspect the <code>is_error</code> field for a tool-level failure.</p><pre className="report-preview">{JSON.stringify(result,null,2)}</pre></>}
  </section>;
}
