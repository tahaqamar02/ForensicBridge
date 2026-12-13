import {useEffect, useState} from 'react';
import {Settings} from 'lucide-react';

const NVIDIA_URL='https://integrate.api.nvidia.com/v1';
const NVIDIA_MODEL='nvidia/nemotron-3-ultra-550b-a55b';
type ModelStatus={provider:string; model:string; credential_configured:boolean; credential_error?:string|null;
  connectivity_tested:boolean; last_probe:{completion_ok:boolean; tool_call_valid:boolean; message:string}|null};
type Configuration={base_url:string; model:string; provider_kind:'nvidia'|'openai_compatible';
  credential_source:'deployment'|'fallback'|'managed'|'none'; credential_configured:boolean;
  deployment_base_url:string; deployment_model:string};
type Props={api:(path:string,options?:RequestInit)=>Promise<Response>; model:ModelStatus|null;
  onChanged:()=>Promise<void>};

export function ModelConfiguration({api,model,onChanged}:Props){
  const [configuration,setConfiguration]=useState<Configuration|null>(null);
  const [kind,setKind]=useState<'nvidia'|'openai_compatible'>('nvidia');
  const [baseUrl,setBaseUrl]=useState(NVIDIA_URL);
  const [modelName,setModelName]=useState(NVIDIA_MODEL);
  const [key,setKey]=useState('');
  const [working,setWorking]=useState(false);
  const [error,setError]=useState('');
  const [message,setMessage]=useState('');
  useEffect(()=>{
    const controller=new AbortController();
    api('/api/model/config',{signal:controller.signal}).then(response=>response.json()).then((value:Configuration)=>{
      if(controller.signal.aborted)return;
      setConfiguration(value);setKind(value.provider_kind);setBaseUrl(value.base_url);setModelName(value.model);
    }).catch(reason=>{if(!controller.signal.aborted)setError((reason as Error).message)});
    return ()=>controller.abort();
  },[api]);
  function selectProvider(value:'nvidia'|'openai_compatible'){
    setKind(value);setKey('');setError('');setMessage('');
    if(value==='nvidia'){setBaseUrl(NVIDIA_URL);setModelName(configuration?.provider_kind==='nvidia'?configuration.model:NVIDIA_MODEL)}
    else if(configuration?.provider_kind==='openai_compatible'){setBaseUrl(configuration.base_url);setModelName(configuration.model)}
    else{setBaseUrl('');setModelName('')}
  }
  async function save(clearCredential=false){
    setWorking(true);setError('');setMessage('');
    try{
      const body:{base_url:string;model:string;api_key?:string;clear_credential?:boolean}={base_url:kind==='nvidia'?NVIDIA_URL:baseUrl.trim(),model:modelName.trim()};
      if(key&&!clearCredential)body.api_key=key;
      if(clearCredential)body.clear_credential=true;
      const value:Configuration=await api('/api/model/config',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}).then(response=>response.json());
      setKey('');setConfiguration(value);setBaseUrl(value.base_url);setModelName(value.model);setKind(value.provider_kind);
      await onChanged();
      setMessage(clearCredential?'Credential removed for this configuration.':'Model configuration saved. Run the synthetic connection test before investigating.');
    }catch(reason){setError((reason as Error).message)}
    finally{setWorking(false)}
  }
  async function testConnection(){
    setWorking(true);setError('');setMessage('');
    try{await api('/api/model/test',{method:'POST'});await onChanged();setMessage('Synthetic connectivity check finished. See the result below.')}
    catch(reason){setError((reason as Error).message)}
    finally{setWorking(false)}
  }
  const sourceLabel={deployment:'Deployment environment',fallback:'Deployment environment',managed:'Owner-only local file',none:'No credential selected'}[configuration?.credential_source||'none'];
  const endpointChanged=configuration&&baseUrl.trim()!==configuration.base_url;
  return <section className="card"><div className="card-title"><Settings size={19}/><h2>Model Provider</h2></div>
    {!configuration&&!error&&<p role="status">Loading model configuration…</p>}
    {error&&<p role="alert" className="error">{error}</p>}
    {message&&<p role="status" className="notice">{message}</p>}
    <div className="kv"><span>Active endpoint</span><b>{model?.provider||'Unavailable'}</b></div>
    <div className="kv"><span>Active model</span><b>{model?.model||'Unavailable'}</b></div>
    <div className="kv"><span>Credential</span><b>{model?.credential_configured?'Configured':'Not configured'} · {sourceLabel}</b></div>
    <form className="model-config-form" onSubmit={event=>{event.preventDefault();void save()}}>
      <label>Provider<select aria-label="Model provider" value={kind} onChange={event=>selectProvider(event.target.value as 'nvidia'|'openai_compatible')} disabled={!configuration||working}><option value="nvidia">NVIDIA Nemotron</option><option value="openai_compatible">Custom OpenAI-compatible HTTPS</option></select></label>
      {kind==='openai_compatible'&&<label>Provider base URL<input aria-label="Provider base URL" type="url" required maxLength={512} placeholder="https://provider.example/v1" value={baseUrl} onChange={event=>setBaseUrl(event.target.value)} disabled={working}/></label>}
      <label>Model name<input aria-label="Model name" required maxLength={200} value={modelName} onChange={event=>setModelName(event.target.value)} disabled={working}/></label>
      <label>New API key (optional)<input aria-label="New model API key" type="password" autoComplete="new-password" maxLength={4096} value={key} onChange={event=>setKey(event.target.value)} disabled={working}/></label>
      <p className="muted">A new key is saved in an owner-only local file and is never returned by the API. Leaving this blank keeps a managed key for the same endpoint; changing endpoints does not reuse it.</p>
      {endpointChanged&&!key&&<p className="notice">The selected endpoint will need its own credential before model requests can run.</p>}
      <div className="preview-actions"><button className="primary" type="submit" disabled={!configuration||working}>Save Model Configuration</button><button className="secondary" type="button" disabled={!configuration||!model?.credential_configured||working} onClick={()=>{if(window.confirm('Remove the credential for this model configuration?'))void save(true)}}>Remove Credential</button></div>
    </form>
    <div className="model-test-actions"><button className="secondary" type="button" disabled={!model?.credential_configured||working} onClick={()=>void testConnection()}>Test Model Connection</button><span className="muted">Sends a fixed synthetic prompt and function schema; no case data.</span></div>
    {model?.last_probe&&<div role="status"><div className="kv"><span>Completion request</span><b>{model.last_probe.completion_ok?'Succeeded':'Failed'}</b></div><div className="kv"><span>Synthetic tool call</span><b>{model.last_probe.tool_call_valid?'Matched':'Not verified'}</b></div><p className="muted">{model.last_probe.message}</p></div>}
    {model?.credential_error&&<p className="error" role="alert">{model.credential_error}</p>}
    <p className="muted">Deployment defaults can also be set with <code>FORENSICBRIDGE_MODEL</code>, <code>FORENSICBRIDGE_MODEL_BASE_URL</code> and an owner-only credential file. Changing providers resets the in-memory connectivity result and requires new data-transfer consent for the next run.</p>
  </section>;
}
