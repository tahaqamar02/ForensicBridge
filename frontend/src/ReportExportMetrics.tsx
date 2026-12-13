import {useEffect, useState} from 'react';
import {FileDown} from 'lucide-react';

type Metrics = {total_exports:number;exports_last_7_days:number;last_exported_at:string|null;scope:string};
type Props = {api:(path:string,options?:RequestInit)=>Promise<Response>;refreshKey:number};

export function ReportExportMetrics({api,refreshKey}:Props) {
  const [metrics,setMetrics]=useState<Metrics|null>(null);
  const [error,setError]=useState('');
  useEffect(()=>{
    const controller=new AbortController();
    setMetrics(null);setError('');
    api('/api/reports/metrics',{signal:controller.signal}).then(response=>response.json())
      .then(value=>{if(!controller.signal.aborted)setMetrics(value)})
      .catch(reason=>{if(!controller.signal.aborted)setError((reason as Error).message)});
    return ()=>controller.abort();
  },[api,refreshKey]);
  return <section className="card report-export-metrics">
    <div className="stat-icon"><FileDown size={26}/></div><div><h2>Recorded Report Exports</h2>
      {!metrics&&!error&&<p className="muted" role="status">Loading export count…</p>}
      {error&&<p className="error" role="alert">Unable to load export count: {error}</p>}
      {metrics&&<><strong>{metrics.total_exports.toLocaleString()}</strong><p>{metrics.exports_last_7_days.toLocaleString()} in the last 7 days</p><small>{metrics.scope}</small></>}
    </div>
  </section>;
}
