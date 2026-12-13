import {BarChart3} from 'lucide-react';

type Metrics = {total_calls:number; successes:number; errors:number; last_invoked_at:string|null; scope:string;
  by_tool:{tool:string; calls:number; successes:number; errors:number}[];
  recent_errors:{seq:number; time:string; case_id:string|null; tool:string; error_type:string}[]};
type Props = {metrics:Metrics|null; loading:boolean; error:string};

export function MCPMetricsPanel({metrics,loading,error}:Props) {
  return <section className="card section-gap"><div className="card-title"><BarChart3 size={19}/><h2>Execution Statistics & Errors</h2></div>
    <p className="muted">{metrics?.scope||'Recorded MCP server invocations in this local data directory only.'} A successful tool response does not prove that the forensic result is correct.</p>
    {loading&&!metrics&&!error&&<p role="status">Loading MCP execution statistics…</p>}
    {error&&<p role="alert" className="error">Unable to load MCP execution statistics: {error}</p>}
    {metrics&&<><div className="mcp-metrics-summary"><div><small>Recorded calls</small><b>{metrics.total_calls}</b></div><div><small>Successful responses</small><b>{metrics.successes}</b></div><div><small>Error responses</small><b>{metrics.errors}</b></div><div><small>Last invocation</small><b className="mcp-metrics-time">{metrics.last_invoked_at||'—'}</b></div></div>
      <div className="mcp-metrics-tables"><div><h3>By function</h3><table><thead><tr><th>Function</th><th>Calls</th><th>Success</th><th>Errors</th></tr></thead><tbody>{metrics.by_tool.map(row=><tr key={row.tool}><td>{row.tool}</td><td>{row.calls}</td><td>{row.successes}</td><td>{row.errors}</td></tr>)}</tbody></table>{!metrics.by_tool.length&&<p className="empty">No MCP functions have been invoked in this data directory.</p>}</div>
      <div><h3>Recent errors</h3><table><thead><tr><th>Time (UTC)</th><th>Function</th><th>Error type</th></tr></thead><tbody>{metrics.recent_errors.map(row=><tr key={row.seq}><td>{row.time.replace('T',' ').slice(0,19)}</td><td>{row.tool}</td><td>{row.error_type}</td></tr>)}</tbody></table>{!metrics.recent_errors.length&&<p className="empty">No MCP errors have been recorded.</p>}</div></div>
    </>}
  </section>;
}
