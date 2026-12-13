import React from 'react';

type Data = Record<string,unknown>;
const object = (value:unknown):Data => value && typeof value==='object' && !Array.isArray(value) ? value as Data : {};
const list = (value:unknown):unknown[] => Array.isArray(value) ? value : [];
const text = (value:unknown, fallback='Not recorded') => typeof value==='string' && value ? value : fallback;

export function ReportSnapshot({snapshot}:{snapshot:unknown}) {
  const data=object(snapshot), caseInfo=object(data.case), evidence=list(data.evidence), findings=list(data.findings), agents=list(data.agent_runs), timeline=object(data.timeline), limitations=list(data.limitations);
  const maxRows=20;
  return <div className="snapshot-view">
    <p className="muted">This is a bounded preview of the saved snapshot. Download JSON or PDF for the recorded report; the review status above can change after snapshot creation.</p>
    <h3>Case at report generation</h3><div className="kv"><span>Title</span><b>{text(caseInfo.title)}</b></div><div className="kv"><span>Case ID</span><b>{text(caseInfo.id)}</b></div><div className="kv"><span>Status / priority</span><b>{text(caseInfo.status)} / {text(caseInfo.priority)}</b></div><p><b>Objective:</b> {text(caseInfo.objective,'Not provided')}</p>
    <h3>Evidence ({evidence.length})</h3>
    {evidence.slice(0,maxRows).map((value,index)=>{const item=object(value);return <div className="citation" key={text(item.id,String(index))}><b>{text(item.name)}</b><small className="sub">{text(item.category)} · last integrity state: {text(item.integrity)} · checked: {text(item.last_verified_at)} · ID {text(item.id)}</small><small className="sub">SHA-256: {text(item.sha256)}</small></div>})}
    {!evidence.length&&<p className="muted">No evidence recorded in this snapshot.</p>}{evidence.length>maxRows&&<p className="muted">Showing the first {maxRows} evidence items; see the exported report for the rest.</p>}
    <h3>Findings ({findings.length})</h3>
    {findings.slice(0,maxRows).map((value,index)=>{const item=object(value);return <div className="citation" key={text(item.id,String(index))}><b>{text(item.title)}</b><small className="sub">{text(item.kind)} · review: {text(item.review)}</small><p>{text(item.narrative,'No narrative recorded.')}</p>{list(item.record_references).map((reference,i)=>{const ref=object(reference);return <small className="sub" key={text(ref.record_id,String(i))}>{text(ref.role)} · record {text(ref.record_id)} · {text(ref.output_file)}:{String(ref.line??'?')}</small>})}</div>})}
    {!findings.length&&<p className="muted">No findings recorded in this snapshot.</p>}{findings.length>maxRows&&<p className="muted">Showing the first {maxRows} findings; see the exported report for the rest.</p>}
    <h3>Timeline</h3><p>{typeof timeline.total==='number'?`${timeline.total.toLocaleString()} projected events; ${list(timeline.events).length} included in the snapshot.`:'Timeline information unavailable in this snapshot.'} {timeline.truncated===true?'The snapshot is truncated.':''}</p>
    <h3>AI investigations ({agents.length})</h3><p className="muted">AI summaries and candidates remain unverified and require human review.</p>
    {agents.slice(0,maxRows).map((value,index)=>{const run=object(value),history=object(run.tool_history),entries=list(history.entries),verifications=entries.map(entry=>object(object(entry).verification)).filter(entry=>typeof entry.evidence_id==='string');return <div className="citation" key={text(run.id,String(index))}><b>{text(run.objective)}</b><small className="sub">Run {text(run.id)} · {text(run.status)} · model tool-step limit: {typeof run.max_steps==='number'?run.max_steps:'not recorded'}</small><p>{text(run.summary,text(run.error,'No summary recorded.'))}</p>{entries.some(entry=>object(entry).partial_result===true)&&<p className="notice">A search returned a partial page or omitted record contents. Check continuation and coverage before drawing conclusions about the full result set.</p>}{verifications.slice(0,maxRows).map((entry,i)=><small className="sub" key={i}>Recorded verification · evidence {text(entry.evidence_id)} · {entry.match===true?'match':entry.match===false?'mismatch':'unknown'} · checked {text(entry.checked_at)}</small>)}{(verifications.length>maxRows||history.truncated===true)&&<small className="sub">Tool history is bounded; see the complete run history for additional events.</small>}</div>})}
    {!agents.length&&<p className="muted">No AI investigations recorded in this snapshot.</p>}{agents.length>maxRows&&<p className="muted">Showing the first {maxRows} investigations; see the exported report for the rest.</p>}
    <h3>Limitations</h3><ul>{limitations.map((value,index)=><li key={index}>{text(value)}</li>)}</ul>
    <details><summary>Inspect complete snapshot JSON</summary><pre className="report-preview">{JSON.stringify(snapshot,null,2)}</pre></details>
  </div>;
}
