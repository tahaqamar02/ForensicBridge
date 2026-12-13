import {CalendarDays, Clock3, Folder, Layers, Search} from 'lucide-react';

type CaseOption = {id:string;title:string};
type Props = {
  cases:CaseOption[];
  caseId:string;
  onCaseChange:(id:string)=>void;
  start:string;
  end:string;
  host:string;
  type:string;
  query:string;
  appliedParams:string;
  onStart:(value:string)=>void;
  onEnd:(value:string)=>void;
  onHost:(value:string)=>void;
  onType:(value:string)=>void;
  onQuery:(value:string)=>void;
  onApply:()=>void;
};

export function TimelineToolbar({cases,caseId,onCaseChange,start,end,host,type,query,appliedParams,onStart,onEnd,onHost,onType,onQuery,onApply}:Props) {
  const applied=new URLSearchParams(appliedParams);
  const appliedStart=applied.get('start')||'';
  const appliedEnd=applied.get('end')||'';
  const dateLabel=appliedStart||appliedEnd?`${appliedStart||'Any'} – ${appliedEnd||'Any'}`:'All dates';
  return <div className="timeline-toolbar-wrap">
    <form className="timeline-toolbar" onSubmit={event=>{event.preventDefault();onApply()}}>
      <label className="evidence-toolbar-field"><Folder size={20}/><span>Case<select aria-label="Timeline case" value={caseId} onChange={event=>onCaseChange(event.target.value)}><option value="">Select a case</option>{cases.map(item=><option key={item.id} value={item.id}>{item.title}</option>)}</select></span></label>
      <details className="evidence-toolbar-date"><summary><CalendarDays size={20}/><span><b>Date range</b><small>{dateLabel}</small></span></summary><div className="timeline-date-fields"><label>From (ISO with timezone)<input aria-label="Timeline from" placeholder="2025-01-01T00:00:00Z" value={start} onChange={event=>onStart(event.target.value)}/></label><label>To (ISO with timezone)<input aria-label="Timeline to" placeholder="2025-01-02T00:00:00Z" value={end} onChange={event=>onEnd(event.target.value)}/></label><p className="muted">Use UTC Z or an explicit offset. Apply the toolbar to update the timeline.</p></div></details>
      <label className="evidence-toolbar-field"><Clock3 size={20}/><span>Host<input aria-label="Timeline host" placeholder="All hosts" value={host} onChange={event=>onHost(event.target.value)}/></span></label>
      <label className="evidence-toolbar-field"><Layers size={20}/><span>Artifact type<input aria-label="Timeline artifact type" placeholder="All types" value={type} onChange={event=>onType(event.target.value)}/></span></label>
      <label className="evidence-toolbar-search"><Search size={19}/><input aria-label="Timeline search" placeholder="Search events…" value={query} onChange={event=>onQuery(event.target.value)}/></label>
      <button className="primary timeline-toolbar-apply" type="submit" disabled={!caseId}>Apply</button>
    </form>
    <p className="muted">Times are UTC. Undated or unsupported timestamps are omitted; SRUM rows describe aggregated telemetry.</p>
  </div>;
}
