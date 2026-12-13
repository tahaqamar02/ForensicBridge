import React from 'react';
import { CalendarDays, Folder, Layers, Search } from 'lucide-react';

export type EvidenceFilter = {category:string;integrity:string;start:string;end:string};
export const emptyEvidenceFilter:EvidenceFilter = {category:'',integrity:'',start:'',end:''};
type CaseOption = {id:string;title:string};
type Props = {
  cases:CaseOption[];
  caseId:string;
  onCaseChange:(id:string)=>void;
  search:string;
  onSearch:(query:string)=>void;
  categories:string[];
  value:EvidenceFilter;
  active:EvidenceFilter;
  error:string;
  onChange:(value:EvidenceFilter)=>void;
  onApply:(value:EvidenceFilter)=>void;
  onReset:()=>void;
};

export function EvidenceFilters({cases,caseId,onCaseChange,search,onSearch,categories,value,active,error,onChange,onApply,onReset}:Props) {
  const dateLabel = active.start || active.end ? `${active.start || 'Any'} – ${active.end || 'Any'}` : 'All dates';
  return <section className="evidence-toolbar" aria-label="Evidence filters">
    <label className="evidence-toolbar-field"><Folder size={20}/><span>Case<select aria-label="Evidence case" value={caseId} onChange={event=>onCaseChange(event.target.value)}><option value="">Select a case</option>{cases.map(item=><option key={item.id} value={item.id}>{item.title}</option>)}</select></span></label>
    <label className="evidence-toolbar-field"><Layers size={20}/><span>Evidence category<select aria-label="Evidence category filter" value={active.category} onChange={event=>{const next={...active,category:event.target.value};onChange(next);onApply(next)}}><option value="">All categories</option>{categories.map(category=><option key={category} value={category}>{category}</option>)}</select></span></label>
    <details className="evidence-toolbar-date"><summary><CalendarDays size={20}/><span><b>Date range</b><small>{dateLabel}</small></span></summary><form onSubmit={event=>{event.preventDefault();onApply(value)}}><label>Registered from (UTC)<input aria-label="Evidence registered from UTC" type="date" value={value.start} onChange={event=>onChange({...value,start:event.target.value})}/></label><label>Registered through (UTC)<input aria-label="Evidence registered through UTC" type="date" value={value.end} onChange={event=>onChange({...value,end:event.target.value})}/></label><label>Last integrity result<select aria-label="Evidence integrity filter" value={value.integrity} onChange={event=>onChange({...value,integrity:event.target.value})}><option value="">All results</option><option value="match">Match</option><option value="mismatch">Mismatch</option><option value="unverified">Unverified</option><option value="error">Error</option></select></label><div className="evidence-toolbar-actions"><button className="primary compact">Apply Filters</button><button type="button" className="secondary compact" onClick={onReset}>Reset Filters</button></div><p className="muted">Dates are inclusive UTC registration dates, not acquisition dates. Integrity is the last recorded check.</p></form></details>
    <label className="evidence-toolbar-search"><Search size={19}/><input aria-label="Search evidence" placeholder="Search evidence by name, ID, category or source…" value={search} onChange={event=>onSearch(event.target.value)}/></label>
    {error&&<p className="error" role="alert">{error}</p>}
  </section>;
}
