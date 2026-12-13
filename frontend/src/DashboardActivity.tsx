import {AlertTriangle, Clock3, Database, FileText, Folder, Layers, ShieldCheck} from 'lucide-react';

export type DashboardEvent = {seq:number; time:string; action:string; case_id:string};

const labels:Record<string,string> = {
  'case.created':'Case created', 'case.updated':'Case updated',
  'evidence.registered':'Evidence added', 'evidence.verified':'Evidence verified',
  'parser.started':'Analysis started', 'parser.finished':'Analysis finished',
  'agent.started':'Investigation started', 'agent.finished':'Investigation finished',
  'finding.created':'Finding recorded', 'finding.reviewed':'Finding reviewed',
  'report.generated':'Report generated', 'report.reviewed':'Report reviewed',
};

function eventIcon(action:string) {
  if(action.startsWith('case.'))return Folder;
  if(action==='evidence.verified')return ShieldCheck;
  if(action.startsWith('evidence.'))return Database;
  if(action.startsWith('parser.'))return Layers;
  if(action.startsWith('finding.'))return AlertTriangle;
  if(action.startsWith('report.'))return FileText;
  return Clock3;
}

export function DashboardActivity({activity,onView}:{activity:DashboardEvent[];onView:()=>void}) {
  if(!activity.length)return <p className="empty">No case activity has been recorded.</p>;
  return <div className="dashboard-timeline" aria-label="Recent case activity">
    {activity.slice().reverse().map(item=>{
      const Icon=eventIcon(item.action);
      return <button type="button" className="dashboard-timeline-event" key={item.seq} onClick={onView}>
        <span className="dashboard-timeline-icon"><Icon size={17}/></span>
        <span className="dashboard-timeline-dot"/>
        <small>{new Date(item.time).toLocaleString()}</small>
        <b>{labels[item.action]||item.action.replaceAll('.',' ')}</b>
        <small>{item.case_id.slice(0,8)}</small>
      </button>;
    })}
  </div>;
}
