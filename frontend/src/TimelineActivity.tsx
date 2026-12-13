import React, {useEffect, useState} from 'react';

export type ActivityRange = {start: string; end: string};
type Bucket = {
  start_epoch_seconds: number;
  count: number;
  first_event_at: string | null;
  last_event_at: string | null;
};
type Activity = {total: number; bucket_seconds: number | null; buckets: Bucket[]};
type Props = {
  endpoint: string;
  api: (path: string, options?: RequestInit) => Promise<Response>;
  selection: ActivityRange | null;
  onSelect: (range: ActivityRange | null) => void;
};

const displayUtc = (epoch: number) => new Date(epoch * 1000).toISOString().slice(0, 19).replace('T', ' ');
const minute = 60;
const units = [{seconds:86400, label:'day'}, {seconds:3600, label:'hour'}, {seconds:minute, label:'minute'}, {seconds:1, label:'second'}];

function intervalLabel(seconds: number) {
  const unit = units.find(unit => seconds % unit.seconds === 0)!;
  const amount = seconds / unit.seconds;
  return `${amount} ${unit.label}${amount === 1 ? '' : 's'}`;
}

export function TimelineActivity({endpoint, api, selection, onSelect}: Props) {
  const [activity, setActivity] = useState<Activity | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    api(endpoint, {signal: controller.signal})
      .then(response => response.json())
      .then(result => {
        if (!controller.signal.aborted) setActivity(result);
      })
      .catch(error => {
        if (!controller.signal.aborted) setError(error.message);
      });
    return () => controller.abort();
  }, [api, endpoint]);

  if (error) return <p className="error" role="alert">{error}</p>;
  if (!activity) return <p role="status">Loading timeline activity…</p>;
  if (!activity.buckets.length || activity.bucket_seconds === null) {
    return <p className="muted">No activity for the applied filters.</p>;
  }
  const peak = Math.max(...activity.buckets.map(bucket => bucket.count));
  const first = activity.buckets[0];
  const last = activity.buckets[activity.buckets.length - 1];
  return (
    <section className="timeline-activity" aria-label="Timeline activity">
      <div className="activity-chart-heading">
        <h3>Event Activity</h3>
        <p>{activity.total.toLocaleString()} projected events · {intervalLabel(activity.bucket_seconds)} per bar</p>
      </div>
      <div className="activity-chart" role="group" aria-label="Event counts by time interval">
        {activity.buckets.map(bucket => {
          const range = bucket.first_event_at && bucket.last_event_at
            ? {start:bucket.first_event_at, end:bucket.last_event_at}
            : null;
          const selected = range !== null && range.start === selection?.start && range.end === selection.end;
          const label = `${bucket.count} events from ${displayUtc(bucket.start_epoch_seconds)} UTC`;
          return (
            <button type="button" className="activity-chart-bin" disabled={!range}
              key={bucket.start_epoch_seconds} aria-label={label} aria-pressed={selected}
              title={label} onClick={() => onSelect(selected ? null : range)}>
              <span style={{height: `${bucket.count / peak * 100}%`}}/>
            </button>
          );
        })}
      </div>
      <div className="activity-chart-axis">
        <span>{displayUtc(first.start_epoch_seconds)} UTC</span>
        {first !== last && <span>{displayUtc(last.start_epoch_seconds)} UTC</span>}
      </div>
      {selection
        ? <p className="activity-chart-selection">Showing {selection.start} to {selection.end}
          <button type="button" className="link" onClick={() => onSelect(null)}>Clear activity selection</button>
        </p>
        : <p className="muted">Select a bar to filter the event table and exports.</p>}
    </section>
  );
}
