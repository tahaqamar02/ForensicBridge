import React, {useEffect, useState} from 'react';

type EventReference = {
  record_id: string;
  evidence_id: string;
  output_file: string;
  line: number;
  timestamp_utc: string;
  event_id: number;
};

type Sequence = {
  host: string;
  domain: string;
  username: string;
  source_ip: string;
  logon_type: number;
  failure_count: number;
  first_failure_at: string;
  failure_references_truncated: boolean;
  failures: EventReference[];
  success: EventReference;
};

type Review = {
  minimum_failures: number;
  window_seconds: number;
  records_scanned: number;
  scan_truncated: boolean;
  sequences_truncated: boolean;
  sequences: Sequence[];
  interpretation: string;
};

type Props = {
  endpoint: string;
  api: (path: string, options?: RequestInit) => Promise<Response>;
  onInspect: (recordId: string) => void;
};

export function LogonSequences({endpoint, api, onInspect}: Props) {
  const [review, setReview] = useState<Review | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    api(endpoint, {signal: controller.signal})
      .then(response => response.json())
      .then(value => {
        if (!controller.signal.aborted) setReview(value);
      })
      .catch(error => {
        if (!controller.signal.aborted) setError(error.message);
      });
    return () => controller.abort();
  }, [api, endpoint]);

  if (error) return <p className="error" role="alert">{error}</p>;
  if (!review) return <p role="status">Reviewing Windows Security logons…</p>;
  return <>
    <p className="muted">
      Looks for {review.minimum_failures} or more failures followed by a success within {review.window_seconds / 60} minutes.
      Uses the applied date and collection host filters. {review.interpretation}
    </p>
    <p className="muted">Sequence matching uses the computer field in each source event. The host filter uses collection metadata, which may be supplied by the operator; neither establishes machine identity.</p>
    <p className="muted">{review.records_scanned.toLocaleString()} Windows Security logon records scanned.</p>
    {review.scan_truncated && <p className="notice">The scan reached its record limit. Narrow the applied date range to review later records.</p>}
    {!review.sequences.length && <p className="muted">No matching logon sequences in the records scanned.</p>}
    {review.sequences.map(sequence => (
      <details className="related-match" key={sequence.success.record_id}>
        <summary><strong>{sequence.failure_count} failures followed by a success</strong> · {sequence.success.timestamp_utc}</summary>
        <p className="muted">{sequence.domain} / {sequence.username} · {sequence.source_ip} · {sequence.host} · Logon type {sequence.logon_type}</p>
        <p className="muted">First matching failure at {sequence.first_failure_at}.</p>
        {sequence.failure_references_truncated && <p className="muted">Showing the last {sequence.failures.length} failures.</p>}
        <ol className="related-records" aria-label="Sequence source records">
          {[...sequence.failures, sequence.success].map(ref => (
            <li key={ref.record_id}>
              <strong>{ref.event_id === 4625 ? 'Failure' : 'Success'} · Event {ref.event_id}</strong> · {ref.timestamp_utc}
              <div>Evidence {ref.evidence_id.slice(0, 8)} · {ref.output_file}:{ref.line}</div>
              <button type="button" className="link" onClick={() => onInspect(ref.record_id)}>Inspect Source Record</button>
            </li>
          ))}
        </ol>
      </details>
    ))}
    {review.sequences_truncated && <p className="muted">Showing the latest {review.sequences.length} matches from the records scanned.</p>}
  </>;
}
