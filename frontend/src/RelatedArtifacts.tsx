import React, {useEffect, useState} from 'react';

type Field = {source_field: string; value: string; derivation: string};
type Reference = Field & {
  record_id: string;
  evidence_id: string;
  data_type: string;
  output_file: string;
  line: number;
};
type Relationships = {
  truncated: boolean;
  relationships: {
    kind: string;
    normalized: string;
    host_match_basis?: string;
    selected_fields: Field[];
    references: Reference[];
    references_truncated: boolean;
  }[];
};
type Props<Record> = {
  caseId: string;
  recordId: string;
  api: (path: string, options?: RequestInit) => Promise<Response>;
  onInspect: (record: Record) => void;
};

export function RelatedArtifacts<Record>({caseId, recordId, api, onInspect}: Props<Record>) {
  const [result, setResult] = useState<Relationships | null>(null);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState('');
  const casePath = `/api/cases/${caseId}`;

  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams({record_id: recordId, limit: '6'});
    api(`${casePath}/correlations?${params}`, {signal: controller.signal})
      .then(response => response.json())
      .then(value => {
        if (!controller.signal.aborted) setResult(value);
      })
      .catch(error => {
        if (!controller.signal.aborted) setError(error.message);
      });
    return () => controller.abort();
  }, [api, casePath, recordId]);

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    api(`${casePath}/artifacts/${selected}`, {signal: controller.signal})
      .then(response => response.json())
      .then(record => {
        if (!controller.signal.aborted) onInspect(record);
      })
      .catch(error => {
        if (!controller.signal.aborted) {
          setSelected('');
          setError(error.message);
        }
      });
    return () => controller.abort();
  }, [api, casePath, onInspect, selected]);

  return (
    <section aria-label="Related artifacts" className="related-artifacts">
      <h3>Related Artifacts</h3>
      <p className="muted">Shared field values are investigative leads. Host values can come from collection metadata.</p>
      {error && <p className="error" role="alert">{error}</p>}
      {!result && !error && <p role="status">Loading related artifacts…</p>}
      {result?.relationships.length === 0 && <p className="muted">No indexed matches from other artifact families.</p>}
      {result?.relationships.map(group => (
        <details key={`${group.kind}:${group.normalized}`} className="related-match">
          <summary><strong>{group.kind.replaceAll('_', ' ')}</strong> · {group.normalized}</summary>
          {group.kind==='host'&&<p className="muted">{group.host_match_basis==='collection_metadata_only'?'This match uses collection metadata only, which may be an operator-supplied processing label.':group.host_match_basis==='mixed'?'This match mixes source host fields and collection metadata, which may be an operator-supplied processing label.':group.host_match_basis==='source_fields_only'?'This match uses host fields from source records.':'The source of this host match was not classified.'} Matching host text does not establish common origin.</p>}
          <ul aria-label="Fields on the selected record">
            {group.selected_fields.map(field => (
              <li key={field.source_field}>
                <code>{field.source_field}</code> · {field.value} · {field.derivation}
              </li>
            ))}
          </ul>
          <ul className="related-records" aria-label="Matches from other artifact families">
            {group.references.map(ref => (
              <li key={`${ref.record_id}:${ref.source_field}`}>
                <strong>{ref.data_type}</strong> · {ref.output_file}:{ref.line}
                <div><code>{ref.source_field}</code> · {ref.value} · {ref.derivation}</div>
                <button className="link" disabled={Boolean(selected)} onClick={() => {setError('');setSelected(ref.record_id)}}>
                  Inspect Related Record
                </button>
              </li>
            ))}
          </ul>
          {group.references_truncated && <p className="muted">Showing the first {group.references.length} matching references.</p>}
        </details>
      ))}
      {result?.truncated && <p className="muted">Showing the first {result.relationships.length} matching values.</p>}
    </section>
  );
}
