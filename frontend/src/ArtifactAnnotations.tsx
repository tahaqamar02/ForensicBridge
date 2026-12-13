import React, {useEffect, useState} from 'react';

type Annotation = {id: number; note: string; tags: string[]; created_at: string};
type Props = {
  endpoint: string;
  api: (path: string, options?: RequestInit) => Promise<Response>;
  onSaved: () => void;
};

export function ArtifactAnnotations({endpoint, api, onSaved}: Props) {
  const [annotations, setAnnotations] = useState<Annotation[] | null>(null);
  const [note, setNote] = useState('');
  const [tags, setTags] = useState('');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    api(endpoint, {signal: controller.signal})
      .then(response => response.json())
      .then(items => {
        if (!controller.signal.aborted) setAnnotations(items);
      })
      .catch(error => {
        if (!controller.signal.aborted) setError(error.message);
      });
    return () => controller.abort();
  }, [api, endpoint]);

  async function save(event: React.FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError('');
    try {
      const values = tags.split(',').map(tag => tag.trim()).filter(Boolean);
      if (values.length > 10 || values.some(tag => tag.length > 40)) {
        throw new Error('Use up to 10 tags, each at most 40 characters.');
      }
      const response = await api(endpoint, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({note, tags: values}),
      });
      const annotation: Annotation = await response.json();
      setAnnotations(current => [annotation, ...(current || [])]);
      setNote('');
      setTags('');
      onSaved();
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="artifact-annotations" aria-label="Record annotations">
      <h3>Investigator Notes &amp; Tags</h3>
      <p className="muted">Annotations are stored separately from the parser output.</p>
      {error && <p className="error" role="alert">{error}</p>}
      {annotations === null && !error && <p role="status">Loading annotations…</p>}
      {annotations?.length === 0 && <p className="muted">No annotations on this record.</p>}
      {annotations?.map(annotation => (
        <article className="citation" key={annotation.id}>
          <small>{new Date(annotation.created_at).toLocaleString()}</small>
          {annotation.note && <p className="annotation-note">{annotation.note}</p>}
          {annotation.tags.length > 0 && (
            <ul className="annotation-tags" aria-label="Tags">
              {annotation.tags.map(tag => <li className="badge" key={tag}>{tag}</li>)}
            </ul>
          )}
        </article>
      ))}
      {annotations && annotations.length < 100 && (
        <form className="artifact-annotation-form" onSubmit={save}>
          <label>Record note<textarea value={note} onChange={event => setNote(event.target.value)} maxLength={2000}/></label>
          <label>Tags<input value={tags} onChange={event => setTags(event.target.value)} maxLength={410} placeholder="Comma separated"/></label>
          <button className="secondary compact" disabled={saving || (!note.trim() && !tags.trim())}>Add Annotation</button>
        </form>
      )}
    </section>
  );
}
