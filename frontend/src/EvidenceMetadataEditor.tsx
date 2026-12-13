import React, {useState} from 'react';

type Metadata = {name:string; category:string; source:string; host:string; acquisition:string};
type Props = {
  item: Metadata;
  endpoint: string;
  api: (path:string, options?:RequestInit) => Promise<Response>;
  onSaved: () => void;
};

export function EvidenceMetadataEditor({item, endpoint, api, onSaved}: Props) {
  const [editing, setEditing] = useState(false);
  const [expected, setExpected] = useState<Metadata>(item);
  const [values, setValues] = useState<Metadata>(item);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  function begin() {
    const current = {name:item.name, category:item.category, source:item.source,
                     host:item.host, acquisition:item.acquisition};
    setExpected(current);
    setValues(current);
    setError('');
    setEditing(true);
  }
  async function save(event: React.FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError('');
    try {
      await api(endpoint, {method:'PUT', headers:{'Content-Type':'application/json'},
                           body:JSON.stringify({values, expected})});
      setEditing(false);
      onSaved();
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setSaving(false);
    }
  }
  if (!editing) return <button className="secondary compact" onClick={begin}>Edit Metadata</button>;
  return <form className="artifact-annotation-form" onSubmit={save}>
    <h4>Edit Evidence Metadata</h4>
    <label>Evidence name<input value={values.name} maxLength={255} required onChange={e=>setValues({...values,name:e.target.value})}/></label>
    <label>Category<input value={values.category} maxLength={2000} required onChange={e=>setValues({...values,category:e.target.value})}/></label>
    <label>Source<input value={values.source} maxLength={2000} onChange={e=>setValues({...values,source:e.target.value})}/></label>
    <label>Host<input value={values.host} maxLength={2000} onChange={e=>setValues({...values,host:e.target.value})}/></label>
    <label>Acquisition<textarea value={values.acquisition} maxLength={2000} onChange={e=>setValues({...values,acquisition:e.target.value})}/></label>
    {error && <p className="error" role="alert">{error}</p>}
    <div className="citation-actions"><button className="primary" disabled={saving}>Save Metadata</button><button type="button" className="secondary" disabled={saving} onClick={()=>setEditing(false)}>Cancel</button></div>
  </form>;
}
