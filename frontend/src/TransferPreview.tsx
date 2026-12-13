import React from 'react';

type Evidence = {id:string;name:string;category:string;host:string;source:string;acquisition:string;sha256:string};
type Props = {caseId:string;caseTitle:string;evidence:Evidence[];ready:boolean};

export function TransferPreview({caseId,caseTitle,evidence,ready}:Props) {
  return <section className="transfer-preview" aria-label="External transfer preview">
    <h3>Data that may be sent</h3>
    <p>For case <b>{caseTitle||'not selected'}</b>{caseId&&<> ({caseId})</>}, the provider receives the objective, approved processing operations, available tool descriptions and a bounded case evidence inventory for planning.</p>
    <p>The agent may also send results it retrieves, including parsed record text, timelines, correlations, custody and acquisition details, and findings. It can inspect case data even if no parser operation is approved.</p>
    <details><summary>Preview registered evidence{ready?` (${evidence.length})`:''}</summary>
      <p className="muted">The first 10 items are shown here. The inventory can include names, categories, sources, hosts, acquisition information, hashes, claims and derivation metadata for other items too.</p>
      {!ready&&<p className="muted">Select a case and wait for its evidence inventory to load.</p>}
      {ready&&evidence.slice(0,10).map(item=><div className="citation" key={item.id}><b>{item.name}</b><small className="sub">{item.category} · ID {item.id} · Host {item.host||'not provided'}</small><small className="sub">Source: {item.source||'not provided'} · Acquisition: {item.acquisition||'not provided'}</small><small className="sub">SHA-256: {item.sha256}</small></div>)}
      {ready&&!evidence.length&&<p className="muted">No evidence is currently listed for this case.</p>}
    </details>
    <p className="muted">This is a local preview, not the exact outbound payload. Inventory is read when the run starts and can change; future tool results depend on the investigation. Review the provider and its data-handling terms before authorizing transfer.</p>
  </section>;
}
