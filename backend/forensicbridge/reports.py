"""Generate auditable snapshots from stored case data, without invented findings."""
from __future__ import annotations

import csv
import io
import json
from uuid import uuid4

from .store import Store, canonical, now


def csv_safe(value):
    # Neutralize spreadsheet formulas in evidence-controlled text fields.
    if isinstance(value, str) and value.lstrip(' \t\r\n').startswith(('=', '+', '-', '@')):
        return "'" + value
    return value


def _agent_tool_history(events, evidence_ids=frozenset()) -> dict:
    """Summarize requests; retain only case-scoped verification facts from results."""
    entries, active, requested_evidence = [], None, None
    for event in events:
        payload = json.loads(event['payload'])
        kind, tool = event['kind'], payload.get('tool')
        if kind == 'tool_requested':
            arguments = payload.get('arguments')
            requested_evidence = arguments.get('evidence_id') if isinstance(arguments, dict) else None
            active = {'sequence':event['seq'], 'tool':tool, 'purpose':payload.get('purpose', 'model request'), 'status':'requested_no_recorded_result'}
            if 'time' in event.keys():
                active['requested_at'] = event['time']
            entries.append(active)
        elif kind == 'tool_rejected':
            active = None
            entries.append({'sequence':event['seq'], 'tool':tool, 'purpose':'model request', 'status':'rejected'})
        elif active is not None and active['tool'] == tool:
            if kind == 'tool_result':
                result = payload.get('result', {})
                if result.get('is_error') is False:
                    active['status'] = 'returned_success'
                    content = result.get('content')
                    if tool == 'search_artifact_records' and isinstance(content, dict):
                        records = content.get('records')
                        if (content.get('truncated') is True or content.get('offset_limit_reached') is True
                                or content.get('next_offset') is not None or (type(content.get('offset')) is int and content['offset'] > 0)
                                or (isinstance(records, list) and any(isinstance(row, dict) and row.get('content_omitted') is True for row in records))):
                            active['partial_result'] = True
                    if tool == 'verify_evidence' and isinstance(content, dict):
                        evidence_id, match, checked_at = content.get('evidence_id'), content.get('match'), content.get('checked_at')
                        if isinstance(evidence_id, str) and evidence_id == requested_evidence and evidence_id in evidence_ids and isinstance(match, bool) and isinstance(checked_at, str) and len(checked_at) <= 64:
                            active['verification'] = {'evidence_id':evidence_id, 'match':match, 'checked_at':checked_at}
                elif result.get('is_error') is True:
                    active['status'] = 'returned_error'
                active = None
            elif kind == 'tool_error':
                active['status'] = 'error'
                active = None
    return {'entries':entries[:100], 'total':len(entries), 'truncated':len(entries)>100}


class Reports:
    def __init__(self, store: Store):
        self.store = store
        with store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS reports (
                  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
                  created_at TEXT NOT NULL, review TEXT NOT NULL, snapshot TEXT NOT NULL
                );
            ''')

    def generate(self, case_id: str) -> dict:
        report_id, timestamp = str(uuid4()), now()
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            case = db.execute('SELECT * FROM cases WHERE id=?', (case_id,)).fetchone()
            if case is None:
                raise KeyError(case_id)
            assets = [dict(row) for row in db.execute('SELECT * FROM case_assets WHERE case_id=? ORDER BY status,name,id', (case_id,))]
            tables = {row['name'] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            evidence = [dict(r) for r in db.execute('SELECT * FROM evidence WHERE case_id=? ORDER BY registered_at', (case_id,))]
            for item in evidence:
                derivation = db.execute('SELECT parent_evidence_id,method,member_name,member_index FROM evidence_derivations WHERE case_id=? AND evidence_id=?', (case_id,item['id'])).fetchone()
                item['derivation'] = dict(derivation) if derivation else None
                claims = db.execute('SELECT id,sha256,matches_registration,note,recorded_at,sequence FROM evidence_acquisition_hashes WHERE case_id=? AND evidence_id=? ORDER BY sequence', (case_id,item['id'])) if 'evidence_acquisition_hashes' in tables else []
                item['acquisition_hash_claims'] = [{**dict(row), 'matches_registration':bool(row['matches_registration'])} for row in claims]
            custody = [dict(r) for r in db.execute('SELECT * FROM custody_events WHERE case_id=? ORDER BY recorded_at, id', (case_id,))]
            findings = [dict(r) for r in db.execute('SELECT * FROM findings WHERE case_id=? ORDER BY created_at', (case_id,))]
            for finding in findings:
                finding['evidence_ids'] = [r['evidence_id'] for r in db.execute('SELECT evidence_id FROM finding_evidence WHERE finding_id=? ORDER BY evidence_id', (finding['id'],))]
                has_records = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='artifact_records'").fetchone()
                finding['record_references'] = [dict(r) for r in db.execute('''SELECT f.record_id,f.role,f.note,a.evidence_id,a.run_id,a.data_type,a.output_file,a.line
                    FROM finding_record_refs f JOIN artifact_records a ON a.id=f.record_id
                    WHERE f.finding_id=? ORDER BY f.role,f.record_id''', (finding['id'],))] if has_records else []
            notes = [dict(r) for r in db.execute('SELECT * FROM case_notes WHERE case_id=? ORDER BY created_at', (case_id,))]
            annotations = []
            annotation_total = 0
            if {'artifact_annotations', 'artifact_records', 'processing_runs'} <= tables:
                annotation_total = db.execute('''SELECT COUNT(*) FROM artifact_annotations n
                    JOIN artifact_records a ON a.id=n.record_id
                    JOIN processing_runs p ON p.id=a.run_id
                    WHERE a.case_id=? AND p.status='completed' ''', (case_id,)).fetchone()[0]
                rows = db.execute('''SELECT n.id,n.record_id,n.note,n.tags,n.created_at,
                    a.evidence_id,a.run_id,a.data_type,a.output_file,a.line
                    FROM artifact_annotations n JOIN artifact_records a ON a.id=n.record_id
                    JOIN processing_runs p ON p.id=a.run_id
                    WHERE a.case_id=? AND p.status='completed'
                    ORDER BY n.id LIMIT 500''', (case_id,))
                for row in rows:
                    annotation = dict(row)
                    annotation['tags'] = json.loads(annotation['tags'])
                    annotations.append(annotation)
            processing_runs = [dict(r) for r in db.execute('SELECT * FROM processing_runs WHERE case_id=? ORDER BY created_at', (case_id,))] if 'processing_runs' in tables else []
            if 'processing_run_context' in tables:
                for run in processing_runs:
                    context = db.execute('SELECT context FROM processing_run_context WHERE run_id=?', (run['id'],)).fetchone()
                    run['context'] = json.loads(context['context']) if context else None
            processing_outputs = [dict(r) for r in db.execute("SELECT o.* FROM processing_outputs o JOIN processing_runs p ON p.id=o.run_id WHERE o.case_id=? AND p.status='completed' ORDER BY o.run_id,o.output_file", (case_id,))] if 'processing_outputs' in tables else []
            timeline_total = db.execute("SELECT COUNT(*) FROM timeline_events t JOIN processing_runs p ON p.id=t.run_id WHERE t.case_id=? AND p.status='completed'", (case_id,)).fetchone()[0] if 'timeline_events' in tables else 0
            timeline_events = [dict(r) for r in db.execute("SELECT t.* FROM timeline_events t JOIN processing_runs p ON p.id=t.run_id WHERE t.case_id=? AND p.status='completed' ORDER BY t.timestamp_utc,t.id LIMIT 500", (case_id,))] if timeline_total else []
            logon_review = None
            if {'timeline_events', 'artifact_records', 'processing_runs'} <= tables:
                from .processing import Processing
                filters = Processing._timeline_filters(case_id, '', '', '', 'windows_events', '')
                logon_review = Processing._logon_sequences_in_db(db, filters, 10)
            agent_runs = [dict(r) for r in db.execute('SELECT id,objective,status,created_at,finished_at,summary,error FROM agent_runs WHERE case_id=? ORDER BY created_at', (case_id,))] if 'agent_runs' in tables else []
            if 'agent_events' in tables:
                for run in agent_runs:
                    if 'agent_run_limits' in tables:
                        limit = db.execute('SELECT max_steps FROM agent_run_limits WHERE run_id=?', (run['id'],)).fetchone()
                        run['max_steps'] = limit['max_steps'] if limit else 8
                    else:
                        run['max_steps'] = 8
                    if 'agent_run_context' in tables:
                        context = db.execute('SELECT provider,model FROM agent_run_context WHERE run_id=?', (run['id'],)).fetchone()
                        run['provider_context'] = dict(context) if context else None
                    if 'agent_permissions' in tables:
                        permissions = db.execute('SELECT processing FROM agent_permissions WHERE run_id=?', (run['id'],)).fetchone()
                        run['approved_processing'] = json.loads(permissions['processing']) if permissions else None
                    history = db.execute("SELECT seq,time,kind,payload FROM agent_events WHERE run_id=? AND kind IN ('tool_requested','tool_result','tool_rejected','tool_error') ORDER BY seq", (run['id'],))
                    run['tool_history'] = _agent_tool_history(history, {item['id'] for item in evidence})
                    final = db.execute("SELECT payload FROM agent_events WHERE run_id=? AND kind='final_result' ORDER BY seq DESC LIMIT 1", (run['id'],)).fetchone()
                    run['structured_result'] = json.loads(final['payload']) if final else None
                    if run['structured_result'] and 'artifact_records' in tables and 'processing_runs' in tables:
                        for candidate in run['structured_result'].get('findings', []):
                            references = []
                            for record_id in candidate.get('record_ids', []):
                                record = db.execute('''SELECT a.id AS record_id,a.evidence_id,a.run_id,a.data_type,a.output_file,a.line
                                    FROM artifact_records a JOIN processing_runs p ON p.id=a.run_id
                                    WHERE a.id=? AND a.case_id=? AND p.case_id=? AND p.status='completed' ''',
                                    (record_id, case_id, case_id)).fetchone()
                                references.append(dict(record) if record else {'record_id':record_id, 'unavailable':True})
                            candidate['record_references'] = references
                    plan = db.execute("SELECT payload FROM agent_events WHERE run_id=? AND kind='plan_created' ORDER BY seq DESC LIMIT 1", (run['id'],)).fetchone()
                    run['plan'] = json.loads(plan['payload']) if plan else None
            snapshot = {'schema': 'forensicbridge.case-report.v1', 'report_id': report_id, 'generated_at': timestamp,
                        'case': dict(case), 'assets': assets, 'evidence': evidence, 'custody_events': custody, 'findings': findings, 'notes': notes,
                        'processing_runs': processing_runs, 'processing_outputs': processing_outputs, 'timeline': {'events': timeline_events, 'total': timeline_total, 'truncated': timeline_total > len(timeline_events)},
                        'artifact_annotations': {'entries': annotations, 'total': annotation_total, 'truncated': annotation_total > len(annotations)},
                        'logon_sequence_review': logon_review,
                        'agent_runs': agent_runs,
                        'limitations': ['Report reflects recorded information at generation time.', 'An evidence hash match does not establish acquisition provenance or complete forensic soundness.', 'Output hashes are indexing-time commitments, not verification results; an independently trusted audit checkpoint is needed to detect rewritten commitments. Older runs may lack commitments.', 'Findings retain their stated type and review status.', 'Custody entries and acquisition hash claims are operator statements and are not independently authenticated.', 'Acquisition hash comparisons use the registration hash, not a fresh verification of the currently stored bytes.', 'AI-assisted summaries are unverified and require human review.', 'Tool history is a bounded summary of recorded requests and results, not proof of factual correctness; a missing result may have an unknown outcome.', 'Candidate record source metadata reflects the index at report generation; it does not verify output bytes or establish that a cited record supports the interpretation.', 'The timeline and artifact annotation sections each contain at most 500 entries; inspect their totals and truncation flags.']}
            db.execute('INSERT INTO reports VALUES (?, ?, ?, ?, ?)', (report_id, case_id, timestamp, 'pending', canonical(snapshot)))
            self.store._audit(db, 'report.generated', case_id, {'report_id': report_id})
        return {'id': report_id, 'case_id': case_id, 'created_at': timestamp, 'review': 'pending', 'snapshot': snapshot}

    def list(self, case_id: str) -> list[dict]:
        self.store.get_case(case_id)
        with self.store.connect() as db:
            return [dict(row) for row in db.execute('SELECT id, case_id, created_at, review FROM reports WHERE case_id=? ORDER BY created_at DESC', (case_id,))]

    def get(self, case_id: str, report_id: str) -> dict:
        with self.store.connect() as db:
            row = db.execute('SELECT * FROM reports WHERE id=? AND case_id=?', (report_id, case_id)).fetchone()
        if row is None:
            raise KeyError(report_id)
        value = dict(row)
        value['snapshot'] = json.loads(value['snapshot'])
        return value

    def review(self, case_id: str, report_id: str, review: str) -> dict:
        if review not in {'pending', 'approved', 'rejected'}:
            raise ValueError('Invalid review state')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT review FROM reports WHERE id=? AND case_id=?', (report_id, case_id)).fetchone()
            if row is None:
                raise KeyError(report_id)
            db.execute('UPDATE reports SET review=? WHERE id=? AND case_id=?', (review, report_id, case_id))
            self.store._audit(db, 'report.reviewed', case_id, {'report_id': report_id, 'before': row['review'], 'after': review})
        return self.get(case_id, report_id)

    def export(self, case_id: str, report_id: str, format: str) -> str | bytes:
        if format not in {'json', 'csv', 'pdf'}:
            raise ValueError('Unsupported report format')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT snapshot, review FROM reports WHERE id=? AND case_id=?', (report_id, case_id)).fetchone()
            if row is None:
                raise KeyError(report_id)
            snapshot = json.loads(row['snapshot'])
            snapshot['report_review_status_at_export'] = row['review']
            if format == 'json':
                output = json.dumps(snapshot, indent=2, ensure_ascii=False)
            elif format == 'pdf':
                from .pdf_report import render_pdf
                output = render_pdf(snapshot, row['review'])
            else:
                buffer = io.StringIO(newline='')
                writer = csv.DictWriter(buffer, fieldnames=['id', 'name', 'category', 'host', 'sha256', 'size', 'integrity', 'registered_at'])
                writer.writeheader()
                writer.writerows({key: csv_safe(item[key]) for key in writer.fieldnames} for item in snapshot['evidence'])
                output = buffer.getvalue()
            self.store._audit(db, 'report.exported', case_id, {'report_id': report_id, 'format': format})
        return output
