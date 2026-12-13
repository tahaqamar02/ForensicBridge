"""Render stored report snapshots without loading external URLs or templates."""
from __future__ import annotations

from html import escape
from io import BytesIO
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def render_pdf(snapshot: dict, review: str) -> bytes:
    output = BytesIO()
    font = 'Helvetica'
    unicode_font = Path('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')
    if unicode_font.is_file():
        if 'ForensicBridgeUnicode' not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont('ForensicBridgeUnicode', str(unicode_font)))
        font = 'ForensicBridgeUnicode'
    styles = getSampleStyleSheet()
    body = ParagraphStyle('FBBody', parent=styles['BodyText'], fontName=font, fontSize=9, leading=14, alignment=TA_LEFT, spaceAfter=5, wordWrap='CJK')
    heading = ParagraphStyle('FBHeading', parent=body, fontSize=13, leading=18, textColor=colors.HexColor('#173452'), spaceBefore=12, spaceAfter=7)
    title = ParagraphStyle('FBTitle', parent=heading, fontSize=20, leading=25, spaceBefore=0)
    def text(value: object) -> str:
        return escape(str(value if value is not None else ''), quote=True).replace('\n', '<br/>')
    def p(value: object, style=body) -> Paragraph:
        return Paragraph(text(value), style)
    story = [p('ForensicBridge investigation report', title), p(f"Report {snapshot['report_id']}  |  Generated {snapshot['generated_at']}  |  Review: {review}")]
    case = snapshot['case']
    story.extend([p('Case summary', heading), p(f"Case: {case['title']} ({case['id']})"), p(f"Status: {case['status']}  |  Priority: {case['priority']}"), p(f"Description: {case['description'] or 'Not provided'}"), p(f"Objective: {case['objective'] or 'Not provided'}")])
    story.append(p('Associated hosts and devices', heading))
    if not snapshot.get('assets'):
        story.append(p('No hosts or devices recorded.'))
    for asset in snapshot.get('assets', []):
        story.append(p(f"{asset['name']} | {asset['kind']} | {asset['status']} | {asset['details']}"))
    story.append(p('Evidence inventory', heading))
    if not snapshot['evidence']:
        story.append(p('No evidence recorded.'))
    for item in snapshot['evidence']:
        story.extend([p(f"{item['name']} ({item['id']})"), p(f"Category: {item['category']}  |  Host: {item['host'] or 'Not provided'}  |  Size: {item['size']} bytes"), p(f"SHA-256: {item['sha256']}  |  Last integrity state: {item['integrity']}  |  Last checked: {item.get('last_verified_at') or 'Not recorded'}"), p(f"Source: {item['source'] or 'Not provided'}  |  Acquisition: {item['acquisition'] or 'Not provided'}")])
        for claim in item.get('acquisition_hash_claims', []):
            number = f" #{claim['sequence']}" if isinstance(claim.get('sequence'), int) else ''
            story.append(p(f"Acquisition SHA-256 claim{number} (investigator supplied): {claim['sha256']} | Matches registration hash: {claim['matches_registration']} | Recorded: {claim['recorded_at']} | Note: {claim['note']}"))
        if item.get('derivation'):
            derived = item['derivation']
            story.append(p(f"Derived from evidence {derived['parent_evidence_id']} | ZIP member {derived['member_name']} | Member index {derived['member_index']}"))
    story.append(p('Custody history', heading))
    if not snapshot['custody_events']:
        story.append(p('No custody events recorded.'))
    for event in snapshot['custody_events']:
        story.append(p(f"{event['recorded_at']} | Evidence {event['evidence_id']} | {event['action']} by {event['actor']} | {event['from_party']} to {event['to_party']} | {event['notes']}"))
    story.append(p('Findings and review', heading))
    if not snapshot['findings']:
        story.append(p('No findings recorded.'))
    for finding in snapshot['findings']:
        story.extend([p(f"{finding['title']} | Classification: {finding['kind']} | Review: {finding['review']}"), p(finding['narrative']), p('Evidence references: ' + (', '.join(finding['evidence_ids']) or 'None supplied'))])
        for ref in finding.get('record_references', []):
            story.append(p(f"{ref['role'].capitalize()} record {ref['record_id']} | Evidence {ref['evidence_id']} | Run {ref['run_id']} | {ref['output_file']}:{ref['line']} | {ref['note']}"))
    story.append(p('Parser operations', heading))
    if not snapshot.get('processing_runs'):
        story.append(p('No parser operations recorded.'))
    for run in snapshot.get('processing_runs', []):
        story.append(p(f"{run['parser']} | {run['status']} | Evidence {run['evidence_id']} | Run {run['id']} | Records: {run['record_count']}"))
        context = run.get('context') or {}
        if context.get('mode') == 'orc_evtx':
            story.append(p(f"ORC metadata supplied by investigator | ID {context.get('orc_id', '')} | Host {context.get('host', '')} | Collection start supplied {context.get('collection_start_supplied', '')} | Collection start (UTC) {context.get('collection_start_utc', '')}"))
        if context.get('mode') == 'folder':
            story.append(p(f"Folder collection {context.get('collection_id', '')} | Host supplied by investigator: {context.get('host', '')}"))
    for derived in snapshot.get('processing_outputs', []):
        story.append(p(f"Output {derived['output_file']} | Run {derived['run_id']} | SHA-256 {derived['sha256']} | Bytes {derived['size']} | Records {derived['record_count']}"))
    timeline = snapshot.get('timeline', {'events':[], 'total':0, 'truncated':False})
    story.append(p('Timeline (UTC)', heading))
    story.append(p(f"Showing {len(timeline['events'])} of {timeline['total']} projected events. Truncated: {timeline['truncated']}"))
    for event in timeline['events']:
        story.append(p(f"{event['timestamp_utc']} | {event['meaning']} | {event['description']} | Evidence {event['evidence_id']} | Record {event['record_id']}"))
    logon_review = snapshot.get('logon_sequence_review')
    if logon_review is not None:
        story.append(p('Windows logon sequence review', heading))
        story.append(p(f"Scanned {logon_review['records_scanned']} logon records | Scan truncated: {logon_review['scan_truncated']} | Results truncated: {logon_review['sequences_truncated']}"))
        story.append(p(logon_review['interpretation']))
        if not logon_review['sequences']:
            story.append(p('No matching sequences in the records scanned.'))
        for lead in logon_review['sequences']:
            story.append(p(f"Review lead: {lead['failure_count']} failures followed by success | Host {lead['host']} | Account {lead['domain']} / {lead['username']} | Source {lead['source_ip']} | Logon type {lead['logon_type']}"))
            story.append(p(f"First matching failure: {lead['first_failure_at']} | Failure references truncated: {lead['failure_references_truncated']}"))
            for ref in [*lead['failures'], lead['success']]:
                story.append(p(f"Event {ref['event_id']} | {ref['timestamp_utc']} | Evidence {ref['evidence_id']} | Record {ref['record_id']} | Run {ref['run_id']} | {ref['output_file']}:{ref['line']}"))
    annotations = snapshot.get('artifact_annotations', {'entries': [], 'total': 0, 'truncated': False})
    story.append(p('Artifact notes and tags', heading))
    story.append(p(f"Showing {len(annotations['entries'])} of {annotations['total']} annotations. Truncated: {annotations['truncated']}"))
    for annotation in annotations['entries']:
        story.append(p(f"{annotation['created_at']} | Evidence {annotation['evidence_id']} | Record {annotation['record_id']} | Run {annotation['run_id']} | {annotation['output_file']}:{annotation['line']}"))
        story.append(p(f"Note: {annotation['note']} | Tags: {', '.join(annotation['tags'])}"))
    story.append(p('AI-assisted summaries — unverified', heading))
    if not snapshot.get('agent_runs'):
        story.append(p('No agent investigations recorded.'))
    for run in snapshot.get('agent_runs', []):
        story.append(p(f"Run {run['id']} | Status: {run['status']} | Objective: {run['objective']}"))
        if isinstance(run.get('max_steps'), int):
            story.append(p(f"Model tool-step limit: {run['max_steps']}"))
        provider = run.get('provider_context')
        if provider:
            story.append(p(f"Provider: {provider['provider']} | Model: {provider['model']}"))
        else:
            story.append(p('Provider and model were not recorded in this report snapshot.'))
        for approval in run.get('approved_processing') or []:
            story.append(p(f"Approved parser operation: {approval['parser']} | Evidence {approval['evidence_id']} | Host {approval['host']}"))
        story.append(p(run.get('summary') or run.get('error') or 'No summary recorded.'))
        plan = run.get('plan') or {}
        for step in plan.get('steps', []):
            description = f"{step.get('goal', '')} | Tool: {step.get('tool', '')}" if isinstance(step, dict) else str(step)
            story.append(p(f"Proposed plan ({plan.get('source', 'workflow outline')}): {description}"))
        history = run.get('tool_history')
        if history:
            story.append(p(f"Recorded tool requests and rejections: {len(history['entries'])} of {history['total']} | Truncated: {history['truncated']}"))
            for entry in history['entries']:
                story.append(p(f"Tool {entry['tool']} | Purpose: {entry['purpose']} | Recorded status: {entry['status']}"))
                if entry.get('partial_result'):
                    story.append(p('Search returned a partial page or omitted record contents; check continuation and coverage before drawing conclusions about the full result set.'))
                verification = entry.get('verification')
                if verification:
                    story.append(p(f"Recorded verification: Evidence {verification['evidence_id']} | Match: {verification['match']} | Checked at: {verification['checked_at']}"))
        final = run.get('structured_result') or {}
        for finding in final.get('findings', []):
            story.append(p(f"Unreviewed AI candidate: {finding['title']} | {finding['narrative']}"))
            story.append(p('Evidence IDs: ' + (', '.join(finding['evidence_ids']) or 'None') + ' | Record IDs: ' + (', '.join(finding['record_ids']) or 'None')))
            for ref in finding.get('record_references', []):
                if ref.get('unavailable'):
                    story.append(p(f"Record {ref['record_id']} | Source unavailable at report generation"))
                else:
                    story.append(p(f"Record {ref['record_id']} | Evidence {ref['evidence_id']} | Run {ref['run_id']} | {ref['data_type']} | {ref['output_file']}:{ref['line']}"))
        for missing in final.get('missing_evidence', []):
            story.append(p('Missing evidence: ' + missing))
    story.append(p('Investigator notes', heading))
    if not snapshot['notes']:
        story.append(p('No notes recorded.'))
    for note in snapshot['notes']:
        story.append(p(f"{note['created_at']}: {note['text']}"))
    story.append(p('Limitations', heading))
    for limitation in snapshot['limitations']:
        story.append(p('• ' + limitation))
    SimpleDocTemplate(output, pagesize=(210*mm, 297*mm), leftMargin=18*mm, rightMargin=18*mm, topMargin=18*mm, bottomMargin=18*mm, title='ForensicBridge investigation report', pageCompression=0).build(story)
    return output.getvalue()
