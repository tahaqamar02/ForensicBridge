"""Validate structured model candidates against references actually returned by MCP.

Reference presence is not proof that a candidate's interpretation is correct.
"""
from __future__ import annotations
import json
import re
from typing import Any


_UNSCOPED_COVERAGE = re.compile(
    r'\bconsistent\s+across\s+(?:\w+\s+){0,3}records\b|'
    r'\b(?:all|every|each)\s+(?:\w+\s+){0,3}(?:records|events|entries|artifacts)\b|'
    r'\b(?:earliest|latest|first|last|only)\s+(?:\w+\s+){0,3}(?:record|event|entry|artifact)\b|'
    r'\b(?:entire|whole|complete)\s+(?:\w+\s+){0,2}(?:dataset|collection|history)\b|'
    r'\bthroughout\s+the\s+(?:\w+\s+){0,2}(?:dataset|collection|history|log|logs|timeline)\b|'
    r'\b(?:in|across)\s+(?:all|every)\s+(?:\w+\s+){0,2}(?:cases|records|events|logs|hosts)\b|'
    # Absence claims: these must be scoped to what was actually searched/returned.
    r'\bno\s+(?:other\s+)?(?:\w+\s+){0,3}(?:records|events|entries|artifacts|activity|evidence|logs|runs|findings|signs?|indications?)\b|'
    r'\b(?:there\s+(?:were|was)\s+no|did\s+not\s+find\s+any|found\s+no|nothing\s+(?:was\s+)?(?:found|detected|observed)|no\s+evidence\s+of)\b',
    re.IGNORECASE,
)
_SCOPED = re.compile(r'\b(?:returned|cited|observed|requested|searched|listed|retrieved|delivered)\b', re.IGNORECASE)


def _sentence_span(text: str, position: int) -> str:
    start = text.rfind('.', 0, position) + 1
    end = text.find('.', position)
    return text[start:(len(text) if end < 0 else end + 1)]


def _broad_partial_claim(text: str) -> bool:
    """Catch unscoped dataset/absence claims; this is not semantic validation.

    A match is ignored when its own sentence explicitly scopes it to the records that
    were returned/cited/searched, so a correctly bounded statement is still allowed,
    while a scope word in a different sentence does not excuse an unscoped claim.
    """
    return any(not _SCOPED.search(_sentence_span(text, match.start()))
               for match in _UNSCOPED_COVERAGE.finditer(text))


def validate_plan(content: Any, allowed_tools: set[str]) -> list[dict] | None:
    if not isinstance(content, str) or len(content) > 12000:
        return None
    try:
        value = json.loads(content)
    except (ValueError, TypeError):
        return None
    steps = value.get('steps') if isinstance(value, dict) else None
    if not isinstance(steps, list) or not 1 <= len(steps) <= 8:
        return None
    result = []
    for step in steps:
        if not isinstance(step, dict) or set(step) != {'goal', 'tool'}:
            return None
        goal, tool = step['goal'], step['tool']
        if not isinstance(goal, str) or not goal.strip() or len(goal) > 500 or not isinstance(tool, str) or tool not in allowed_tools:
            return None
        result.append({'goal':goal.strip(), 'tool':tool})
    return result


def collect_references(tool: str, output: dict, evidence: set[str], records: set[str], record_sources: dict[str, str] | None = None) -> None:
    if output.get('is_error') or not isinstance(output.get('content'), dict):
        return
    value = output['content']
    def add(target: set[str], item: Any):
        if isinstance(item, str) and 0 < len(item) <= 64:
            target.add(item)
    def rows(key: str):
        candidate = value.get(key)
        return [row for row in candidate if isinstance(row, dict)] if isinstance(candidate, list) else []
    def add_record(row: dict, key: str = 'id'):
        record_id, evidence_id = row.get(key), row.get('evidence_id')
        add(records, record_id)
        add(evidence, evidence_id)
        if (record_sources is not None and isinstance(record_id, str) and record_id in records
                and isinstance(evidence_id, str) and evidence_id in evidence):
            record_sources[record_id] = evidence_id
    if tool in {'list_case_evidence', 'search_case_evidence'}:
        for row in rows('evidence' if tool == 'list_case_evidence' else 'matches'):
            add(evidence, row.get('id'))
    elif tool in {'verify_evidence', 'process_ogre', 'get_evidence_acquisition_hashes'}:
        add(evidence, value.get('evidence_id'))
    elif tool == 'list_processing_runs':
        for row in rows('runs'):
            add(evidence, row.get('evidence_id'))
    elif tool in {'search_artifact_records', 'get_artifact_record'}:
        matches = rows('records') if tool == 'search_artifact_records' else [value]
        for row in matches:
            if not row.get('content_omitted'):
                add_record(row)
            else:
                add(evidence, row.get('evidence_id'))
    elif tool == 'get_timeline':
        for row in rows('events'):
            add_record(row, 'record_id')
    elif tool == 'get_logon_sequences':
        for row in rows('sequences'):
            references = row.get('failures')
            for ref in [row.get('success'), *(references if isinstance(references, list) else [])]:
                if isinstance(ref, dict):
                    add_record(ref, 'record_id')
    elif tool == 'get_correlations':
        for row in rows('relationships'):
            refs = row.get('references')
            if isinstance(refs, list):
                for ref in refs:
                    if isinstance(ref, dict):
                        add_record(ref, 'record_id')


def validate_final(content: str, evidence_seen: set[str], records_seen: set[str], record_sources: dict[str, str] | None = None,
                   partial_record_ids: set[str] | None = None) -> dict | None:
    try:
        value = json.loads(content)
    except (ValueError, TypeError):
        return None
    if not isinstance(value, dict) or not isinstance(value.get('summary'), str) or len(value['summary']) > 10000:
        return None
    findings, missing = value.get('findings'), value.get('missing_evidence')
    if not isinstance(findings, list) or len(findings) > 20 or not isinstance(missing, list) or len(missing) > 20:
        return None
    if any(not isinstance(item, str) or not item.strip() or len(item) > 2000 for item in missing):
        return None
    accepted, rejected, coverage_rejected = [], 0, 0
    for item in findings:
        if not isinstance(item, dict):
            rejected += 1
            continue
        title, narrative = item.get('title'), item.get('narrative')
        eids, rids = item.get('evidence_ids'), item.get('record_ids')
        if (not isinstance(title, str) or not title.strip() or len(title) > 200
                or not isinstance(narrative, str) or not narrative.strip() or len(narrative) > 10000
                or not isinstance(eids, list) or not isinstance(rids, list) or len(eids) > 50 or len(rids) > 50
                or not all(isinstance(ref, str) for ref in eids + rids)
                or len(set(eids)) != len(eids) or len(set(rids)) != len(rids)
                or not (eids or rids) or not set(eids) <= evidence_seen or not set(rids) <= records_seen
                or (record_sources is not None and eids and any(
                    record_sources.get(record_id) not in eids for record_id in rids))):
            rejected += 1
            continue
        # Omit candidates that over-generalize: unscoped whole-dataset or absence claims,
        # whether or not a partial search was involved. Scoped wording stays eligible.
        if _broad_partial_claim(title + ' ' + narrative):
            rejected += 1
            coverage_rejected += 1
            continue
        accepted.append({'title':title.strip(), 'narrative':narrative.strip(), 'evidence_ids':eids, 'record_ids':rids})
    summary_overclaim = _broad_partial_claim(value['summary'])
    summary_withheld = bool(partial_record_ids) and summary_overclaim
    summary = ('The model proposed a dataset-wide summary from a partial artifact search; '
               'review the recorded results before drawing that conclusion.' if summary_withheld else value['summary'])
    caveats = []
    if coverage_rejected or summary_withheld:
        caveats.append('A dataset-wide claim was proposed from a partial artifact search; continue that search or limit the claim to cited records.')
    if summary_overclaim and not summary_withheld:
        caveats.append('The summary makes a broad or absence claim; confirm it is supported by the recorded tool results and scoped to the cited records.')
    for caveat in caveats:
        if len(missing) < 20 and caveat not in missing:
            missing = [*missing, caveat]
    return {'summary':summary, 'findings':accepted, 'missing_evidence':missing, 'rejected_findings':rejected,
            'note':'References appeared in successful MCP results; their presence does not establish that the interpretation is correct. Broad or absence claims that are not scoped to the cited records are omitted. Human review is required.'}


def validate_tool_calls(value: Any, seen_ids: set[str]) -> list[dict]:
    """Validate and normalize a complete model tool-call batch before side effects."""
    if not isinstance(value, list) or not 1 <= len(value) <= 8:
        raise ValueError('Invalid model tool-call list')
    result, batch_ids = [], set()
    for call in value:
        if not isinstance(call, dict) or call.get('type') != 'function' or not isinstance(call.get('function'), dict):
            raise ValueError('Invalid model tool call')
        call_id, function = call.get('id'), call['function']
        name, arguments = function.get('name'), function.get('arguments')
        if (not isinstance(call_id, str) or not 1 <= len(call_id) <= 200
                or any(not 33 <= ord(char) <= 126 for char in call_id)
                or call_id in batch_ids or call_id in seen_ids
                or not isinstance(name, str) or not 1 <= len(name) <= 200
                or not isinstance(arguments, str) or len(arguments) > 10000):
            raise ValueError('Invalid model tool call')
        batch_ids.add(call_id)
        result.append({'id':call_id, 'type':'function', 'function':{'name':name, 'arguments':arguments}})
    seen_ids.update(batch_ids)
    return result
