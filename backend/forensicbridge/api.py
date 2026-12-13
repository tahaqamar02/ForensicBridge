"""Local API. Run behind a trusted local proxy; not a multi-user auth system."""
from __future__ import annotations

import asyncio
import hmac
import os
import tempfile
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from starlette.applications import Starlette
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .evidence import EvidenceStore
from .collections import Collections
from .agent import InvestigationAgent
from .mcp_client import LocalMCPClient
from .processing import OGRE_PARSERS, Processing
from .worker_slots import MAX_CONCURRENT_WORKERS
from .model_slots import MAX_CONCURRENT_INVESTIGATIONS, InvestigationCapacityError, InvestigationSlotError, investigation_slot
from .provider import OpenAICompatibleProvider, ProviderConfig
from .model_settings import ModelSettings
from .findings import Findings
from .reports import Reports
from .store import Store
from .users import Users


class CaseInput(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default='', max_length=10000)
    objective: str = Field(default='', max_length=10000)
    priority: Literal['low', 'medium', 'high', 'critical'] = 'medium'


class CaseUpdate(CaseInput):
    status: Literal['open', 'in_analysis', 'on_hold', 'closed', 'archived']


class CaseAssetInput(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: Literal['host', 'device']
    details: str = Field(default='', max_length=2000)


class CaseAssetStatus(BaseModel):
    status: Literal['active', 'archived']


class RecordReferenceInput(BaseModel):
    record_id: str = Field(min_length=1, max_length=64)
    role: Literal['supporting', 'contradictory']
    note: str = Field(default='', max_length=2000)


class FindingInput(BaseModel):
    title: str
    narrative: str
    kind: Literal['observed', 'derived', 'ai_interpretation', 'hypothesis', 'missing_evidence']
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    record_references: list[RecordReferenceInput] = Field(default_factory=list, max_length=100)


class AuditSearchInput(BaseModel):
    case_id: str = Field(default='', max_length=64)
    system_only: bool = False
    action: str = Field(default='', max_length=100)
    query: str = Field(default='', max_length=256)
    before_sequence: int | None = Field(default=None, ge=1, le=9223372036854775807)
    limit: int = Field(default=100, ge=1, le=200)


class AuditCheckpointInput(BaseModel):
    sequence: int = Field(ge=0)
    head_hash: str = Field(min_length=64, max_length=64)


class ModelConfigurationInput(BaseModel):
    base_url: str = Field(min_length=9, max_length=512)
    model: str = Field(min_length=1, max_length=200)
    api_key: str | None = Field(default=None, min_length=1, max_length=4096)
    clear_credential: bool = False


class CustodyInput(BaseModel):
    action: Literal['received', 'released', 'note']
    actor: str = Field(min_length=1, max_length=2000)
    from_party: str = Field(default='', max_length=2000)
    to_party: str = Field(default='', max_length=2000)
    notes: str = Field(default='', max_length=2000)


class AcquisitionHashInput(BaseModel):
    sha256: str = Field(min_length=64, max_length=64, pattern=r'^[0-9a-fA-F]{64}$')
    note: str = Field(default='', max_length=2000)


class EvidenceMetadata(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    category: str = Field(min_length=1, max_length=2000)
    source: str = Field(max_length=2000)
    host: str = Field(max_length=2000)
    acquisition: str = Field(max_length=2000)


class EvidenceMetadataUpdate(BaseModel):
    values: EvidenceMetadata
    expected: EvidenceMetadata


class CollectionMemberInput(BaseModel):
    index: int = Field(ge=0, le=4999)
    category: str = Field(min_length=1, max_length=2000)
    host: str = Field(default='', max_length=2000)


class ProcessSrumInput(BaseModel):
    evidence_id: str
    host: str = Field(min_length=1, max_length=64)


class ArtifactExportInput(BaseModel):
    record_ids: list[str] = Field(min_length=1, max_length=100)
    format: Literal['json', 'csv']


class ArtifactAnnotationInput(BaseModel):
    note: str = Field(default='', max_length=2000)
    tags: list[str] = Field(default_factory=list, max_length=10)


class ProcessOgreInput(ProcessSrumInput):
    parser: Literal['srum', 'evtx', 'prefetch', 'firefox_history', 'registry_search', 'ntfs_info']


class ProcessLocalInput(ProcessSrumInput):
    parser: Literal['pcap', 'disk_image', 'lnk', 'memory']


class OrcInput(BaseModel):
    evidence_id: str = Field(min_length=1, max_length=64)
    host: str = Field(min_length=1, max_length=64)
    orc_id: str = Field(min_length=1, max_length=64)
    collection_start: str = Field(min_length=1, max_length=40)


class FolderItem(BaseModel):
    evidence_id: str = Field(min_length=1, max_length=64)
    parser: Literal['evtx', 'prefetch']


class FolderInput(BaseModel):
    host: str = Field(min_length=1, max_length=64)
    entries: list[FolderItem] = Field(min_length=1, max_length=20)


class ApprovedProcessing(BaseModel):
    evidence_id: str = Field(min_length=1, max_length=64)
    parser: Literal['srum', 'evtx', 'prefetch', 'firefox_history', 'registry_search', 'ntfs_info']
    host: str = Field(min_length=1, max_length=64, pattern=r'^[A-Za-z0-9_.-]+$')


class InvestigationInput(BaseModel):
    objective: str = Field(min_length=1, max_length=10000)
    authorize_external_data_transfer: Literal[True]
    approved_processing: list[ApprovedProcessing] = Field(default_factory=list, max_length=20)
    max_steps: int = Field(default=8, ge=1, le=8)


class NoteInput(BaseModel):
    text: str


class ReportReviewInput(BaseModel):
    review: Literal['pending', 'approved', 'rejected']


class ReviewInput(BaseModel):
    review: Literal['pending', 'accepted', 'rejected']


class CredentialsInput(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=200)


def create_app(data_root: Path, token: str, ui_dir: Path | None = None) -> FastAPI:
    if len(token) < 32:
        raise ValueError('ForensicBridge API token must contain at least 32 characters')
    data_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = Store(data_root / 'forensicbridge.sqlite3')
    users = Users(store)
    evidence = EvidenceStore(store, data_root / 'evidence')
    collections = Collections(evidence)
    findings = Findings(store)
    processing = Processing(store, evidence, data_root, os.environ.get('FORENSICBRIDGE_SRUM_IMAGE'), os.environ.get('FORENSICBRIDGE_OGRE_IMAGE'))
    processing.recover_interrupted()
    reports = Reports(store)
    model_settings = ModelSettings(data_root, ProviderConfig.from_environment())
    provider = OpenAICompatibleProvider(model_settings.current(), capacity_root=data_root.resolve())
    config_dir = os.environ.get('FORENSICBRIDGE_OGRE_CONFIG_DIR')
    agent = InvestigationAgent(store, data_root, provider, Path(config_dir) if config_dir else None)
    agent.recover_interrupted()
    mcp_client = LocalMCPClient(data_root, Path(config_dir) if config_dir else None)
    tasks: dict[str, asyncio.Task] = {}

    AUTH_EXEMPT = {'/api/auth/login', '/api/auth/register'}

    def authenticate(request: Request, authorization: str = Header(default='')):
        # Registration and login must be reachable without an existing credential.
        if request.url.path in AUTH_EXEMPT:
            return
        # The shared operator token remains valid for MCP, the agent and scripts.
        if hmac.compare_digest(authorization.encode(), ('Bearer ' + token).encode()):
            return
        # A per-user session token (from login/register) is also accepted.
        if authorization.startswith('Bearer ') and users.validate_session(authorization[7:]) is not None:
            return
        raise HTTPException(status_code=401, detail='Authentication required')

    app = FastAPI(title='ForensicBridge API', docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(authenticate)])

    @app.middleware('http')
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Frame-Options'] = 'DENY'
        if request.url.path == '/' or request.url.path.startswith('/api/'):
            response.headers['Cache-Control'] = 'no-store'
        if request.url.path == '/':
            response.headers['Content-Security-Policy'] = (
                "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
                "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        return response

    @app.exception_handler(KeyError)
    async def not_found(request: Request, exc: KeyError):
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=404, content={'detail': 'Record not found'})

    @app.exception_handler(ValueError)
    async def invalid(request: Request, exc: ValueError):
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=400, content={'detail': str(exc)})

    @app.exception_handler(OSError)
    async def storage_error(request: Request, exc: OSError):
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=409, content={'detail': 'Evidence or storage is unavailable; inspect the audit log for details.'})

    @app.get('/api/health')
    def health():
        return {'status': 'ok', 'scope': 'application database only'}

    @app.post('/api/auth/register', status_code=201)
    def register(value: CredentialsInput):
        return users.register(value.username, value.password)

    @app.post('/api/auth/login')
    def login(value: CredentialsInput):
        try:
            return users.login(value.username, value.password)
        except ValueError:
            raise HTTPException(status_code=401, detail='Invalid username or password')

    @app.post('/api/auth/logout')
    def logout(authorization: str = Header(default='')):
        if authorization.startswith('Bearer '):
            users.logout(authorization[7:])
        return {'status': 'signed out'}

    @app.get('/api/auth/me')
    def whoami(authorization: str = Header(default='')):
        session = users.validate_session(authorization[7:]) if authorization.startswith('Bearer ') else None
        return {'username': session['username'] if session else None,
                'authenticated_by': 'session' if session else 'operator_token'}

    @app.post('/api/recovery/scan')
    def scan_interrupted_work():
        processing_count = processing.recover_interrupted()
        agent_count = agent.recover_interrupted()
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            store._audit(db, 'recovery.scanned', None, {'processing_interrupted':processing_count, 'investigations_interrupted':agent_count})
        return {'processing_interrupted':processing_count, 'investigations_interrupted':agent_count,
                'note':'Only confirmed-dead local owners are reconciled. Container cleanup is best-effort; unknown owners and operation outcomes require review.'}

    @app.get('/api/cases')
    def list_cases():
        return store.list_cases()

    @app.get('/api/search')
    def global_search(q: str):
        return store.global_search(q)

    @app.post('/api/cases', status_code=201)
    def create_case(value: CaseInput):
        return store.create_case(**value.model_dump())

    @app.get('/api/cases/{case_id}')
    def get_case(case_id: str):
        return store.get_case(case_id)

    @app.put('/api/cases/{case_id}')
    def update_case(case_id: str, value: CaseUpdate):
        return store.update_case(case_id, **value.model_dump())

    @app.get('/api/cases/{case_id}/assets')
    def list_case_assets(case_id: str):
        return store.case_assets(case_id)

    @app.post('/api/cases/{case_id}/assets', status_code=201)
    def add_case_asset(case_id: str, value: CaseAssetInput):
        return store.add_case_asset(case_id, **value.model_dump())

    @app.put('/api/cases/{case_id}/assets/{asset_id}/status')
    def update_case_asset(case_id: str, asset_id: str, value: CaseAssetStatus):
        return store.set_case_asset_status(case_id, asset_id, value.status)

    @app.get('/api/cases/{case_id}/evidence')
    def list_evidence(case_id: str):
        return evidence.list(case_id)

    @app.post('/api/cases/{case_id}/evidence', status_code=201)
    async def upload_evidence(request: Request, case_id: str, name: str = Query(max_length=255), category: str = Query(max_length=2000), source: str = Query(default='', max_length=2000), host: str = Query(default='', max_length=2000), acquisition: str = Query(default='', max_length=2000), acquisition_sha256: str = Header(default='', alias='X-Acquisition-SHA256', max_length=64, pattern=r'^(?:[0-9a-fA-F]{64})?$')):
        store.get_case(case_id)
        # Explicit streaming cap; a temporary file is never a processing target.
        fd, tmp = tempfile.mkstemp(prefix='upload-', dir=data_root)
        total = 0
        try:
            with os.fdopen(fd, 'wb') as file:
                async for chunk in request.stream():
                    total += len(chunk)
                    if total > evidence.max_bytes:
                        raise HTTPException(status_code=413, detail='Evidence exceeds configured size limit')
                    file.write(chunk)
            return evidence.register_file(case_id, Path(tmp), source=source, category=category, host=host, acquisition=acquisition, name=name, acquisition_sha256=acquisition_sha256)
        finally:
            Path(tmp).unlink(missing_ok=True)

    @app.get('/api/cases/{case_id}/evidence/{evidence_id}')
    def get_evidence(case_id: str, evidence_id: str):
        return evidence.get(case_id, evidence_id)

    @app.get('/api/cases/{case_id}/evidence/{evidence_id}/acquisition-hashes')
    def acquisition_hashes(case_id: str, evidence_id: str):
        return evidence.acquisition_hashes(case_id, evidence_id)

    @app.post('/api/cases/{case_id}/evidence/{evidence_id}/acquisition-hashes', status_code=201)
    def record_acquisition_hash(case_id: str, evidence_id: str, value: AcquisitionHashInput):
        return evidence.record_acquisition_hash(case_id, evidence_id, **value.model_dump())

    @app.get('/api/cases/{case_id}/evidence/{evidence_id}/processing')
    def evidence_processing(case_id: str, evidence_id: str):
        return processing.evidence_runs(case_id, evidence_id)

    @app.put('/api/cases/{case_id}/evidence/{evidence_id}/metadata')
    def update_evidence_metadata(case_id: str, evidence_id: str, value: EvidenceMetadataUpdate):
        return evidence.update_metadata(case_id, evidence_id, values=value.values.model_dump(),
                                        expected=value.expected.model_dump())

    @app.get('/api/cases/{case_id}/evidence/{evidence_id}/preview')
    def preview_evidence(case_id: str, evidence_id: str, offset: int = Query(default=0, ge=0, le=9223372036854775807), length: int = Query(default=256, ge=1, le=4096)):
        return evidence.preview(case_id, evidence_id, offset=offset, length=length)

    @app.get('/api/cases/{case_id}/evidence/{evidence_id}/custody')
    def get_custody(case_id: str, evidence_id: str):
        return evidence.custody(case_id, evidence_id)

    @app.get('/api/cases/{case_id}/evidence/{evidence_id}/zip-members')
    def list_zip_members(case_id: str, evidence_id: str):
        return {'members': collections.list_members(case_id, evidence_id)}

    @app.post('/api/cases/{case_id}/evidence/{evidence_id}/zip-members', status_code=201)
    def import_zip_member(case_id: str, evidence_id: str, value: CollectionMemberInput):
        return collections.import_member(case_id, evidence_id, value.index, value.category, value.host)

    @app.post('/api/cases/{case_id}/evidence/{evidence_id}/custody', status_code=201)
    def add_custody(case_id: str, evidence_id: str, value: CustodyInput):
        return evidence.add_custody(case_id, evidence_id, **value.model_dump())

    @app.post('/api/cases/{case_id}/evidence/{evidence_id}/verify')
    def verify(case_id: str, evidence_id: str):
        return evidence.verify(case_id, evidence_id)

    @app.get('/api/processing/capabilities')
    def processing_capabilities():
        return {**processing.capabilities(), 'max_concurrent_workers':MAX_CONCURRENT_WORKERS, 'max_evidence_bytes':evidence.max_bytes, 'evidence_hash_algorithm':'SHA-256', 'note': 'A configured image does not prove parser availability, collection-mode support or artifact compatibility; rebuild the worker after updates. Built-in parsers run in a resource-limited subprocess, not an OS sandbox.'}

    @app.get('/api/cases/{case_id}/processing')
    def list_processing(case_id: str):
        return processing.list_runs(case_id)

    @app.get('/api/cases/{case_id}/processing/{run_id}/outputs')
    def processing_outputs(case_id: str, run_id: str):
        return processing.outputs(case_id, run_id)

    @app.post('/api/cases/{case_id}/processing/{run_id}/outputs/{output_file}/verify')
    def verify_processing_output(case_id: str, run_id: str, output_file: str):
        return processing.verify_output(case_id, run_id, output_file)

    @app.post('/api/cases/{case_id}/processing/{run_id}/timeline/rebuild')
    def rebuild_timeline(case_id: str, run_id: str):
        return processing.rebuild_timeline(case_id, run_id)

    @app.post('/api/cases/{case_id}/processing/{run_id}/correlation/rebuild')
    def rebuild_correlation(case_id: str, run_id: str):
        return processing.rebuild_entities(case_id, run_id)

    @app.get('/api/cases/{case_id}/correlations')
    def correlations(case_id: str, kind: str = '', query: str = '', limit: int = 50, record_id: str = ''):
        return processing.correlations(case_id, kind=kind, query=query, limit=limit, record_id=record_id)

    @app.post('/api/cases/{case_id}/processing/srum', status_code=201)
    def process_srum(case_id: str, value: ProcessSrumInput):
        try:
            return processing.process_srum(case_id, value.evidence_id, value.host)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc))

    @app.post('/api/cases/{case_id}/processing/ogre', status_code=201)
    def process_ogre(case_id: str, value: ProcessOgreInput):
        try:
            return processing.process_ogre(case_id, value.evidence_id, value.host, value.parser)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc))

    @app.post('/api/cases/{case_id}/processing/orc-evtx', status_code=201)
    def process_orc_evtx(case_id: str, value: OrcInput):
        try:
            return processing.process_orc_evtx(case_id, **value.model_dump())
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc))

    @app.post('/api/cases/{case_id}/processing/folder', status_code=201)
    def process_folder(case_id: str, value: FolderInput):
        try:
            return processing.process_folder(case_id, value.host, [entry.model_dump() for entry in value.entries])
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc))

    @app.post('/api/cases/{case_id}/processing/local', status_code=201)
    def process_local(case_id: str, value: ProcessLocalInput):
        try:
            return processing.process_local(case_id, value.evidence_id, value.host, value.parser)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc))

    @app.get('/api/cases/{case_id}/artifacts')
    def artifact_records(case_id: str, query: str = '', data_type: str = '', run_id: str = '',
                         limit: int = 100, offset: int = 0, host: str = '', start: str = '', end: str = '',
                         event_record_number: int | None = None, event_id: int | None = None):
        return processing.records(case_id, query=query, data_type=data_type, run_id=run_id,
                                  limit=limit, offset=offset, host=host, start=start, end=end,
                                  event_record_number=event_record_number, event_id=event_id)

    @app.post('/api/cases/{case_id}/artifacts/export')
    def export_artifacts(case_id: str, value: ArtifactExportInput):
        content = processing.export_records(case_id, value.record_ids, value.format)
        media = 'application/json' if value.format == 'json' else 'text/csv'
        return Response(content, media_type=media, headers={'Content-Disposition':f'attachment; filename="forensicbridge-artifacts.{value.format}"'})

    @app.get('/api/cases/{case_id}/artifacts/summary')
    def artifact_summary(case_id: str):
        return processing.artifact_summary(case_id)

    @app.get('/api/cases/{case_id}/artifacts/{record_id}')
    def artifact_record(case_id: str, record_id: str):
        return processing.record(case_id, record_id)

    @app.get('/api/cases/{case_id}/artifacts/{record_id}/annotations')
    def list_artifact_annotations(case_id: str, record_id: str):
        return processing.annotations(case_id, record_id)

    @app.post('/api/cases/{case_id}/artifacts/{record_id}/annotations', status_code=201)
    def add_artifact_annotation(case_id: str, record_id: str, value: ArtifactAnnotationInput):
        return processing.annotate(case_id, record_id, value.note, value.tags)

    @app.get('/api/cases/{case_id}/timeline')
    def get_timeline(case_id: str, start: str = '', end: str = '', host: str = '', data_type: str = '', query: str = '', limit: int = 100, offset: int = 0):
        return processing.timeline(case_id, start=start, end=end, host=host, data_type=data_type, query=query, limit=limit, offset=offset)

    @app.get('/api/cases/{case_id}/timeline/activity')
    def timeline_activity(case_id: str, start: str = '', end: str = '', host: str = '', data_type: str = '', query: str = ''):
        return processing.timeline_activity(case_id, start=start, end=end, host=host, data_type=data_type, query=query)

    @app.get('/api/cases/{case_id}/timeline/logon-sequences')
    def logon_sequences(case_id: str, start: str = '', end: str = '', host: str = '', limit: int = 10):
        return processing.logon_sequences(case_id, start=start, end=end, host=host, limit=limit)

    @app.get('/api/cases/{case_id}/timeline/export')
    def export_timeline(case_id: str, format: Literal['json', 'csv'], start: str = '', end: str = '', host: str = '', data_type: str = '', query: str = ''):
        content, total, truncated = processing.export_timeline(case_id, format=format, start=start, end=end, host=host, data_type=data_type, query=query)
        return Response(content, media_type='application/json' if format == 'json' else 'text/csv', headers={'Content-Disposition':f'attachment; filename="forensicbridge-timeline.{format}"', 'X-Timeline-Total':str(total), 'X-Timeline-Truncated':str(truncated).lower()})

    @app.get('/api/cases/{case_id}/findings')
    def list_findings(case_id: str):
        return findings.list(case_id)

    @app.post('/api/cases/{case_id}/findings', status_code=201)
    def add_finding(case_id: str, value: FindingInput):
        return findings.add(case_id, **value.model_dump())

    @app.put('/api/cases/{case_id}/findings/{finding_id}/review')
    def review_finding(case_id: str, finding_id: str, value: ReviewInput):
        findings.review(case_id, finding_id, value.review)
        return {'review': value.review}

    @app.get('/api/cases/{case_id}/notes')
    def list_notes(case_id: str):
        return findings.notes(case_id)

    @app.post('/api/cases/{case_id}/notes', status_code=201)
    def add_note(case_id: str, value: NoteInput):
        return findings.add_note(case_id, value.text)

    @app.get('/api/cases/{case_id}/reports')
    def list_reports(case_id: str):
        return reports.list(case_id)

    @app.get('/api/reports/metrics')
    def report_metrics():
        return store.report_metrics()

    @app.get('/api/dashboard/activity')
    def dashboard_activity():
        return store.recent_case_activity()

    @app.post('/api/cases/{case_id}/reports', status_code=201)
    def create_report(case_id: str):
        return reports.generate(case_id)

    @app.get('/api/cases/{case_id}/reports/{report_id}')
    def get_report(case_id: str, report_id: str):
        return reports.get(case_id, report_id)

    @app.put('/api/cases/{case_id}/reports/{report_id}/review')
    def review_report(case_id: str, report_id: str, value: ReportReviewInput):
        return reports.review(case_id, report_id, value.review)

    @app.get('/api/cases/{case_id}/reports/{report_id}/export')
    def export(case_id: str, report_id: str, format: Literal['json', 'csv', 'pdf'] = 'json'):
        content = reports.export(case_id, report_id, format)
        return Response(content, media_type={'json':'application/json', 'csv':'text/csv', 'pdf':'application/pdf'}[format], headers={'Content-Disposition': f'attachment; filename="report.{format}"'})

    @app.get('/api/mcp/status')
    async def mcp_status():
        try:
            return await mcp_client.status()
        except Exception:
            raise HTTPException(status_code=503, detail='MCP server unavailable')

    @app.get('/api/mcp/metrics')
    def mcp_metrics():
        return store.mcp_metrics()

    @app.post('/api/mcp/tools/{name}')
    async def mcp_test(name: str, arguments: dict):
        try:
            return await mcp_client.call(name, arguments)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception:
            raise HTTPException(status_code=503, detail='MCP invocation failed')

    @app.get('/api/model')
    def model_status():
        return {**provider.availability(), 'max_concurrent_investigations':MAX_CONCURRENT_INVESTIGATIONS}

    @app.get('/api/model/config')
    def model_configuration():
        return {**model_settings.public(), 'credential_configured':provider.availability()['credential_configured']}

    @app.put('/api/model/config')
    async def update_model_configuration(value: ModelConfigurationInput):
        nonlocal provider
        if any(not task.done() for task in tasks.values()):
            raise HTTPException(status_code=409, detail='Stop active investigations before changing the model provider')
        config = model_settings.save(value.base_url, value.model, value.api_key,
                                     clear_credential=value.clear_credential)
        replacement = OpenAICompatibleProvider(config, capacity_root=data_root.resolve())
        provider = replacement
        agent.provider = replacement
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            store._audit(db, 'model.configuration_updated', None,
                         {'provider':config.base_url, 'model':config.model,
                          'credential_updated':value.api_key is not None,
                          'credential_removed':value.clear_credential,
                          'credential_configured':replacement.availability()['credential_configured']})
        return {**model_settings.public(), **replacement.availability()}

    @app.post('/api/model/test')
    def test_model():
        selected_provider = provider
        result = selected_provider.probe()
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            store._audit(db, 'model.connectivity_tested', None, {'provider':selected_provider.config.base_url,'model':selected_provider.config.model,'completion_ok':result['completion_ok'],'tool_call_valid':result['tool_call_valid']})
        return result

    @app.get('/api/cases/{case_id}/investigations')
    def list_investigations(case_id: str):
        return agent.list(case_id)

    @app.get('/api/cases/{case_id}/investigations/{run_id}')
    def get_investigation(case_id: str, run_id: str):
        return agent.get(case_id, run_id)

    @app.post('/api/cases/{case_id}/investigations', status_code=202)
    async def start_investigation(case_id: str, value: InvestigationInput):
        if not provider.availability()['credential_configured']:
            raise HTTPException(status_code=503, detail='The model API credential is not configured')
        if value.approved_processing and not processing.ogre_image:
            raise HTTPException(status_code=503, detail='The native parser image is not configured')
        store.get_case(case_id)
        reservation = investigation_slot(data_root.resolve())
        try:
            reservation.__enter__()
        except InvestigationCapacityError:
            with store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                store._audit(db, 'agent.capacity_rejected', case_id, {'reason':'investigation_limit_reached'})
            raise HTTPException(status_code=429, detail='Investigation capacity is full; wait for an active investigation to finish and retry')
        except InvestigationSlotError:
            raise HTTPException(status_code=503, detail='Investigation capacity control is unavailable')
        run = None
        try:
            run = agent.prepare(case_id, value.objective, egress_approved=value.authorize_external_data_transfer, approved_processing=[item.model_dump() for item in value.approved_processing], max_steps=value.max_steps)
            task = asyncio.create_task(agent.execute(case_id, run['id']))
        except BaseException:
            try:
                if run is not None:
                    agent.cancel_queued(case_id, run['id'])
            finally:
                reservation.__exit__(None, None, None)
            raise
        tasks[run['id']] = task
        def release(done):
            tasks.pop(run['id'], None)
            reservation.__exit__(None, None, None)
        task.add_done_callback(release)
        return run

    @app.post('/api/cases/{case_id}/investigations/{run_id}/stop')
    async def stop_investigation(case_id: str, run_id: str):
        agent.get(case_id, run_id)
        task = tasks.get(run_id)
        if task is None or task.done():
            raise HTTPException(status_code=409, detail='Investigation is not running in this process')
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        agent.cancel_queued(case_id, run_id)
        return agent.get(case_id, run_id)

    @app.get('/api/audit')
    def audit(case_id: str | None = None, limit: int = Query(default=1000, ge=1, le=1000)):
        return store.list_audit(case_id, limit=limit)

    @app.post('/api/audit/search')
    def audit_search(value: AuditSearchInput):
        return store.search_audit(**value.model_dump())

    @app.get('/api/audit/checkpoint')
    def create_audit_checkpoint():
        checkpoint = store.audit_checkpoint()
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            store._audit(db, 'audit.checkpoint_created', None, {'sequence': checkpoint['sequence'], 'head_hash': checkpoint['head_hash']})
        return checkpoint

    @app.post('/api/audit/verify-checkpoint')
    def verify_audit_checkpoint(value: AuditCheckpointInput):
        result = store.verify_audit(value.model_dump())
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            store._audit(db, 'audit.checkpoint_verified', None, {'sequence': value.sequence, 'valid': result['valid']})
        return result

    @app.get('/api/audit/verify')
    def audit_verify():
        return store.verify_audit()

    if ui_dir is not None:
        ui_dir = ui_dir.resolve(strict=True)
        index = ui_dir / 'index.html'
        assets = ui_dir / 'assets'
        if index.is_symlink() or assets.is_symlink() or not index.is_file() or not assets.is_dir():
            raise ValueError('Frontend build must contain index.html and an assets directory')

        async def frontend_index(request: Request):
            return FileResponse(index, headers={'Cache-Control':'no-cache', 'X-Content-Type-Options':'nosniff'})

        # Mounted subapplications do not inherit API dependencies. Only the
        # public UI shell and its assets are served here; API routes above keep
        # the bearer-token dependency. No catch-all returns the shell for /api.
        frontend = Starlette(routes=[Route('/', frontend_index), Mount('/assets', StaticFiles(directory=assets), name='assets')])
        app.mount('/', frontend, name='frontend')

    return app
