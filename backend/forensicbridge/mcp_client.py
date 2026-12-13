"""Short-lived, local stdio MCP client used for server management."""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class LocalMCPClient:
    def __init__(self, root: Path, config_dir: Path | None = None):
        self.root, self.config_dir = root, config_dir

    def parameters(self) -> StdioServerParameters:
        env = {key: os.environ[key] for key in ('PATH', 'HOME', 'VIRTUAL_ENV', 'PYTHONPATH', 'LANG', 'LC_ALL', 'FORENSICBRIDGE_OGRE_EXECUTABLE', 'FORENSICBRIDGE_SRUM_IMAGE', 'FORENSICBRIDGE_OGRE_IMAGE') if key in os.environ}
        env['FORENSICBRIDGE_DATA_DIR'] = str(self.root)
        if self.config_dir:
            env['FORENSICBRIDGE_OGRE_CONFIG_DIR'] = str(self.config_dir)
        return StdioServerParameters(command=sys.executable, args=['-m', 'forensicbridge.mcp_server'], env=env)

    async def status(self) -> dict[str, Any]:
        async def inspect():
            async with stdio_client(self.parameters()) as (read, write):
                async with ClientSession(read, write) as session:
                    initialized = await session.initialize()
                    tools = await session.list_tools()
                    engine = await session.call_tool('engine_status', {})
                    return {'connected': True, 'server': initialized.serverInfo.model_dump(mode='json'),
                            'protocol_version': initialized.protocolVersion,
                            'tools': [{'name': item.name, 'description': item.description, 'input_schema': item.inputSchema} for item in tools.tools],
                            'engine': engine.structuredContent, 'engine_error': bool(engine.isError),
                            'transport': 'on-demand stdio'}
        return await asyncio.wait_for(inspect(), timeout=20)

    async def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name not in {'engine_status', 'list_mappings', 'list_cases', 'list_case_evidence', 'get_evidence_custody', 'get_evidence_acquisition_hashes', 'verify_evidence', 'search_case_evidence', 'search_artifact_records', 'list_processing_runs', 'process_srum', 'process_ogre', 'get_timeline', 'get_logon_sequences', 'get_artifact_record', 'get_correlations', 'list_case_findings', 'list_zip_members', 'import_zip_member'}:
            raise ValueError('MCP function is not permitted')
        async def invoke():
            async with stdio_client(self.parameters()) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool(name, arguments)
                    return {'is_error': bool(result.isError), 'result': result.structuredContent,
                            'content': [item.model_dump(mode='json') for item in result.content] if result.structuredContent is None else []}
        return await asyncio.wait_for(invoke(), timeout=150 if name in {'process_srum', 'process_ogre', 'get_timeline', 'get_logon_sequences', 'get_artifact_record', 'get_correlations', 'list_case_findings', 'list_zip_members', 'import_zip_member'} else 30)
