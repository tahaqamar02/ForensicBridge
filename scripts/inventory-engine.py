#!/usr/bin/env python3
"""Inventory installed upstream XML mappings without claiming they have been tested."""
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / 'vendor/dfir-ogre-plugin-windows/configuration'
if not root.is_dir():
    raise SystemExit(f'Configuration directory missing: {root}')
items = []
for path in sorted(root.rglob('*.xml')):
    try:
        node = ET.parse(path).getroot()
        items.append({'mapping': str(path.relative_to(root)), 'root': node.tag, 'data_type': node.attrib.get('data_type')})
    except ET.ParseError as exc:
        items.append({'mapping': str(path.relative_to(root)), 'error': str(exc)})
print(json.dumps({'configuration_directory': str(root.resolve()), 'mappings': items, 'note': 'Configuration inventory only; compatibility and parser execution are not established.'}, indent=2))
