#!/usr/bin/env python3
"""Directly test upstream SRUM plugin; this does not validate the OGRE CLI."""
import hashlib, importlib, json, sys, tempfile, types
from pathlib import Path
from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
source=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/'vendor/dfir-ogre-plugin-windows'
database=source/'tests/data/srum/SRUDB.dat'
config=source/'configuration/srum.xml'
expected='fb3b913c8a94fae7d73f6d5641af9dd1a0040133744e07927082214a436d5c00'
digest=lambda:hashlib.sha256(database.read_bytes()).hexdigest()
assert digest()==expected
# Load the actual upstream SRUM plugin without importing unrelated Windows plugins.
pkg=types.ModuleType('dfir_ogre_plugin_windows')
pkg.__path__=[str(source/'src/dfir_ogre_plugin_windows')]
sys.modules[pkg.__name__]=pkg
Srum=importlib.import_module('dfir_ogre_plugin_windows.srum').Srum
with tempfile.TemporaryDirectory(prefix='fb-srum-direct-') as output:
 report=Srum().parse(str(database),str(config),RunConfiguration([OutputConfiguration('srum',output)]),Metadata('fixture-host'))
 assert report.num_errors==0, report.last_error
 count=sum(f.num_lines for o in report.output_reports for f in o.file_reports)
 assert count==2355,count
 timeline=[json.loads(line) for line in (Path(output)/'srum.srum_app_timeline.jsonl').read_text().splitlines()]
 sample=next(row for row in timeline if row['incremental_id']==94)
 assert len(timeline)==1660 and sample['timestamp']=='2022-03-10T16:34:59.999999+00:00' and sample['app_id']=='!!spoolsv.exe!2015/05/01:18:16:33!d7253!'
 print('Verified 1660 timeline records and upstream reference fields')
 paths=list(Path(output).rglob('*'))
 print('Files:',[p.name for p in paths if p.is_file()])
 print('Upstream SRUM plugin records:',count,'output files:',sum(p.is_file() for p in paths))
assert digest()==expected
print('Source SHA-256 unchanged:',expected)
