import json,sys
from pathlib import Path
from forensicbridge.store import Store
from forensicbridge.evidence import EvidenceStore
root=Path(sys.argv[1]); root.mkdir(parents=True, exist_ok=True)
if any(root.iterdir()):
 raise SystemExit('Fixture directory must be empty')
db=Store(root/'forensicbridge.sqlite3'); es=EvidenceStore(db,root/'evidence')
a=db.create_case('Race Alpha','','')['id']; b=db.create_case('Race Beta','','')['id']; ids=[]
for case,name in ((a,'alpha-one'),(b,'beta-one'),(b,'beta-two')):
 p=root/name; p.write_bytes(name.encode()); item=es.register_file(case,p,source='synthetic',category='test'); ids.append(item['id']); es.add_custody(case,item['id'],action='received',actor='custodian-'+name)
(root/'fixture.json').write_text(json.dumps({'alpha':a,'beta':b,'items':ids}))
