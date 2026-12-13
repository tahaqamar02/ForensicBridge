import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('docker_check',PROJECT/'scripts/check-docker-no-model.py')
check=importlib.util.module_from_spec(spec);spec.loader.exec_module(check)


class Response:
    def __init__(self,value):self.value=value
    def raise_for_status(self):pass
    def json(self):return self.value


class FixtureClient:
    def __init__(self,record_count):self.record_count=record_count
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def get(self,path,**kwargs):
        if path=='/api/model':return Response({'credential_configured':False})
        if path=='/api/audit/verify':return Response({'valid':True})
        return Response({'records':[{'record':{'timestamp':'2016-04-26T21:30:13.520562+00:00'}}]})
    def post(self,path,**kwargs):
        if path=='/api/cases':return Response({'id':'case'})
        if path.endswith('/evidence'):return Response({'id':'evidence'})
        if path.endswith('/processing/ogre'):return Response({'status':'completed','record_count':self.record_count})
        return Response({'match':True})


class DockerCheckTests(unittest.TestCase):
    def test_failure_is_recorded_and_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);fixture=root/'fixture';fixture.write_bytes(b'synthetic');token=root/'token';token.write_text('test-token')
            output=root/'result.json';args=['check','--base-url','http://127.0.0.1:8765','--token-file',str(token),'--fixture',str(fixture),'--output',str(output),'--create-test-case']
            with patch.object(sys,'argv',args),patch.object(check,'EXPECTED',hashlib.sha256(b'synthetic').hexdigest()),patch.object(check.httpx,'Client',return_value=FixtureClient(122)),patch('builtins.print'):
                with self.assertRaises(SystemExit):check.main()
            result=json.loads(output.read_text());self.assertFalse(result['passed']);self.assertEqual(result['record_count'],122)


if __name__=='__main__':unittest.main()
