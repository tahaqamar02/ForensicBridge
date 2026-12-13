import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
try:
    import httpx
    from forensicbridge.provider import OpenAICompatibleProvider, ProviderConfig, ProviderError
except ImportError:
    httpx = None


@unittest.skipIf(httpx is None, 'httpx unavailable')
class ProviderTests(unittest.TestCase):
    def test_cancelled_async_wait_keeps_capacity_until_request_finishes(self):
        import asyncio
        import threading
        from forensicbridge.model_slots import model_slot
        started, release, finished = threading.Event(), threading.Event(), threading.Event()
        def handler(request):
            started.set()
            if not release.wait(5): raise RuntimeError('test request was not released')
            return httpx.Response(200,json={'choices':[{'message':{'content':'ok'}}]})
        async def run(root):
            provider=OpenAICompatibleProvider(ProviderConfig(api_key_env='FB_TEST_KEY'),httpx.MockTransport(handler),capacity_root=root)
            self.assertEqual(provider.availability()['max_concurrent_requests'],2)
            def invoke():
                try: return provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
                finally: finished.set()
            task=asyncio.create_task(asyncio.to_thread(invoke))
            try:
                self.assertTrue(await asyncio.to_thread(started.wait,5))
                task.cancel()
                with self.assertRaises(asyncio.CancelledError): await task
                with model_slot(root):
                    with self.assertRaisesRegex(ProviderError,'capacity is full'):
                        provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
                release.set()
                self.assertTrue(await asyncio.to_thread(finished.wait,5))
                with model_slot(root), model_slot(root): pass
            finally:
                release.set()
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ,{'FB_TEST_KEY':'synthetic-key'}):
            asyncio.run(run(Path(directory)))

    def test_model_slots_are_shared_between_processes(self):
        import subprocess
        from forensicbridge.model_slots import model_slot
        script='''from pathlib import Path
from forensicbridge.model_slots import model_slot,ModelCapacityError
import sys
try:
 with model_slot(Path(sys.argv[1])): print('acquired')
except ModelCapacityError: print('full')
'''
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);env=os.environ.copy();env['PYTHONPATH']=str(Path(__file__).resolve().parents[1]/'backend')
            with model_slot(root),model_slot(root):
                response=subprocess.run([sys.executable,'-c',script,str(root)],env=env,capture_output=True,text=True,timeout=5,check=True)
                self.assertEqual(response.stdout.strip(),'full')
            response=subprocess.run([sys.executable,'-c',script,str(root)],env=env,capture_output=True,text=True,timeout=5,check=True)
            self.assertEqual(response.stdout.strip(),'acquired')

    def test_investigation_slots_are_shared_between_processes(self):
        import subprocess
        from forensicbridge.model_slots import investigation_slot, model_slot
        script='''from pathlib import Path
from forensicbridge.model_slots import investigation_slot,InvestigationCapacityError
import sys
try:
 with investigation_slot(Path(sys.argv[1])): print('acquired')
except InvestigationCapacityError: print('full')
'''
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);env=os.environ.copy();env['PYTHONPATH']=str(Path(__file__).resolve().parents[1]/'backend')
            with investigation_slot(root),investigation_slot(root),model_slot(root):
                response=subprocess.run([sys.executable,'-c',script,str(root)],env=env,capture_output=True,text=True,timeout=5,check=True)
                self.assertEqual(response.stdout.strip(),'full')
            response=subprocess.run([sys.executable,'-c',script,str(root)],env=env,capture_output=True,text=True,timeout=5,check=True)
            self.assertEqual(response.stdout.strip(),'acquired')

    @unittest.skipUnless(getattr(os,'O_NOFOLLOW',0), 'no O_NOFOLLOW support')
    def test_model_slot_rejects_symlink_without_provider_request(self):
        calls=[]
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ,{'FB_TEST_KEY':'synthetic-key'}):
            root=Path(directory);outside=root/'outside';outside.mkdir();(root/'.model-slots').symlink_to(outside,target_is_directory=True)
            provider=OpenAICompatibleProvider(ProviderConfig(api_key_env='FB_TEST_KEY'),httpx.MockTransport(lambda request:calls.append(request)),capacity_root=root)
            with self.assertRaisesRegex(ProviderError,'capacity control is unavailable'):
                provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
            self.assertEqual(calls,[]);self.assertEqual(list(outside.iterdir()),[])

    def test_provider_stream_limits_response_and_does_not_read_error_body(self):
        from forensicbridge.provider import public_provider_error
        class Stream(httpx.SyncByteStream):
            def __init__(self,chunks): self.chunks,self.reads,self.closed=chunks,0,False
            def __iter__(self):
                for chunk in self.chunks:
                    self.reads+=1
                    yield chunk
            def close(self): self.closed=True
        with patch.dict(os.environ,{'FB_TEST_KEY':'synthetic-key'}), patch('forensicbridge.provider.MAX_RESPONSE_BYTES',128):
            large=Stream([b'x'*64,b'y'*65,b'z'*64])
            provider=OpenAICompatibleProvider(ProviderConfig(api_key_env='FB_TEST_KEY'),httpx.MockTransport(lambda request:httpx.Response(200,stream=large)))
            with self.assertRaisesRegex(ProviderError,'exceeds the size limit') as raised:
                provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
            self.assertEqual(public_provider_error(raised.exception),'Model provider response exceeds the size limit')
            self.assertEqual(large.reads,2);self.assertTrue(large.closed)
            denied=Stream([b'secret error body'])
            provider.transport=httpx.MockTransport(lambda request:httpx.Response(403,stream=denied))
            with self.assertRaisesRegex(ProviderError,'HTTP 403'):
                provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
            self.assertEqual(denied.reads,0);self.assertTrue(denied.closed)
            advertised=Stream([b'never read'])
            provider.transport=httpx.MockTransport(lambda request:httpx.Response(200,headers={'Content-Length':'129'},stream=advertised))
            with self.assertRaisesRegex(ProviderError,'exceeds the size limit'):
                provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
            self.assertEqual(advertised.reads,0);self.assertTrue(advertised.closed)
            encoded=Stream([b'compressed data'])
            provider.transport=httpx.MockTransport(lambda request:httpx.Response(200,headers={'Content-Encoding':'br'},stream=encoded))
            with self.assertRaisesRegex(ProviderError,'unsupported content encoding'):
                provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
            self.assertEqual(encoded.reads,0);self.assertTrue(encoded.closed)

    def test_gzip_response_is_streamed_and_bounded_after_decompression(self):
        import gzip
        class Stream(httpx.SyncByteStream):
            def __init__(self,chunks): self.chunks,self.closed=chunks,False
            def __iter__(self): yield from self.chunks
            def close(self): self.closed=True
        valid=gzip.compress(json.dumps({'choices':[{'message':{'content':'fixture'}}]}).encode())
        with patch.dict(os.environ,{'FB_TEST_KEY':'synthetic-key'}), patch('forensicbridge.provider.MAX_RESPONSE_BYTES',256):
            stream=Stream([valid[:7],valid[7:20],valid[20:]])
            provider=OpenAICompatibleProvider(ProviderConfig(api_key_env='FB_TEST_KEY'),httpx.MockTransport(lambda request:httpx.Response(200,headers={'Content-Encoding':'gzip'},stream=stream)))
            result=provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
            self.assertEqual(result['content'],'fixture');self.assertTrue(stream.closed)
            template=json.dumps({'choices':[{'message':{'content':''}}]}).encode()
            exact=json.dumps({'choices':[{'message':{'content':'x'*(256-len(template))}}]}).encode()
            self.assertEqual(len(exact),256)
            provider.transport=httpx.MockTransport(lambda request:httpx.Response(200,headers={'Content-Encoding':'gzip'},stream=Stream([gzip.compress(exact)])))
            self.assertEqual(len(provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)['content']),256-len(template))
            bomb=Stream([gzip.compress(b'x'*4096)])
            provider.transport=httpx.MockTransport(lambda request:httpx.Response(200,headers={'Content-Encoding':'gzip'},stream=bomb))
            with self.assertRaisesRegex(ProviderError,'exceeds the size limit'):
                provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
            self.assertTrue(bomb.closed)
            for bad in (valid[:-4],valid+b'trailing',b'not gzip',valid+valid):
                with self.subTest(size=len(bad)):
                    provider.transport=httpx.MockTransport(lambda request:httpx.Response(200,headers={'Content-Encoding':'gzip'},stream=Stream([bad])))
                    with self.assertRaisesRegex(ProviderError,'invalid response'):
                        provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)

    def test_provider_stream_checks_total_elapsed_time(self):
        import time
        class Slow(httpx.SyncByteStream):
            def __iter__(self):
                time.sleep(.12)
                yield b'{}'
        provider=OpenAICompatibleProvider(ProviderConfig(api_key_env='FB_TEST_KEY',timeout_seconds=.05),httpx.MockTransport(lambda request:httpx.Response(200,stream=Slow())))
        with patch.dict(os.environ,{'FB_TEST_KEY':'synthetic-key'}):
            with self.assertRaisesRegex(ProviderError,'timed out'):
                provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)
            class SlowEmpty(httpx.SyncByteStream):
                def __iter__(self):
                    time.sleep(.12)
                    return iter(())
            provider.transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=SlowEmpty()))
            with self.assertRaisesRegex(ProviderError,'timed out'):
                provider.complete([{'role':'user','content':'synthetic'}],[],evidence_egress_approved=True)

    def test_private_credential_file_is_sent_only_as_bearer(self):
        requests = []
        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={'choices': [{'message': {'content': 'fixture'}}]})
        with tempfile.TemporaryDirectory() as directory:
            credential = Path(directory) / 'model-key'
            credential.write_text('fixture-private-key\n')
            credential.chmod(0o600)
            settings = {'FORENSICBRIDGE_MODEL_KEY_FILE': str(credential)}
            with patch.dict(os.environ, settings, clear=True):
                provider = OpenAICompatibleProvider(ProviderConfig.from_environment(), httpx.MockTransport(handler))
                self.assertTrue(provider.availability()['credential_configured'])
                self.assertNotIn('fixture-private-key', json.dumps(provider.availability()))
                provider.complete([{'role':'user','content':'Synthetic check'}], [], evidence_egress_approved=True)
                self.assertEqual(requests[0].headers['Authorization'], 'Bearer fixture-private-key')
                self.assertNotIn(b'fixture-private-key', requests[0].content)
                self.assertEqual(json.loads(requests[0].content)['model'], 'nvidia/nemotron-3-ultra-550b-a55b')
                credential.chmod(0o644)
                self.assertFalse(provider.availability()['credential_configured'])
                with self.assertRaisesRegex(ProviderError, 'owner-only'):
                    provider.complete([{'role':'user','content':'Synthetic check'}], [], evidence_egress_approved=True)
                credential.chmod(0o600)
                alias = Path(directory) / 'alias'
                alias.symlink_to(credential)
                with patch.dict(os.environ, {'FORENSICBRIDGE_MODEL_KEY_FILE': str(alias)}):
                    alias_provider = OpenAICompatibleProvider(ProviderConfig.from_environment())
                    self.assertFalse(alias_provider.availability()['credential_configured'])
            self.assertEqual(len(requests), 1)

    def test_default_nvidia_file_is_not_selected_for_alternate_provider(self):
        with patch.dict(os.environ, {'FORENSICBRIDGE_MODEL_BASE_URL': 'https://provider.example/v1'}, clear=True):
            self.assertIsNone(ProviderConfig.from_environment().api_key_file)

    def test_egress_requires_explicit_authorization(self):
        calls = []
        def handler(request):
            calls.append(request)
            return httpx.Response(200, json={'choices': [{'message': {'role': 'assistant', 'content': 'test'}}]})
        provider = OpenAICompatibleProvider(ProviderConfig(api_key_env='FB_TEST_KEY'), httpx.MockTransport(handler))
        with patch.dict(os.environ, {'FB_TEST_KEY': 'test-secret'}):
            with self.assertRaises(ProviderError):
                provider.complete([{'role': 'user', 'content': 'sensitive'}], [], evidence_egress_approved=False)
            self.assertEqual(calls, [])
            result = provider.complete([{'role': 'user', 'content': 'synthetic'}], [], evidence_egress_approved=True)
            self.assertEqual(result['content'], 'test')
            self.assertEqual(calls[0].headers['Accept-Encoding'], 'identity')
            self.assertEqual(json.loads(calls[0].content)['model'], provider.config.model)
            self.assertNotIn('tools', json.loads(calls[0].content))

    def test_rate_limit_and_unavailable_credential(self):
        provider = OpenAICompatibleProvider(ProviderConfig(api_key_env='FB_TEST_KEY'), httpx.MockTransport(lambda request: httpx.Response(429)))
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ProviderError):
                provider.complete([{'role':'user','content':'test'}], [], evidence_egress_approved=True)
        with patch.dict(os.environ, {'FB_TEST_KEY': 'test-secret'}):
            with self.assertRaisesRegex(ProviderError, 'rate limit'):
                provider.complete([{'role':'user','content':'test'}], [], evidence_egress_approved=True)

    def test_authorization_errors_are_actionable_and_sanitized(self):
        for status in (401, 403):
            with self.subTest(status=status), patch.dict(os.environ, {'FB_TEST_KEY': 'test-secret'}):
                provider = OpenAICompatibleProvider(
                    ProviderConfig(api_key_env='FB_TEST_KEY'),
                    httpx.MockTransport(lambda request: httpx.Response(status, text='test-secret')))
                result = provider.probe()
                self.assertFalse(result['completion_ok'])
                self.assertIn('rejected authorization', result['message'])
                self.assertIn(str(status), result['message'])
                self.assertNotIn('test-secret', result['message'])

    def test_wrapped_provider_errors_do_not_disclose_mixed_exceptions(self):
        from forensicbridge.provider import public_provider_failure
        known=ProviderError('Model provider request timed out')
        self.assertEqual(public_provider_failure(ExceptionGroup('wrapped',[known])),str(known))
        self.assertIsNone(public_provider_failure(ExceptionGroup('mixed',[known,RuntimeError('secret')])) )
        self.assertEqual(public_provider_failure(ProviderError('private response body')),'Model provider request failed')

    def test_insecure_provider_url_rejected(self):
        with self.assertRaises(ValueError):
            ProviderConfig(base_url='http://example.com')

    def test_synthetic_probe_checks_tool_call_without_case_data(self):
        requests = []
        def handler(request):
            requests.append(request)
            call = {'id':'test-call','type':'function','function':{'name':'forensicbridge_probe','arguments':json.dumps({'nonce':'forensicbridge-connectivity-check'})}}
            return httpx.Response(200,json={'choices':[{'finish_reason':'tool_calls','message':{'role':'assistant','tool_calls':[call]}}]})
        provider = OpenAICompatibleProvider(ProviderConfig(api_key_env='FB_TEST_KEY'), httpx.MockTransport(handler))
        with patch.dict(os.environ, {'FB_TEST_KEY':'synthetic-secret'}):
            self.assertFalse(provider.availability()['connectivity_tested'])
            result = provider.probe()
            self.assertTrue(result['completion_ok'])
            self.assertTrue(result['tool_call_valid'])
            payload = json.loads(requests[0].content)
            self.assertEqual(payload['tools'][0]['function']['name'],'forensicbridge_probe')
            self.assertNotIn('synthetic-secret',requests[0].content.decode())
            self.assertNotIn('case_id',requests[0].content.decode())
            self.assertTrue(provider.availability()['last_probe']['tool_call_valid'])

    def test_probe_distinguishes_response_without_valid_tool_call_and_truncation(self):
        provider = OpenAICompatibleProvider(ProviderConfig(api_key_env='FB_TEST_KEY'), httpx.MockTransport(lambda request: httpx.Response(200,json={'choices':[{'message':{'role':'assistant','content':'No tool call'}}]})))
        with patch.dict(os.environ, {'FB_TEST_KEY':'synthetic-secret'}):
            result = provider.probe()
            self.assertTrue(result['completion_ok'])
            self.assertFalse(result['tool_call_valid'])
            provider.transport = httpx.MockTransport(lambda request: httpx.Response(200,json={'choices':[{'finish_reason':'length','message':{'role':'assistant','content':'partial'}}]}))
            self.assertIn('truncated',provider.probe()['message'])
            provider.transport = httpx.MockTransport(lambda request: httpx.Response(202,json={}))
            self.assertIn('pending',provider.probe()['message'])
            provider.transport = httpx.MockTransport(lambda request: httpx.Response(200,content=b'['*1500+b']'*1500))
            self.assertIn('invalid response',provider.probe()['message'])
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(provider.probe()['completion_ok'])
