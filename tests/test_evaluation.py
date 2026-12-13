"""Ground-truth scoring must reflect delivered, case-scoped source records."""
import importlib.util
import json
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from pathlib import Path
from uuid import uuid4

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / 'backend'))
spec = importlib.util.spec_from_file_location('fixture_evaluation', PROJECT / 'scripts/evaluate-fixture.py')
evaluation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluation)
from forensicbridge.store import Store, now
from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing


class EvaluationTests(unittest.TestCase):
    def test_repeat_summary_counts_failed_trials_and_refuses_existing_output(self):
        repeat_spec = importlib.util.spec_from_file_location('repeat_evaluation', PROJECT/'scripts/evaluate-repeat.py')
        repeat = importlib.util.module_from_spec(repeat_spec); repeat_spec.loader.exec_module(repeat)
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)/'results';calls=[]
            def execute(command,**kwargs):
                calls.append(command)
                if len(calls)==2:return SimpleNamespace(returncode=1)
                path=Path(command[command.index('--output')+1])
                path.write_text(json.dumps({'status':'awaiting_review','elapsed_seconds':1,
                    'agent_assessment':{'expected_record_cited_in_candidate':True},
                    'prefetch_assessment':{'expected_run_count_reference_cited':True,'evidence_hash_match':True},
                    'evidence_hash_match':True,'audit_chain_valid':True}))
                return SimpleNamespace(returncode=0)
            args=['evaluate-repeat.py','--windows-dir',temp,'--image','test','--output-dir',str(output),'--repetitions','3','--authorize-model-egress']
            with patch.object(sys,'argv',args),patch.object(repeat.subprocess,'run',side_effect=execute),patch('builtins.print'):
                repeat.main()
                with self.assertRaises(FileExistsError):repeat.main()
            result=json.loads((output/'summary.json').read_text())
            self.assertEqual(result['total'],3);self.assertEqual(result['both_expected_records_cited'],2)
            self.assertEqual(result['trials'][1]['status'],'harness_failed')

    def test_agent_scoring_requires_delivered_citation_and_matching_case(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); db = Store(root / 'db'); evidence = EvidenceStore(db,root / 'evidence')
            Processing(db,evidence,root,None)
            case = db.create_case('A','','')['id']; other = db.create_case('B','','')['id']
            source = root / 'source'; source.write_bytes(b'synthetic')
            item = evidence.register_file(case,source,source='test',category='test')
            run_id, record_id = str(uuid4()), str(uuid4())
            record = {'system':{'event_record_id':1,'event_id':403},'timestamp':evaluation.EXPECTED_TIMESTAMP}
            with db.connect() as conn:
                conn.execute('INSERT INTO processing_runs VALUES (?,?,?,?,?,?,?,?,?)',(run_id,case,item['id'],'evtx','completed',now(),now(),1,None))
                conn.execute('INSERT INTO artifact_records VALUES (?,?,?,?,?,?,?,?)',(record_id,case,item['id'],run_id,'windows_events','ogre.windows_events.jsonl',1,json.dumps(record)))
            result = {'is_error':False,'content':{'records':[{'id':record_id,'evidence_id':item['id']}]}}
            run = {'events':[{'kind':'tool_result','payload':{'tool':'search_artifact_records','result':result}}], 'candidate_findings':[{'record_ids':[record_id]}], 'rejected_findings':0}
            score = evaluation.assess_agent(run,db,case,item['id'])
            self.assertTrue(score['expected_record_reference_delivered'])
            self.assertTrue(score['expected_record_cited_in_candidate'])
            self.assertEqual(score['review_candidates'],run['candidate_findings'])
            self.assertEqual(score['review_records'][0]['record'],record)
            self.assertEqual(score['review_records'][0]['evidence_id'],item['id'])
            self.assertTrue(score['review_records'][0]['reference_delivered'])
            self.assertFalse(evaluation.assess_agent(run,db,other,item['id'])['expected_record_cited_in_candidate'])
            self.assertEqual(evaluation.assess_agent(run,db,other,item['id'])['review_records'],[])
            run['candidate_findings'] = []
            self.assertFalse(evaluation.assess_agent(run,db,case,item['id'])['expected_record_cited_in_candidate'])
            run['candidate_findings'] = [{'record_ids':[record_id]}]
            result['content']['records'][0]['content_omitted'] = True
            self.assertFalse(evaluation.assess_agent(run,db,case,item['id'])['expected_record_reference_delivered'])
            self.assertFalse(evaluation.assess_agent(run,db,case,item['id'])['expected_record_cited_in_candidate'])
            result['content']['records'][0]['content_omitted'] = False
            result['is_error'] = True
            self.assertFalse(evaluation.assess_agent(run,db,case,item['id'])['expected_record_reference_delivered'])

    def test_search_diagnostics_are_attached_to_the_matching_request(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); db=Store(root/'db'); evidence=EvidenceStore(db,root/'evidence'); Processing(db,evidence,root,None)
            case=db.create_case('Evaluation','','')['id']; source=root/'source'; source.write_bytes(b'synthetic')
            item=evidence.register_file(case,source,source='test',category='test')
            events=[{'kind':'tool_requested','payload':{'tool':'search_artifact_records','arguments':{'event_record_number':1,'data_type':'windows_events','limit':5}}},
                    {'kind':'tool_result','payload':{'tool':'search_artifact_records','result':{'is_error':False,'content':{'records':[],'truncated':False,'next_offset':None}}}}]
            result=evaluation.assess_agent({'events':events,'candidate_findings':[]},db,case,item['id'])
            call=result['tool_requests'][0]
            self.assertEqual(call['event_filters'],{'event_record_number':1})
            self.assertEqual(call['search_parameters'],{'data_type':'windows_events','limit':5})
            self.assertEqual(call['search_result'],{'is_error':False,'record_count':0,'truncated':False,'next_offset':None,'agent_context_truncated':False,'raw_json_omitted_for_context':False})


if __name__ == '__main__':
    unittest.main()
