import sys
import unittest
from pathlib import Path
from uuid import uuid4
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.timeline import normalize_timestamp, project


class TimelineTests(unittest.TestCase):
    def test_timezone_normalization_retains_nanoseconds(self):
        self.assertEqual(normalize_timestamp('2025-01-02T03:04:05.123456789+05:30'), '2025-01-01T21:34:05.123456789Z')
        self.assertEqual(normalize_timestamp('2025-01-01T21:34:05Z'), '2025-01-01T21:34:05.000000000Z')
        self.assertIsNone(normalize_timestamp('2025-01-01T21:34:05'))
        self.assertIsNone(normalize_timestamp('2025-01-01T21:34:05.1234567890Z'))

    def test_event_meanings_are_explicit_and_undated_omitted(self):
        rid = str(uuid4())
        row = {'run_date':'2023-05-15T08:40:54.446173+00:00', 'executable':'CMD.EXE', 'ogre_md':{'computer':'host'}}
        event = project(rid, 'prefetch', row)[0]
        self.assertEqual(event['meaning'], 'Prefetch recorded run time')
        self.assertEqual(event['host'], 'host')
        self.assertEqual(event['timestamp_field'], 'run_date')
        self.assertEqual(project(rid, 'prefetch', {'run_date':'2023-05-15T08:40:54'}), [])
        self.assertEqual(project(rid, 'unknown', row), [])
        self.assertIn('aggregated telemetry', project(rid, 'srum_app_timeline', {'timestamp':'2023-01-01T00:00:00Z'})[0]['description'])
