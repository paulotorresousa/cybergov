import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from identity_worker import _identity_sequence


class IdentityWorkerTests(unittest.TestCase):
    def event(self, category, minute, source='192.0.2.90', event_id=None):
        return {'category': category, 'timestamp': f'2026-11-03T12:{minute:02d}:00Z',
                'source_ip': source, 'event_id': event_id or f'{category}-{minute}'}

    def test_success_must_follow_threshold_failures_from_correlated_origin(self):
        events = [self.event('authentication_failure', value) for value in range(1, 9)]
        events.append(self.event('authentication_success', 9))
        selected = _identity_sequence(events, 8, True)
        self.assertEqual(len(selected), 9)

    def test_success_before_failures_is_not_eligible(self):
        events = [self.event('authentication_success', 0)]
        events += [self.event('authentication_failure', value) for value in range(1, 9)]
        self.assertIsNone(_identity_sequence(events, 8, True))

    def test_missing_event_id_fails_closed(self):
        events = [self.event('authentication_failure', value) for value in range(1, 9)]
        events[-1]['event_id'] = ''
        self.assertIsNone(_identity_sequence(events, 8, False))


if __name__ == '__main__':
    unittest.main()
