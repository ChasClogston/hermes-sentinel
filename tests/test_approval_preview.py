"""Structured approval previews contain the proposed target, not the payload."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from sentinel.config import validate_policy
from sentinel.engine import evaluate
from sentinel.hermes_adapter import SentinelHook, normalize
from sentinel.settings import ProfileSettings

CANARY = 'SYNTHETIC_PRIVATE_VALUE'


def synthetic_redactor(value, **kwargs):
    return value.replace(CANARY, '[redacted]')


class StructuredApprovals(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.base = Path(directory).resolve()
        self.home = self.base / '.hermes'
        self.home.mkdir()
        self.journal = self.base / 'journal.jsonl'
        binding = ProfileSettings(self.home, 'enforce', 'settings', None, 'basic')
        self.hook = SentinelHook('', str(self.journal), b'x' * 32, binding_resolver=lambda: binding)
        self.enterContext(patch('sentinel.audit_detail._redactor', return_value=synthetic_redactor))

    def test_targets_and_one_shot_keys_but_no_payload_or_journal_leak(self):
        a, b = str(self.base / 'a.md'), str(self.base / 'b.md')
        url, img = 'https://example.invalid/a?view=short', 'https://images.example.invalid/photo.png'
        changes = f'*** Begin Patch\n*** Add File: {a}\n+{CANARY}\n*** Add File: {b}\n+text\n*** End Patch'
        keys = set()
        cases = [
            ('read_file', {'path': a}, [a]),
            ('write_file', {'path': b, 'content': CANARY}, [b]),
            ('patch', {'mode': 'patch', 'patch': changes}, [a, b]),
            ('search_files', {'path': a, 'pattern': 'sample', 'target': 'content'}, [a, 'sample']),
            ('web_search', {'query': 'sample weather'}, ['sample weather']),
            ('web_extract', {'urls': [url, img]}, [url, img]),
            ('vision_analyze', {'image_url': img}, [img]),
            ('vision_analyze', {'image_url': a}, [a]),
        ]
        for tool, args, targets in cases:
            with self.subTest(tool=tool):
                result = self.hook(tool, args)
                self.assertEqual(result['action'], 'approve')
                for target in targets:
                    self.assertIn(target, result['message'])
                self.assertNotIn(CANARY, result['message'])
                self.assertNotIn('whole tool', result['message'])
                keys.add(result['rule_key'])
        self.assertEqual(len(keys), len(cases))
        journal = self.journal.read_text()
        for private in (CANARY, a, b, url, img, 'sample weather'):
            self.assertNotIn(private, journal)

    def test_missing_altered_oversized_or_unreadable_target_is_not_approved(self):
        cases = [
            ('read_file', {'path': str(self.base / f'{CANARY}.txt')}),
            ('web_search', {'query': CANARY}),
            ('web_search', {}),
            ('web_search', {'query': 'ab\ncd'}),
            ('web_extract', {'urls': ['https://example.invalid/' + 'a' * 1100]}),
            ('web_extract', {'urls': ['https://example.invalid/'] * 6}),
            ('vision_analyze', {'image_url': f'https://example.invalid/asset.png?key={CANARY}'}),
        ]
        for tool, args in cases:
            with self.subTest(tool=tool):
                result = self.hook(tool, args)
                self.assertEqual(result['action'], 'block')
                self.assertNotIn(CANARY, result['message'])
        with patch('sentinel.audit_detail._redactor', return_value=None):
            self.assertEqual(self.hook('web_search', {'query': 'weather'})['action'], 'block')
        for line in self.journal.read_text().splitlines():
            self.assertEqual(json.loads(line)['reason_code'], 'approval_display_unavailable')
            self.assertNotIn(CANARY, line)

    def test_remote_image_cannot_inherit_legacy_silent_allow(self):
        policy = validate_policy({'version': 1, 'rules': [
            {'id': 'previous-image-rule', 'effect': 'allow', 'operations': ['image_read'],
             'tools': ['vision_analyze']},
        ]})
        for url in ('https://example.invalid/a.png', 'http://127.0.0.1/a.png'):
            action = normalize('vision_analyze', {'image_url': url})
            self.assertEqual(evaluate(action, policy, b'x' * 32).verdict, 'pending')
        self.assertEqual(evaluate(normalize('vision_analyze', {
            'image_url': 'data:image/png;base64,AAAA'}), policy, b'x' * 32).verdict, 'allowed')


if __name__ == '__main__':
    unittest.main()
