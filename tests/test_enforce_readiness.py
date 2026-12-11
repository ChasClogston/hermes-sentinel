"""v0.9.0 (ISSUE-235): classifications that let enforce mode run without stopping normal work."""
from pathlib import Path
import tempfile
import unittest

from sentinel.config import load_policy, validate_policy
from sentinel.engine import evaluate
from sentinel.hermes_adapter import normalize

POLICY = load_policy(str(Path(__file__).resolve().parents[1] / 'policies/default.yaml'))
KEY = b'x' * 32


def decide(tool, args, home=None, policy=POLICY):
    action = normalize(tool, args, **({'profile_home': home} if home is not None else {}))
    return action, evaluate(action, policy, KEY)


class TerminalTests(unittest.TestCase):
    def test_read_only_commands_are_allowed(self):
        for command in ('pwd', 'ls -la /tmp', 'date +%F', 'date -u', 'whoami', 'uname -a',
                        'hostname', 'hostname -s', 'which python3', 'cd /tmp', 'cd', 'df -h'):
            with self.subTest(command=command):
                action, decision = decide('terminal', {'command': command})
                self.assertEqual(action.operation, 'terminal_read')
                self.assertEqual((decision.verdict, decision.rule_id), ('allowed', 'allow-terminal-read'))

    def test_state_changing_forms_are_not_read_only(self):
        for command in ('date -s 12:00', 'date 1203120026', 'hostname newname', 'cd a b',
                        'whoami extra', 'echo hi', 'python3 x.py', 'ls | wc -l', 'ls; rm -rf x',
                        '/bin/ls', 'ls $(id)'):
            with self.subTest(command=command):
                action, decision = decide('terminal', {'command': command})
                self.assertEqual(action.operation, 'terminal_exec')
                self.assertEqual((decision.verdict, decision.rule_id), ('pending', 'approve-terminal-command'))

    def test_credential_names_block_even_read_only_programs(self):
        for command in ('ls ~/.ssh', 'cat ~/.hermes/.env', 'sqlite3 ~/.hermes/state.db .tables',
                        'cat ~/.openclaw/openclaw.json', 'scp host:~/.ssh/id_ed25519 .',
                        'gh auth token', 'cat config.yaml'):
            with self.subTest(command=command):
                action, decision = decide('terminal', {'command': command})
                self.assertEqual(action.source_class, 'credential_file')
                self.assertEqual((decision.verdict, decision.rule_id), ('blocked', 'deny-terminal-credential-reference'))

    def test_curl_short_timeout_is_parsed(self):
        action, decision = decide('terminal', {'command': 'curl -q -sS -m 4 http://100.64.0.1:9900/health'})
        self.assertEqual(action.operation, 'network_request')
        self.assertEqual((decision.verdict, decision.rule_id), ('pending', 'approve-local-network-read'))
        _, decision = decide('terminal', {'command': 'curl -q -sS https://e.example/'})
        self.assertEqual((decision.verdict, decision.rule_id), ('pending', 'approve-external-request'))
        self.assertEqual(normalize('terminal', {'command': 'curl -q -m x https://e.example/'}).operation,
                         'terminal_exec')


class NamedToolTests(unittest.TestCase):
    def test_skill_view_allowed(self):
        _, decision = decide('skill_view', {'name': 'example'})
        self.assertEqual((decision.verdict, decision.rule_id), ('allowed', 'allow-skill-view'))

    def test_vision_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / '.hermes'
            outside = Path(directory).resolve() / 'Desktop' / 'photo.png'
            for image, expected in (
                ('data:image/png;base64,AAAA', ('allowed', 'allow-image-read')),
                ('https://images.example/a.png', ('pending', 'approve-external-image-fetch')),
                ('http://100.64.0.1:9900/a.png', ('pending', 'approve-local-image-fetch')),
                ('http://localhost/a.png', ('pending', 'approve-local-image-fetch')),
                (str(home / 'cache' / 'scratch' / 'a.png'), ('allowed', 'allow-image-read')),
                (str(home / 'cache' / 'images' / 'tg_123.jpg'), ('allowed', 'allow-image-read')),
                (str(outside), ('pending', 'approve-image-read')),
                (str(home / 'logs' / 'shot.png'), ('blocked', 'hermes-state-protected')),
                (str(home / 'cache' / 'images' / 'token.png'), ('blocked', 'credential-file-protected')),
                ('relative.png', ('blocked', 'ambiguous-file-target')),
            ):
                with self.subTest(image=image):
                    _, decision = decide('vision_analyze', {'image_url': image}, home)
                    self.assertEqual((decision.verdict, decision.rule_id), expected)


class FileTests(unittest.TestCase):
    def test_write_scopes(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / '.hermes'
            for relative, expected in (
                ('cache/scratch/job/out.md', ('allowed', 'allow-workspace-write')),
                ('relay-approvals/pending/AB12.md', ('allowed', 'allow-workspace-write')),
                ('skills/example/run.py', ('pending', 'approve-executable-skill-edit')),
                ('skills/example/SKILL.md', ('allowed', 'allow-skill-self-edit')),
                ('plugin-data/hermes-pulse/state.json', ('pending', 'approve-hermes-work-state-write')),
                ('cron/jobs.json', ('pending', 'approve-hermes-work-state-write')),
                ('relay-approvals/done/AB12.md', ('blocked', 'hermes-state-protected')),
                ('relay-approvals/pending', ('blocked', 'hermes-state-protected')),
                ('memories/MEMORY.md', ('blocked', 'hermes-state-protected')),
                ('config.yaml', ('blocked', 'governance-file-protected')),
                ('sentinel/policy.json', ('blocked', 'governance-file-protected')),
                ('plugin-data/x/credentials.json', ('blocked', 'credential-file-protected')),
                ('skills/example/.env', ('blocked', 'credential-file-protected')),
            ):
                with self.subTest(relative=relative):
                    _, decision = decide('write_file', {'path': str(home / relative), 'content': 'x'}, home)
                    self.assertEqual((decision.verdict, decision.rule_id), expected)
            outside = str(Path(directory).resolve() / 'Documents' / 'report.md')
            _, decision = decide('write_file', {'path': outside, 'content': 'x'}, home)
            self.assertEqual((decision.verdict, decision.rule_id), ('pending', 'approve-file-write'))

    def test_relay_only_allows_new_direct_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / '.hermes'
            home = root / 'profiles' / 'test'
            pending = root / 'relay-approvals' / 'pending'
            pending.mkdir(parents=True)
            old = pending / 'existing.md'
            old.write_text('pending')
            new = pending / 'new.md'
            for tool, args in (
                ('write_file', {'path': str(old), 'content': 'replacement'}),
                ('write_file', {'path': str(pending / 'subdir' / 'new.md'), 'content': 'draft'}),
                ('patch', {'path': str(new), 'old_string': 'old', 'new_string': 'new'}),
            ):
                with self.subTest(tool=tool, args=args):
                    _, decision = decide(tool, args, home)
                    self.assertEqual((decision.verdict, decision.rule_id),
                                     ('blocked', 'relay-queue-create-only'))
            _, decision = decide('write_file', {'path': str(new), 'content': 'draft'}, home)
            self.assertEqual(decision.verdict, 'allowed')

    def test_patch_targets_must_share_a_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / '.hermes'
            executable = home / 'skills' / 'example' / 'run.txt'
            executable.parent.mkdir(parents=True)
            executable.touch()
            executable.chmod(0o755)
            patch = (f'*** Begin Patch\n*** Update File: {executable}\n'
                     f'*** Update File: {executable.parent / "SKILL.md"}\n*** End Patch')
            _, decision = decide('patch', {'mode': 'patch', 'patch': patch}, home)
            self.assertEqual((decision.verdict, decision.rule_id),
                             ('pending', 'approve-executable-skill-edit'))
            scratch = home / 'cache' / 'scratch'
            outside = Path(directory).resolve() / 'Documents' / 'b.md'
            both = (f'*** Begin Patch\n*** Update File: {scratch / "a.md"}\n'
                    f'*** Update File: {scratch / "b.md"}\n*** End Patch')
            mixed = (f'*** Begin Patch\n*** Update File: {scratch / "a.md"}\n'
                     f'*** Update File: {outside}\n*** End Patch')
            _, decision = decide('patch', {'mode': 'patch', 'patch': both}, home)
            self.assertEqual(decision.verdict, 'allowed')
            _, decision = decide('patch', {'mode': 'patch', 'patch': mixed}, home)
            self.assertEqual((decision.verdict, decision.rule_id), ('pending', 'approve-file-write'))

    def test_read_labels_and_scratch_search(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / '.hermes'
            scratch = home / 'cache' / 'scratch'
            (scratch / 'job').mkdir(parents=True)
            (scratch / 'job' / 'notes.txt').write_text('x')
            for tool, args, expected in (
                ('search_files', {'pattern': '*.md', 'target': 'files', 'path': str(scratch)}, ('allowed', 'allow-scratch-file-search')),
                ('search_files', {'pattern': '*.md', 'target': 'files', 'path': str(scratch / 'job')}, ('allowed', 'allow-scratch-file-search')),
                ('search_files', {'pattern': 'x', 'path': str(scratch / 'job' / 'notes.txt')}, ('allowed', 'allow-scratch-file-search')),
                ('search_files', {'pattern': 'x', 'path': str(scratch / 'job')}, ('blocked', 'ambiguous-file-target')),
                ('search_files', {'pattern': 'x', 'target': 'content', 'path': str(scratch)}, ('blocked', 'ambiguous-file-target')),
                ('search_files', {'pattern': '*', 'target': 'files', 'path': str(home / 'logs')}, ('blocked', 'hermes-state-protected')),
                ('read_file', {'path': str(home / 'cache' / 'scratch' / 'job' / 'a.txt')}, ('allowed', 'allow-structured-file-read')),
                ('read_file', {'path': str(home / 'logs' / 'gateway.log')}, ('blocked', 'hermes-state-protected')),
                ('read_file', {'path': str(home / 'sessions' / 's.json')}, ('blocked', 'hermes-state-protected')),
                ('read_file', {'path': str(home / 'gateway_state.json')}, ('blocked', 'hermes-state-protected')),
                ('read_file', {'path': str(home / 'plugin-data' / 'x' / 'state.json')}, ('blocked', 'hermes-state-protected')),
                ('read_file', {'path': str(home / 'plugins/hermes-security/plugin.yaml')}, ('pending', 'approve-unscoped-file-read')),
                ('read_file', {'path': str(home / 'plugin-data/agent-plugin-hermes-security-test/scans/report.json')}, ('pending', 'approve-unscoped-file-read')),
                ('read_file', {'path': str(home / 'cron/state/daily-brief-latest.json')}, ('pending', 'approve-unscoped-file-read')),
                ('read_file', {'path': str(home / 'cron/state/credentials.json')}, ('blocked', 'credential-file-protected')),
                ('read_file', {'path': str(home / 'auth.json')}, ('blocked', 'credential-file-protected')),
                ('read_file', {'path': str(Path(directory).resolve() / '.openclaw' / 'openclaw.json')}, ('blocked', 'credential-file-protected')),
            ):
                with self.subTest(tool=tool, args=args):
                    _, decision = decide(tool, args, home)
                    self.assertEqual((decision.verdict, decision.rule_id), expected)


class PolicyTests(unittest.TestCase):
    def test_terminal_exec_cannot_be_allowed(self):
        with self.assertRaises(ValueError):
            validate_policy({'version': 1, 'rules': [
                {'id': 'yolo', 'effect': 'allow', 'operations': ['terminal_exec']}]})

    def test_operator_rules_for_unknown_still_match(self):
        policy = validate_policy({'version': 1, 'rules': [
            {'id': 'approve-writes', 'effect': 'require_approval', 'operations': ['unknown'], 'tools': ['write_file']}]})
        deny_all = validate_policy({'version': 1, 'rules': [
            {'id': 'deny-everything-else', 'effect': 'deny', 'operations': ['unknown']}]})
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / '.hermes'
            target = str(Path(directory).resolve() / 'Documents' / 'out.md')
            _, decision = decide('write_file', {'path': target, 'content': 'x'}, home, policy)
            self.assertEqual((decision.verdict, decision.rule_id), ('pending', 'approve-writes'))
            # A custom policy does not inherit the bundled read-only allow.
            _, decision = decide('terminal', {'command': 'pwd'}, home, policy)
            self.assertEqual((decision.verdict, decision.rule_id), ('blocked', 'default-deny'))
            _, decision = decide('terminal', {'command': 'pwd'}, home, deny_all)
            self.assertEqual((decision.verdict, decision.rule_id), ('blocked', 'deny-everything-else'))


if __name__ == '__main__':
    unittest.main()
