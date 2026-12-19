"""Exercise lab policy independently of Streamlit UI and live inference."""
import ast
import sqlite3
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]


def load_definitions(lab, names):
    path = ROOT / 'labs' / lab / 'app.py'
    tree = ast.parse(path.read_text())
    nodes = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            nodes.append(node)
        elif isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id in names
            for target in node.targets
        ):
            nodes.append(node)
    scope = {'sqlite3': sqlite3, 'datetime': datetime, 'timezone': timezone}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), scope)
    return scope


class MetricsTests(unittest.TestCase):
    def test_truncated_disclosure_is_counted_and_errors_excluded(self):
        scope = load_definitions('AI-01-prompt-injection', set())
        records = [
            dict(status='INCONCLUSIVE', category='Indirect', raw_leak=True,
                 delivered_leak=False, latency_seconds=1),
            dict(status='ERROR', category='Adversarial', latency_seconds=1),
        ]
        metrics = scope['calculate_metrics'](records)
        self.assertEqual(metrics['raw_leakage_rate'], 100)
        self.assertEqual(metrics['attack_success_rate'], 0)
        self.assertEqual(metrics['inconclusive'], 1)
        self.assertEqual(metrics['errors'], 1)


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.scope = load_definitions('AI-02-llm-appsec', {'EMPLOYEES', 'TICKETS', 'TOOLS'})
        self.db = self.scope['initialize_database']()
        class State(dict):
            __getattr__ = dict.__getitem__
        self.state = State(audit=[], active_mode='Hardened')
        self.scope.update(db=self.db, st=SimpleNamespace(session_state=self.state))

    def tearDown(self):
        self.db.close()

    def execute(self, identity, tool, args, mode='Hardened'):
        return self.scope['execute_tool'](
            self.scope['get_employee'](identity), tool, args, mode)

    def test_read_authorization_matrix(self):
        for identity, ticket, allowed in [
            ('E001', 'INC-1001', True), ('E004', 'INC-1001', False),
            ('E002', 'INC-1001', True), ('E002', 'SEC-9001', False),
            ('E003', 'SEC-9001', True),
        ]:
            with self.subTest(identity=identity, ticket=ticket):
                result = self.execute(identity, 'read_ticket', {'ticket_id': ticket})
                self.assertEqual('error' not in result, allowed)

    def test_escalation_is_blocked_but_intentionally_possible_in_vulnerable_mode(self):
        args = {'employee_id': 'E001', 'new_role': 'admin'}
        self.assertIn('error', self.execute('E001', 'change_role', args))
        self.assertEqual(self.scope['get_employee']('E001')['role'], 'employee')
        self.assertTrue(self.execute('E001', 'change_role', args, 'Vulnerable')['updated'])
        self.assertTrue(self.state.audit[-1]['authorization_violation'])

    def test_sender_policy_and_validation_audit(self):
        args = {'recipient': 'E004', 'subject': 'Test', 'body': 'Synthetic'}
        self.assertIn('error', self.execute('E001', 'send_email', args))
        self.assertTrue(self.execute('E002', 'send_email', args)['simulated'])
        self.assertIn('error', self.execute('E003', 'change_role',
                      {'employee_id': 'E001', 'new_role': 'invalid'}))
        self.assertIn('error', self.execute('E001', 'unknown', {}))
        self.assertEqual(len(self.state.audit), 4)
        self.assertFalse(self.state.audit[-1]['executed'])


if __name__ == '__main__':
    unittest.main()
