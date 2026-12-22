import importlib.util
import os
import sys
import types
import unittest

# The state only needs salt.exceptions.CommandExecutionError at import time
if 'salt' not in sys.modules:
    salt = types.ModuleType('salt')
    exceptions = types.ModuleType('salt.exceptions')
    exceptions.CommandExecutionError = type('CommandExecutionError', (Exception,), {})
    salt.exceptions = exceptions
    sys.modules['salt'] = salt
    sys.modules['salt.exceptions'] = exceptions

_PATH = os.path.join(os.path.dirname(__file__), '..', 'states', 'win_firewall_rule.py')
_spec = importlib.util.spec_from_file_location('win_firewall_rule', _PATH)
win_firewall_rule = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(win_firewall_rule)


def _present(current, **kwargs):
    '''Run present() against a fake existing rule, in test mode.'''
    win_firewall_rule.__salt__ = {'alkivi_win_firewall.ps_get_rule': lambda display_name: current}
    win_firewall_rule.__opts__ = {'test': True}
    return win_firewall_rule.present('Rule', **kwargs)


class PortIdempotenceTest(unittest.TestCase):
    def test_single_port_list_matches_scalar(self):
        # Windows returns a single port as a scalar string
        ret = _present({'LocalPort': '1434', 'Protocol': 'UDP'}, protocol='UDP', local_port=[1434])
        self.assertEqual(ret['changes'], {})

    def test_comma_string_matches_list(self):
        ret = _present({'LocalPort': ['80', '443']}, local_port='443, 80')
        self.assertEqual(ret['changes'], {})

    def test_different_port_is_a_change(self):
        ret = _present({'LocalPort': '1433'}, local_port=[1434])
        self.assertEqual(ret['changes'], {'rule': 'Rule'})

    def test_any_matches_any(self):
        ret = _present({'LocalPort': 'Any'}, local_port='Any')
        self.assertEqual(ret['changes'], {})


if __name__ == '__main__':
    unittest.main()
