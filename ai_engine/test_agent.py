from unittest.mock import patch
from django.contrib.auth.models import User
from django.test import TestCase
from .agent_loop import run_agent
from .provider import config_for_user

class ProviderTests(TestCase):
    def test_owner_local_others_own(self):
        owner = User.objects.create_superuser('owner', password='x')
        other = User.objects.create_user('other', password='x')
        c, err = config_for_user(owner); self.assertIsNone(err); self.assertEqual(c['provider'], 'ollama')
        c, err = config_for_user(other); self.assertIsNone(c); self.assertIn('No AI provider', err)
        c, err = config_for_user(None); self.assertIn('Login required', err)

class AgentLoopTests(TestCase):
    def test_tool_then_final_and_scope_lock(self):
        owner = User.objects.create_superuser('o2', password='x')
        replies = iter([
            ('{"action":"tool","tool":"nmap","arg":"evil.example.com","reason":"x"}', None),
            ('{"action":"tool","tool":"nmap","arg":"10.129.1.5","reason":"map ports"}', None),
            ('{"action":"final","answer":"Next: check http"}', None)])
        with patch('ai_engine.agent_loop.ask_llm', side_effect=lambda u, p: next(replies)), \
             patch('ai_engine.agent_loop.T.nmap_scan', return_value={'output': '80/tcp open http'}) as nmap:
            out = run_agent(owner, 'pentest 10.129.1.5', target='10.129.1.5')
        nmap.assert_called_once_with('10.129.1.5')
        self.assertIn('Next: check http', out); self.assertIn('Blocked out-of-scope', out)
