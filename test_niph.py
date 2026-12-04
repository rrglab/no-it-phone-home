import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name("niph.py")
spec = importlib.util.spec_from_file_location("niph", MODULE)
niph = importlib.util.module_from_spec(spec)
spec.loader.exec_module(niph)

class PolicyTests(unittest.TestCase):
    def load(self, rules):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "policy.json"
            p.write_text(json.dumps({"version": 1, "rules": rules}))
            return niph.load_policy(p)

    def test_default_deny(self):
        rules = self.load([])
        self.assertEqual(niph.decide(rules, "1.1.1.1", "tcp", 443)["decision"], "DENY")
        self.assertIn("policy drop", niph.render_nft(rules))
        self.assertIn("counter drop", niph.render_nft(rules))

    def test_forward_default_deny_and_approved_destinations(self):
        rules = self.load([{"ip": "1.1.1.1", "protocol": "tcp", "port": 443, "reason": "approved"}])
        rendered = niph.render_nft(rules)
        self.assertIn("type filter hook forward priority -150; policy drop;", rendered)
        self.assertNotIn("ct state established,related accept", rendered)
        self.assertIn("ct state established,related ip saddr 1.1.1.1 tcp sport 443 accept", rendered)
        self.assertEqual(rendered.count("ip daddr 1.1.1.1 tcp dport 443 accept"), 2)
        self.assertEqual(rendered.count("counter drop"), 2)
        self.assertIn('log prefix "NIPH_OUT_DENY "', rendered)
        self.assertIn('log prefix "NIPH_FWD_DENY "', rendered)
        self.assertEqual(rendered.count("limit rate 5/second burst 10 packets"), 2)

    def test_explicit_ip_and_port(self):
        rules = self.load([{"ip": "1.1.1.1", "protocol": "tcp", "port": 443, "reason": "approved"}])
        self.assertEqual(niph.decide(rules, "1.1.1.1", "tcp", 443)["decision"], "ALLOW")
        self.assertEqual(niph.decide(rules, "1.1.1.1", "udp", 443)["decision"], "DENY")
        self.assertEqual(niph.decide(rules, "1.1.1.1", "tcp", 80)["decision"], "DENY")
        self.assertEqual(niph.decide(rules, "1.0.0.1", "tcp", 443)["decision"], "DENY")

    def test_ipv6(self):
        rules = self.load([{"ip": "2606:4700:4700::1111", "protocol": "udp", "port": 53, "reason": "dns"}])
        self.assertIn("ip6 daddr 2606:4700:4700::1111 udp dport 53 accept", niph.render_nft(rules))
        self.assertEqual(niph.decide(rules, "2606:4700:4700::1111", "udp", 53)["decision"], "ALLOW")

    def test_invalid_and_duplicate_rules(self):
        base = {"ip": "1.1.1.1", "protocol": "tcp", "port": 443, "reason": "approved"}
        for bad in [{**base, "port": True}, {**base, "port": 0}, {**base, "protocol": "icmp"}, {**base, "reason": ""}, {**base, "ip": "::"}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.load([bad])
        with self.assertRaises(ValueError):
            self.load([base, base])

    def test_no_shell_expansion(self):
        with self.assertRaises(ValueError):
            self.load([{"ip": "1.1.1.1; flush ruleset", "protocol": "tcp", "port": 443, "reason": "x"}])

    def test_install_requires_explicit_ack(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            policy = Path(td) / "policy.json"
            policy.write_text('{"version":1,"rules":[]}')
            with patch.object(niph.subprocess, "run") as run:
                with self.assertRaises(SystemExit) as exc:
                    niph.main(["install", "--policy", str(policy)])
                self.assertEqual(exc.exception.code, 2)
                run.assert_not_called()

    def test_install_calls_nft_without_shell(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            policy = Path(td) / "policy.json"
            policy.write_text('{"version":1,"rules":[]}')
            with patch.object(niph.subprocess, "run") as run:
                self.assertEqual(niph.main(["install", "--policy", str(policy), "--ack-lockout"]), 0)
                run.assert_called_once()
                args, kwargs = run.call_args
                self.assertEqual(args[0], ["nft", "-f", "-"])
                self.assertTrue(kwargs["check"])
                self.assertIn("policy drop;", kwargs["input"])
                self.assertNotIn("shell", kwargs)

    def test_remove_requires_explicit_ack(self):
        from unittest.mock import patch
        with patch.object(niph.subprocess, "run") as run:
            with self.assertRaises(SystemExit) as exc:
                niph.main(["remove"])
            self.assertEqual(exc.exception.code, 2)
            run.assert_not_called()
            self.assertEqual(niph.main(["remove", "--ack-lockout"]), 0)
            run.assert_called_once_with(["nft", "delete", "table", "inet", "no_it_phone_home"], check=True)

    def test_evaluate_cli_output(self):
        from contextlib import redirect_stdout
        from io import StringIO
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "policy.json"
            f = Path(td) / "flows.jsonl"
            p.write_text('{"version":1,"rules":[{"ip":"1.1.1.1","protocol":"tcp","port":443,"reason":"approved"}]}')
            f.write_text('{"ip":"1.1.1.1","protocol":"tcp","port":443}\n{"ip":"1.0.0.1","protocol":"tcp","port":443}\n')
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(niph.main(["evaluate", "--policy", str(p), "--flows", str(f)]), 0)
            decisions = [json.loads(line)["decision"] for line in out.getvalue().splitlines()]
            self.assertEqual(decisions, ["ALLOW", "DENY"])

if __name__ == "__main__":
    unittest.main()
