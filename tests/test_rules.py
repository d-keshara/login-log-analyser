"""Attacks must be found, and normal activity must not be reported."""

import unittest

from loginlog.rules import RULES, Limits
from tests.helpers import LogTest, accepted, failed, login, ssh, web


class SshAttacks(LogTest):
    def test_brute_force(self):
        lines = [failed(seconds=i * 10, pid=i) for i in range(10)]
        self.assertEqual(self.rules(lines), ["ssh-brute-force"])

    def test_success_after_failures_comes_first(self):
        lines = [failed(seconds=i, pid=i) for i in range(20)] + [accepted(seconds=30)]
        report = self.report(lines)
        self.assertEqual(report.findings[0].rule.id, "ssh-success-after-failures")
        self.assertEqual(report.findings[0].evidence, "auth.log, line 21")
        self.assertIn("break-in", report.verdict)

    def test_order_is_kept_inside_one_second(self):
        self.assertIn("ssh-success-after-failures", self.rules([failed(pid=i) for i in range(5)] + [accepted()]))
        self.assertEqual(self.rules([accepted()] + [failed(pid=i) for i in range(5)]), [])

    def test_key_login_after_failures_is_less_serious(self):
        lines = [failed(seconds=i, pid=i) for i in range(6)] + [accepted(seconds=9, method="publickey")]
        self.assertEqual(self.rules(lines), ["ssh-key-login-after-failures"])

    def test_spraying_is_not_reported_twice(self):
        lines = [failed(account=f"invalid user name{i}", seconds=i, pid=i) for i in range(12)]
        self.assertEqual(self.rules(lines), ["ssh-many-accounts"])

    def test_spraying_and_one_account_hit_hard(self):
        lines = [failed(account=f"name{i}", seconds=i) for i in range(5)]
        lines += [failed(seconds=10 + i) for i in range(10)]
        self.assertCountEqual(self.rules(lines), ["ssh-many-accounts", "ssh-brute-force"])

    def test_many_addresses_on_one_account(self):
        lines = [failed(f"192.0.2.{i}", seconds=i) for i in range(1, 6)] + [accepted("198.51.100.1", seconds=60)]
        report = self.report(lines)
        self.assertEqual([f.rule.id for f in report.findings], ["ssh-many-addresses"])
        self.assertIn("198.51.100.1", report.findings[0].summary)

    def test_key_only_server(self):
        """These servers never write 'Failed password'."""
        lines = []
        for i in range(10):
            lines += [ssh("Invalid user admin from 203.0.113.5 port 4000", i, pid=i),
                      ssh("Connection closed by invalid user admin 203.0.113.5 port 4000 [preauth]", i, pid=i)]
        report = self.report(lines)
        self.assertEqual([f.rule.id for f in report.findings], ["ssh-brute-force"])
        self.assertEqual(report.findings[0].count, 10)

    def test_one_attempt_is_counted_once(self):
        lines = [ssh("Invalid user admin from 203.0.113.5 port 4000"),
                 failed(account="invalid user admin"),
                 ssh("Connection closed by invalid user admin 203.0.113.5 port 4000 [preauth]")]
        self.assertEqual(self.report(lines).addresses[0].failed, 1)

    def test_repeated_message(self):
        lines = [ssh("message repeated 10 times: [ Failed password for root from 203.0.113.5 port 4000 ssh2]")]
        self.assertEqual(self.rules(lines), ["ssh-brute-force"])

    def test_new_openssh_process_name(self):
        lines = [failed(seconds=i, program="sshd-session") for i in range(10)]
        self.assertEqual(self.rules(lines), ["ssh-brute-force"])

    def test_same_address_in_two_forms(self):
        lines = [failed("::ffff:203.0.113.5" if i % 2 else "203.0.113.5", seconds=i) for i in range(10)]
        self.assertEqual(self.rules(lines), ["ssh-brute-force"])


class SshNormal(LogTest):
    def test_a_few_mistakes(self):
        lines = [failed(seconds=i * 5) for i in range(3)] + [accepted(seconds=20)]
        self.assertEqual(self.rules(lines), [])

    def test_failures_spread_over_days(self):
        self.assertEqual(self.rules([failed(seconds=i * 7200) for i in range(30)]), [])

    def test_old_failures_do_not_count_against_a_login(self):
        lines = [failed(seconds=i) for i in range(6)] + [accepted(seconds=3700)]
        self.assertEqual(self.rules(lines), [])

    def test_many_keys_offered_by_a_normal_client(self):
        lines = [ssh("Failed publickey for nimal from 198.51.100.7 port 4000 ssh2: RSA SHA256:abc", i) for i in range(20)]
        report = self.report(lines + [accepted("198.51.100.7", "nimal", 30, method="publickey")])
        self.assertEqual(report.findings, [])
        self.assertTrue(any("20 refused SSH keys" in note for note in report.notes))

    def test_other_programs_are_ignored(self):
        lines = [failed(seconds=i, program="ftpd") for i in range(20)] + [ssh("Server listening on 0.0.0.0 port 22.")]
        self.assertEqual(self.rules(lines), [])


class LimitTests(LogTest):
    def test_one_below_and_exactly_at_the_limit(self):
        self.assertEqual(self.rules([failed(seconds=i) for i in range(9)]), [])
        self.assertEqual(self.rules([failed(seconds=i * 600 / 9) for i in range(10)]), ["ssh-brute-force"])

    def test_limits_can_be_changed(self):
        lines = [failed(seconds=i * 60) for i in range(4)]
        self.assertEqual(self.rules(lines), [])
        self.assertEqual(self.rules(lines, limits=Limits(failures=4)), ["ssh-brute-force"])
        self.assertEqual(self.rules(lines, limits=Limits(failures=4, window=2)), [])


class Web(LogTest):
    def test_posts_to_a_login_page(self):
        self.assertEqual(self.rules([login(seconds=i) for i in range(10)]), ["web-many-attempts"])

    def test_login_path_is_compared_in_a_simple_form(self):
        requests = ["/login/", "/LOGIN?next=/", "//login", "/%6Cogin"]
        report = self.report([web(f"POST {path} HTTP/1.1") for path in requests])
        self.assertEqual(report.addresses[0].web, 4)

    def test_own_login_path(self):
        lines = [web("POST /my/door HTTP/1.1", seconds=i) for i in range(10)]
        self.assertEqual(self.rules(lines), [])
        self.assertEqual(self.rules(lines, login_paths=("/my/door/",)), ["web-many-attempts"])

    def test_changed_response_is_only_a_hint(self):
        report = self.report([login(seconds=i) for i in range(6)] + [login(302, seconds=9)])
        self.assertEqual([f.rule.id for f in report.findings], ["web-changed-response"])
        self.assertEqual(report.findings[0].rule.level, "Medium")
        self.assertIn("cannot confirm", report.findings[0].summary)
        self.assertNotIn("break-in", report.verdict)

    def test_api_login_refused_then_accepted(self):
        lines = [login(401, seconds=i) for i in range(6)] + [login(200, seconds=9)]
        self.assertEqual(self.rules(lines), ["web-changed-response"])

    def test_server_errors_and_rate_limits_are_not_a_change(self):
        for status in (429, 500, 503):
            lines = [login(status, seconds=i) for i in range(6)] + [login(200, seconds=9)]
            self.assertEqual(self.rules(lines), [], status)

    def test_site_that_always_redirects(self):
        self.assertEqual(self.rules([login(302, seconds=i) for i in range(9)]), [])

    def test_password_protected_page(self):
        lines = [web("GET /private HTTP/1.1", 401, user="admin", seconds=i) for i in range(6)]
        lines.append(web("GET /private HTTP/1.1", 200, user="admin", seconds=9))
        self.assertEqual(self.rules(lines), ["web-changed-response"])

    def test_username_on_an_open_page_proves_nothing(self):
        lines = [web("GET /a HTTP/1.1", 401, user="admin", seconds=i) for i in range(6)]
        lines.append(web("GET /open HTTP/1.1", 200, user="admin", seconds=9))
        self.assertEqual(self.rules(lines), [])

    def test_many_usernames(self):
        lines = [web("GET /private HTTP/1.1", 401, user=f"user{i}", seconds=i) for i in range(5)]
        self.assertEqual(self.rules(lines), ["web-many-accounts"])

    def test_normal_visitors(self):
        lines = [web(f"GET /page{i} HTTP/1.1", 404 if i % 9 == 0 else 200, seconds=i) for i in range(200)]
        lines += [login(302, address=f"198.51.100.{i}", seconds=i) for i in range(100)]
        self.assertEqual(self.rules(lines), [])


class RuleList(unittest.TestCase):
    def test_every_rule_is_explained(self):
        for rule in RULES.values():
            self.assertTrue(rule.reason and rule.false_alarm and rule.action and rule.references, rule.id)
            for _, url in rule.references:
                self.assertTrue(url.startswith("https://attack.mitre.org/techniques/T"))


if __name__ == "__main__":
    unittest.main()
