"""Тесты RedactProxy (unittest, без зависимостей). Запуск: python -m unittest -v"""
import os

os.environ["no_proxy"] = "127.0.0.1,localhost"  # локальные запросы мимо системного прокси

import http.client
import io
import json
import re
import threading
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from redactproxy import (BlockedError, Config, Detector, Finding, Policy, ProxyServer,
                         Redactor, ResponseTooLarge, StreamUnmasker, Vault, main, serve, sse_unmask, _is_loopback_host, _slots)

PEM = ("-----BEGIN RSA PRIVATE KEY-----\n"
       "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n"
       "-----END RSA PRIVATE KEY-----")


def mask(text, redactor=None):
    """Маскирует текст, возвращает (результат, vault)."""
    vault = Vault()
    out = (redactor or Redactor()).redact_text(text, vault, [])
    return out, vault


class StreamUnmaskerBudgetTests(unittest.TestCase):
    def test_output_limit_is_aggregate_across_chunks_and_token_boundaries(self):
        vault = Vault()
        vault.token_for("EMAIL", "private@example.com")
        stream = StreamUnmasker(vault, max_output_bytes=20)

        self.assertEqual(stream.feed("1234567890[EMAIL_"), "1234567890")
        with self.assertRaises(ResponseTooLarge):
            stream.feed("1]")

    def test_output_limit_counts_utf8_bytes_across_feed_and_flush(self):
        vault = Vault()
        vault.token_for("EMAIL", "x@example.com")
        stream = StreamUnmasker(vault, max_output_bytes=5)
        self.assertEqual(stream.feed("éé[EMAIL_"), "éé")
        with self.assertRaises(ResponseTooLarge):
            stream.flush()


class StreamSlotValidationTests(unittest.TestCase):
    def test_untrusted_stream_indexes_must_be_nonnegative_integers(self):
        for index in ([], {}, True, -1, "0"):
            with self.subTest(index=index):
                event = {
                    "type": "content_block_delta",
                    "index": index,
                    "delta": {"text": "chunk"},
                }
                self.assertEqual(_slots(event), [])

                event = {
                    "choices": [{"index": index, "delta": {"content": "chunk"}}]
                }
                self.assertEqual(_slots(event), [])

    def test_deeply_nested_upstream_sse_event_is_forwarded_without_crashing(self):
        raw = b'{"nested":' * 1200 + b'0' + b'}' * 1200
        line = b"data: " + raw + b"\n"
        output = list(sse_unmask(io.BytesIO(line), Vault()))
        self.assertEqual(output[0], line)

    def test_multiline_sse_data_is_joined_before_json_unmasking(self):
        vault = Vault()
        vault.token_for("EMAIL", "private@example.com")
        stream = (
            b"id: 7\n"
            b"event: message\n"
            b'data: {"choices":[{"delta":\n'
            b'data: {"content":"[EMAIL_1]"}}]}\n'
            b"\n"
            b"data: [DONE]\n"
            b"\n"
        )
        output = b"".join(sse_unmask(io.BytesIO(stream), vault))
        self.assertIn(b"id: 7\n", output)
        self.assertIn(b"event: message\n", output)
        self.assertIn(b'"content": "private@example.com"', output)
        self.assertNotIn(b"[EMAIL_1]", output)
        self.assertIn(b"data: [DONE]\n", output)

    def test_valid_stream_indexes_are_preserved(self):
        anthropic = {"type": "content_block_delta", "index": 2, "delta": {"text": "x"}}
        openai = {"choices": [{"index": 3, "delta": {"content": "y"}}]}
        self.assertEqual(_slots(anthropic)[0][0], ("a", 2))
        self.assertEqual(_slots(openai)[0][0], ("c", 3))


class ConfigEnvironmentTests(unittest.TestCase):
    def test_direct_config_rejects_limits_larger_than_platform_reads(self):
        import sys

        for field in ("max_body", "max_response"):
            invalid = sys.maxsize + 1 if field == "max_body" else sys.maxsize
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "platform-sized"):
                    Config(**{field: invalid})

    def test_body_limits_reject_non_finite_and_unrepresentable_values(self):
        for name in ("MAX_BODY_MB", "MAX_RESPONSE_MB"):
            for value in (
                "inf", "-inf", "nan", "1e309", "1.7976931348623157e308",
                "1e303", "0", "-1", "0.0000001",
            ):
                with self.subTest(name=name, value=value):
                    with self.assertRaisesRegex(ValueError, name):
                        Config.from_env({name: value})


class PolicyValidationTests(unittest.TestCase):
    def test_unknown_top_level_policy_keys_are_rejected_but_comment_is_allowed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "policy.json")
            with open(path, "w", encoding="utf-8") as stream:
                json.dump({"_comment": "valid comment", "unmask_response": False}, stream)
            with self.assertRaisesRegex(ValueError, "unknown policy key"):
                Policy.from_file(path)

            with open(path, "w", encoding="utf-8") as stream:
                json.dump({"_comment": "valid comment", "unmask_responses": False}, stream)
            policy = Policy.from_file(path)
            self.assertFalse(policy.unmask_responses)

    def test_unknown_custom_detector_fields_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown custom detector field"):
            Redactor(Policy(custom=[{
                "name": "EMP_ID",
                "pattern": r"EMP-\\d+",
                "ignore_csae": True,
            }]))

    def test_boolean_policy_flags_reject_string_values(self):
        for key in ("unmask_responses", "passthrough_binary"):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as directory:
                path = os.path.join(directory, "policy.json")
                with open(path, "w", encoding="utf-8") as stream:
                    json.dump({key: "false"}, stream)
                with self.assertRaises(ValueError):
                    Policy.from_file(path)


class RedactorTests(unittest.TestCase):
    def test_email_phone_roundtrip(self):
        text = "Позвоните +7 (495) 123-45-67 или пишите a@b.com"
        out, vault = mask(text)
        self.assertIn("[PHONE_1]", out)
        self.assertIn("[EMAIL_1]", out)
        self.assertNotIn("a@b.com", out)
        self.assertEqual(vault.restore(out), text)

    def test_lowercase_iban_is_detected(self):
        out, _ = mask("IBAN: de89370400440532013000")
        self.assertIn("[IBAN_1]", out)

    def test_plain_us_phone_format_is_detected(self):
        out, _ = mask("Call 415-555-0199")
        self.assertIn("[PHONE_1]", out)

    def test_same_value_same_token(self):
        out, _ = mask("a@b.com, again a@b.com, and c@d.com")
        self.assertEqual(out, "[EMAIL_1], again [EMAIL_1], and [EMAIL_2]")

    def test_credit_card_luhn(self):
        out, _ = mask("Карта 4111 1111 1111 1111.")
        self.assertIn("[CREDIT_CARD_1]", out)
        bad = "Карта 1234 5678 9012 3456."
        self.assertEqual(mask(bad)[0], bad)  # не проходит Luhn

    def test_ipv4_loopback_and_unspecified_ranges_are_left_untouched(self):
        for address in ("0.0.0.0", "127.0.0.1", "127.0.0.2", "127.255.255.254"):
            with self.subTest(address=address):
                self.assertEqual(mask(address)[0], address)
        out, _ = mask("public documentation address 192.0.2.10")
        self.assertIn("[IP_ADDRESS_1]", out)

    def test_ipv6_addresses_are_masked_and_round_trip(self):
        text = "connect to 2001:db8::1 and leave ::1 local"
        out, vault = mask(text)
        self.assertIn("[IPV6_ADDRESS_1]", out)
        self.assertIn("::1", out)
        self.assertEqual(vault.restore(out), text)

    def test_inn_and_snils(self):
        self.assertEqual(mask("ИНН 7707083893")[0], "ИНН [INN_1]")
        self.assertEqual(mask("ИНН 7707083894")[0], "ИНН 7707083894")
        self.assertEqual(mask("СНИЛС 112-233-445 95")[0], "СНИЛС [SNILS_1]")

    def test_iban(self):
        self.assertEqual(mask("IBAN GB82WEST12345698765432")[0], "IBAN [IBAN_1]")

    def test_secrets_are_irreversible(self):
        out, vault = mask("key AKIAIOSFODNN7EXAMPLE")
        self.assertEqual(out, "key [REDACTED:AWS_KEY]")
        out2, vault2 = mask("password: hunter2hunter")
        self.assertEqual(out2, "password: [REDACTED:SECRET]")
        self.assertNotIn("hunter2hunter", vault2.restore(out2))
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", vault.restore(out))
        self.assertEqual(len(vault) + len(vault2), 0)

    def test_current_platform_and_cloud_tokens_are_irreversibly_redacted(self):
        samples = {
            "GITHUB_PAT": "github_pat_" + "A" * 32,
            "GITLAB_TOKEN": "glpat-" + "B" * 24,
            "NPM_TOKEN": "npm_" + "C" * 36,
            "PYPI_TOKEN": "pypi-" + "D" * 52,
            "HF_TOKEN": "hf_" + "E" * 32,
            "GOOGLE_API_KEY": "AIza" + "F" * 35,
            "STRIPE_KEY": "sk_live_" + "G" * 24,
            "STRIPE_WEBHOOK_SECRET": "whsec_" + "H" * 24,
            "AWS_SECRET_ACCESS_KEY": "aws_secret_access_key=" + "I" * 40,
        }
        text = " ".join(samples.values())
        out, vault = mask(text)
        for kind, secret in samples.items():
            with self.subTest(kind=kind):
                self.assertIn("[REDACTED:%s]" % kind, out)
                self.assertNotIn(secret, out)
                self.assertNotIn(secret, vault.restore(out))
        self.assertEqual(len(vault), 0)

    def test_pem_and_url_credentials(self):
        out, _ = mask("Ключ:\n" + PEM + "\nконец")
        self.assertEqual(out, "Ключ:\n[REDACTED:PRIVATE_KEY]\nконец")
        out, _ = mask("postgres://admin:s3cretPass@db:5432/x")
        self.assertEqual(out, "postgres://[REDACTED:URL_CREDENTIALS]@db:5432/x")

    def test_allow_rule_cannot_suppress_an_overlapping_sensitive_detector(self):
        allow = Detector(
            "CARD_PREFIX_ALLOW",
            re.compile(r"4111"),
            priority=1,
            default_action="allow",
        )
        redactor = Redactor(extra_detectors=[allow])
        out, _ = mask("card 4111 1111 1111 1111", redactor)
        self.assertEqual(out, "card [CREDIT_CARD_1]")

    def test_block_raises(self):
        redactor = Redactor(Policy(actions={"EMAIL": "block"}))
        with self.assertRaises(BlockedError) as ctx:
            redactor.redact_text("write to a@b.com", Vault())
        self.assertEqual(ctx.exception.kinds, ["EMAIL"])
        self.assertEqual(str(ctx.exception), "request blocked by policy: EMAIL")

        lowercase = Redactor(Policy(actions={"email": "block"}))
        with self.assertRaises(BlockedError):
            lowercase.redact_text("write to a@b.com", Vault())
        with self.assertRaisesRegex(ValueError, "action is invalid"):
            Redactor(Policy(actions={"EMAIL": "pass"}))

    def test_allowlist_disabled_custom(self):
        text = "support@corp.com"
        self.assertEqual(mask(text, Redactor(Policy(allowlist={"support@corp.com"})))[0], text)
        self.assertEqual(mask("a@b.com", Redactor(Policy(disabled={"EMAIL"})))[0], "a@b.com")
        custom = Policy(custom=[{"name": "emp_id", "pattern": r"\bEMP-\d{5}\b"}])
        self.assertEqual(mask("id EMP-12345", Redactor(custom))[0], "id [EMP_ID_1]")
        disabled_custom = Policy(
            disabled={"EMP_ID"},
            custom=[{"name": "emp_id", "pattern": r"\bEMP-\d{5}\b"}],
        )
        self.assertEqual(mask("id EMP-12345", Redactor(disabled_custom))[0], "id EMP-12345")

    def test_user_supplied_placeholder_does_not_collide_with_generated_token(self):
        redactor = Redactor()
        vault = Vault()
        original = "literal [EMAIL_1] and alice@example.com"
        masked = redactor.redact_text(original, vault)
        self.assertEqual(masked, "literal [EMAIL_1] and [EMAIL_2]")
        self.assertEqual(vault.restore(masked), original)

    def test_json_reserves_tokens_across_all_values_before_redacting(self):
        redactor = Redactor()
        vault = Vault()
        original = {
            "model": "literal [EMAIL_1]",
            "first": "alice@example.com",
            "later": "literal [EMAIL_2]",
        }
        masked = redactor.redact_json(original, vault)
        self.assertEqual(masked["first"], "[EMAIL_3]")
        self.assertEqual(masked["model"], "literal [EMAIL_1]")
        self.assertEqual(masked["later"], "literal [EMAIL_2]")
        self.assertEqual(Redactor.restore_json(masked, vault), original)

    def test_redact_json_skips_model_and_role(self):
        obj = {"model": "m@x.io", "role": "r@x.io", "content": "c@x.io"}
        out = Redactor().redact_json(obj, Vault(), [])
        self.assertEqual(out, {"model": "m@x.io", "role": "r@x.io", "content": "[EMAIL_1]"})

    def test_redact_json_does_not_skip_user_id_values(self):
        out = Redactor().redact_json({"id": "alice@example.com"}, Vault(), [])
        self.assertEqual(out, {"id": "[EMAIL_1]"})


    def test_custom_detector_rejects_pathological_patterns(self):
        for pattern in ("(a+)+$", "(a|aa)+$", r"(a)\1", "a{1001}"):
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                Redactor(Policy(custom=[{"name": "UNSAFE", "pattern": pattern}]))
        with self.assertRaises(ValueError):
            Redactor(Policy(custom=[{"name": "TOO_LONG", "pattern": "a" * 257}]))
        with self.assertRaises(ValueError):
            Redactor(Policy(custom=[{"name": "BROKEN", "pattern": "("}]))

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "policy.json")
            with open(path, "w", encoding="utf-8") as stream:
                json.dump(
                    {"custom": [{"name": f"D{i}", "pattern": "x"} for i in range(33)]},
                    stream,
                )
            with self.assertRaises(ValueError):
                Policy.from_file(path)

    def test_policy_rejects_unknown_and_duplicate_detector_names(self):
        with self.assertRaisesRegex(ValueError, "unknown detector"):
            Redactor(Policy(actions={"EMAL": "block"}))
        with self.assertRaisesRegex(ValueError, "unknown detector"):
            Redactor(Policy(disabled={"EMAL"}))
        with self.assertRaisesRegex(ValueError, "unique"):
            Redactor(Policy(custom=[
                {"name": "DUP", "pattern": "one"},
                {"name": "dup", "pattern": "two"},
            ]))

    def test_custom_detector_names_and_groups_are_validated(self):
        with self.assertRaises(ValueError):
            Redactor(Policy(custom=[{"name": "bad-name", "pattern": r"\\d+"}]))
        with self.assertRaises(ValueError):
            Redactor(Policy(custom=[{"name": "TOO_LONG", "pattern": r"\\d+", "group": 1}]))

    def test_stream_unmasker(self):
        vault = Vault()
        vault.token_for("EMAIL", "a@b.com")
        um = StreamUnmasker(vault)
        out = "".join(um.feed(c) for c in ["Hi [EM", "AIL_", "1] bye [x"]) + um.flush()
        self.assertEqual(out, "Hi a@b.com bye [x")


class NameRedactor(Redactor):
    """Пример расширения: добавляет собственный детектор имени поверх встроенных."""

    NAME = "Иван Петров"

    def find(self, text):
        found = super().find(text)
        i = text.find(self.NAME)
        if i >= 0:
            s, e = i, i + len(self.NAME)
            if all(f.end <= s or f.start >= e for f in found):
                found.append(Finding("PERSON", s, e, "mask"))
                found.sort(key=lambda f: f.start)
        return found


class ExtensionTests(unittest.TestCase):
    def test_extra_detectors(self):
        det = Detector("TICKET", re.compile(r"\bJIRA-\d+\b"))
        out, _ = mask("see JIRA-42", Redactor(extra_detectors=[det]))
        self.assertEqual(out, "see [TICKET_1]")

    def test_subclass_overrides_find(self):
        text = "Клиент Иван Петров, ivan@corp.ru"
        out, vault = mask(text, NameRedactor())
        self.assertEqual(out, "Клиент [PERSON_1], [EMAIL_1]")
        self.assertEqual(vault.restore(out), text)


# ---------------------------------------------------------------- прокси ---

class _UpstreamHandler(BaseHTTPRequestHandler):
    """Поддельный апстрим: эхо (JSON) или SSE кусками по 4 символа."""

    def log_message(self, fmt, *args):
        count = getattr(self.server, "request_log_count", 0)
        self.server.request_log_count = count + 1

    def do_GET(self):
        self.server.client_hop_header = self.headers.get("X-Client-Hop")
        if self.path == "/not-modified":
            self.send_response(304)
            self.send_header("ETag", '"representation-v1"')
            self.send_header("Content-Length", "123")
            self.end_headers()
            return
        if self.path == "/no-content":
            self.send_response(204)
            self.send_header("Content-Length", "0")  # must not be relayed on 204
            self.end_headers()
            return
        if self.path == "/reset-content":
            self.send_response(205)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/slow-response":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "4")
            self.end_headers()
            time.sleep(0.25)
            try:
                self.wfile.write(b"slow")
            except OSError:
                pass
            return
        self.send_response(200)
        self.send_header("Connection", "X-Upstream-Hop")
        self.send_header("X-Upstream-Hop", "must-not-be-forwarded")
        self.send_header("X-Public", "visible")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "4")
        self.end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS, POST")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.received.append(raw.decode("utf-8"))
        if self.path in ("/repeat-json", "/repeat-text", "/repeat-sse"):
            repeated = "[BLOB_1]" * 500
            if self.path == "/repeat-json":
                body = json.dumps({"choices": [{"message": {"content": repeated}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/repeat-text":
                body = repeated.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                event = {"choices": [{"index": 0, "delta": {"content": repeated}}]}
                body = ("data: " + json.dumps(event) + "\n\ndata: [DONE]\n\n").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            return
        if self.path == "/redirect":
            self.send_response(307)
            self.send_header("Location", "http://127.0.0.1:%d/target" % self.server.server_address[1])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = json.loads(raw)
        content = data["messages"][0]["content"]
        if data.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            for i in range(0, len(content), 4):
                ev = {"choices": [{"index": 0, "delta": {"content": content[i:i + 4]}}]}
                self.wfile.write(("data: " + json.dumps(ev) + "\n\n").encode("utf-8"))
                self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
        else:
            body = json.dumps({"id": "1", "model": data["model"], "choices": [
                {"message": {"role": "assistant", "content": "Echo: " + content}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


def _call(base, path, payload=None, raw=None, method=None, headers=None):
    data = raw if raw is not None else (json.dumps(payload).encode("utf-8") if payload is not None else None)
    hdrs = {"Content-Type": "application/json"} if data is not None else {}
    hdrs.update(headers or {})
    req = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as err:
        try:
            return err.code, err.read()
        finally:
            err.close()


class ProxyHarness:
    """Поднимает поддельный апстрим и прокси на свободных портах."""

    token = None

    def setUp(self):
        self.up = HTTPServer(("127.0.0.1", 0), _UpstreamHandler)
        self.up.received = []
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        cfg = Config(upstream="http://127.0.0.1:%d" % self.up.server_address[1],
                     host="127.0.0.1", port=0, timeout=10, auth_token=self.token)
        self.proxy = ProxyServer(("127.0.0.1", 0), cfg)
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d" % self.proxy.server_address[1]

    def tearDown(self):
        for srv in (self.proxy, self.up):
            srv.shutdown()
            srv.server_close()


def _chat(content, stream=False):
    payload = {"model": "gpt-test", "messages": [{"role": "user", "content": content}]}
    if stream:
        payload["stream"] = True
    return payload



class ConfigSecurityTests(unittest.TestCase):
    def test_upstream_must_be_http_or_https_without_credentials(self):
        for url in (
            "file:///etc/passwd",
            "ftp://example.com",
            "https://user:password@example.com",
            "https://example.com/path?token=secret",
            "https://example.com/#fragment",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    Config(upstream=url)

    def test_limits_and_timeouts_must_be_positive(self):
        with self.assertRaises(ValueError):
            Config(timeout=0)
        with self.assertRaises(ValueError):
            Config(max_body=0)
        with self.assertRaises(ValueError):
            Config(max_response=0)
        with self.assertRaises(ValueError):
            Config(timeout=float("nan"))
        with self.assertRaises(ValueError):
            Config(timeout=float("inf"))
        with self.assertRaises(ValueError):
            Config(timeout=True)
        with self.assertRaises(ValueError):
            Config(max_body=1.5)
        with self.assertRaises(ValueError):
            Config(max_response=True)
        with self.assertRaises(ValueError):
            Config(port=True)
        with self.assertRaises(ValueError):
            Config(upstream=None)
        with self.assertRaises(ValueError):
            Config(host=1)
        with self.assertRaises(ValueError):
            Config(auth_token="short")

    def test_cli_upstream_override_is_revalidated(self):
        from unittest.mock import patch
        with patch("redactproxy.serve") as serve_mock:
            code = main(["serve", "--upstream", "file:///etc/passwd"])
        self.assertEqual(code, 1)
        serve_mock.assert_not_called()

    def test_concurrency_limit_is_validated(self):
        with self.assertRaises(ValueError):
            Config(max_concurrency=0)
        with self.assertRaises(ValueError):
            Config(max_concurrency=65)

    def test_public_listener_requires_proxy_authentication(self):
        self.assertTrue(_is_loopback_host("127.0.0.1"))
        self.assertTrue(_is_loopback_host("::1"))
        self.assertTrue(_is_loopback_host("localhost"))
        self.assertFalse(_is_loopback_host("0.0.0.0"))
        with self.assertRaisesRegex(ValueError, "PROXY_TOKEN is required"):
            serve(Config(host="0.0.0.0"))
        with self.assertRaisesRegex(ValueError, "PROXY_TOKEN is required"):
            ProxyServer(("0.0.0.0", 0), Config(host="0.0.0.0"))

class ProxyTests(ProxyHarness, unittest.TestCase):
    def test_connection_nominated_headers_are_removed_in_both_directions(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy.server_address[1], timeout=10)
        try:
            conn.putrequest("GET", "/headers")
            conn.putheader("Connection", "X-Client-Hop")
            conn.putheader("X-Client-Hop", "must-not-reach-upstream")
            conn.endheaders()
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.getheader("X-Public"), "visible")
            self.assertIsNone(response.getheader("X-Upstream-Hop"))
            response.read()
        finally:
            conn.close()
        self.assertIsNone(self.up.client_hop_header)

    def test_sensitive_request_path_is_not_written_to_logs(self):
        path_value = "private.person@example.com"
        with self.assertLogs("redactproxy", level="INFO") as captured:
            status, _ = _call(
                self.base,
                "/v1/chat/completions/" + path_value,
                _chat("hello"),
            )
        self.assertEqual(status, 200)
        self.assertNotIn(path_value, "\n".join(captured.output))

    def test_json_roundtrip(self):
        status, body = _call(self.base, "/v1/chat/completions",
                             _chat("Mail a@b.com key AKIAIOSFODNN7EXAMPLE"))
        self.assertEqual(status, 200)
        sent = self.up.received[0]
        self.assertIn("[EMAIL_1]", sent)
        self.assertNotIn("a@b.com", sent)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", sent)  # секрет не уходит вообще
        reply = json.loads(body)["choices"][0]["message"]["content"]
        self.assertIn("a@b.com", reply)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", body.decode("utf-8"))

    def test_sse_roundtrip(self):
        status, body = _call(self.base, "/v1/chat/completions", _chat("Write to a@b.com please", True))
        self.assertEqual(status, 200)
        parts = []
        for line in body.decode("utf-8").splitlines():
            if line.startswith("data: ") and line != "data: [DONE]":
                parts.append(json.loads(line[6:])["choices"][0]["delta"].get("content", ""))
        text = "".join(parts)
        self.assertEqual(text, "Write to a@b.com please")
        self.assertNotIn("[EMAIL_1]", text)

    def test_dry_run_and_health(self):
        status, body = _call(self.base, "/_redact", {"text": "a@b.com"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"text": "[EMAIL_1]", "findings": {"EMAIL": 1}})
        status, body = _call(self.base, "/_health", method="GET")
        self.assertEqual((status, json.loads(body)), (200, {"status": "ok"}))


    def test_head_and_options_are_forwarded(self):
        status, body = _call(self.base, "/head", method="HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")

        status, body = _call(self.base, "/options", method="OPTIONS")
        self.assertEqual(status, 204)
        self.assertEqual(body, b"")
        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        connection.request("GET", "/no-content")
        response = connection.getresponse()
        self.assertEqual(response.status, 204)
        self.assertIsNone(response.getheader("Content-Length"))
        self.assertEqual(response.read(), b"")
        connection.close()

        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        connection.request("GET", "/not-modified")
        response = connection.getresponse()
        self.assertEqual(response.status, 304)
        self.assertEqual(response.getheader("Content-Length"), "123")
        self.assertEqual(response.read(), b"")
        connection.close()

        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        connection.request("GET", "/reset-content")
        response = connection.getresponse()
        self.assertEqual(response.status, 205)
        self.assertEqual(response.getheader("Content-Length"), "0")
        self.assertEqual(response.read(), b"")
        connection.close()

    def test_relayed_responses_have_exactly_one_content_length(self):
        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        connection.request("HEAD", "/head")
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers.get_all("Content-Length"), ["4"])
        response.read()
        connection.close()

        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        payload = json.dumps(_chat("hello")).encode("utf-8")
        connection.request(
            "POST",
            "/v1/chat/completions",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        lengths = response.headers.get_all("Content-Length")
        self.assertEqual(len(lengths), 1)
        self.assertEqual(int(lengths[0]), len(response.read()))
        connection.close()

    def test_saturated_server_returns_503_without_spawning_more_workers(self):
        acquired = []
        try:
            for _ in range(self.proxy.cfg.max_concurrency):
                acquired.append(self.proxy._request_slots.acquire(blocking=False))
            self.assertTrue(all(acquired))
            status, _ = _call(self.base, "/_health", method="GET")
            self.assertEqual(status, 503)
        finally:
            for was_acquired in acquired:
                if was_acquired:
                    self.proxy._request_slots.release()

    def test_saturated_socket_drain_has_a_total_time_budget(self):
        class SlowPeer:
            def __init__(self):
                self.received = 0
                self.sent = bytearray()
                self.shutdown_mode = None
                self.closed = False

            def settimeout(self, timeout):
                self.timeout = timeout

            def sendall(self, data):
                self.sent.extend(data)

            def shutdown(self, how):
                self.shutdown_mode = how

            def recv(self, _size):
                self.received += 1
                time.sleep(0.05)
                return b"x" if self.received < 20 else b""

            def close(self):
                self.closed = True

        acquired = [
            self.proxy._request_slots.acquire(blocking=False)
            for _ in range(self.proxy.cfg.max_concurrency)
        ]
        self.assertTrue(all(acquired))
        peer = SlowPeer()
        started = time.monotonic()
        try:
            self.proxy.process_request(peer, ("127.0.0.1", 12345))
        finally:
            for was_acquired in acquired:
                if was_acquired:
                    self.proxy._request_slots.release()

        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.75)
        self.assertLessEqual(peer.received, 7)
        self.assertTrue(peer.sent)
        self.assertIsNotNone(peer.shutdown_mode)
        self.assertTrue(peer.closed)

    def test_upstream_body_read_timeout_returns_controlled_502(self):
        self.proxy.cfg.timeout = 0.05
        status, body = _call(self.base, "/slow-response", method="GET")
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(body), {"error": "upstream response unavailable"})
        self.assertIn("redactproxy_upstream_errors_total 1",
                      self.proxy.metrics.render())

    def test_upstream_redirect_is_returned_not_followed(self):
        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        payload = json.dumps(_chat("hello")).encode("utf-8")
        connection.request(
            "POST",
            "/redirect",
            body=payload,
            headers={"Content-Type": "application/json", "Content-Length": str(len(payload))},
        )
        response = connection.getresponse()
        self.assertEqual(response.status, 307)
        response.read()
        connection.close()
        self.assertEqual(len(self.up.received), 1)

    def test_invalid_json_is_rejected(self):
        status, _ = _call(self.base, "/v1/chat/completions", raw=b"{bad json")
        self.assertEqual(status, 400)
        self.assertEqual(self.up.received, [])  # апстрим ничего не получил

    def test_deeply_nested_json_is_rejected_without_forwarding(self):
        raw = b'{"nested":' * 1200 + b'"person@example.com"' + b'}' * 1200
        status, body = _call(
            self.base,
            "/v1/chat/completions",
            raw=raw,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body), {"error": "invalid body (fail-closed)"})
        self.assertEqual(self.up.received, [])

    def test_deeply_nested_dry_run_json_returns_controlled_error(self):
        raw = b'{"text":' + b'[' * 1200 + b'"person@example.com"' + b']' * 1200 + b'}'
        status, body = _call(
            self.base,
            "/_redact",
            raw=raw,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(
            json.loads(body),
            {"error": 'expected JSON {"text": "..."}'},
        )

    def test_oversized_request_body_closes_connection(self):
        self.proxy.cfg.max_body = 8
        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        connection.request(
            "POST",
            "/v1/chat/completions",
            body=b"x" * 9,
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        self.assertEqual(response.status, 413)
        self.assertEqual(response.getheader("Connection"), "close")
        response.read()
        connection.close()
        self.assertEqual(self.up.received, [])


    def test_non_chunked_transfer_encoding_is_rejected_and_connection_closed(self):
        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        connection.putrequest("POST", "/v1/chat/completions")
        connection.putheader("Transfer-Encoding", "gzip")
        connection.endheaders()
        connection.send(b"compressed")
        response = connection.getresponse()
        self.assertEqual(response.status, 411)
        self.assertEqual(response.getheader("Connection"), "close")
        response.read()
        connection.close()
        self.assertEqual(self.up.received, [])

    def test_duplicate_content_length_is_rejected(self):
        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        connection.putrequest("POST", "/v1/chat/completions")
        connection.putheader("Content-Length", "2")
        connection.putheader("Content-Length", "3")
        connection.endheaders()
        connection.send(b"{}")
        response = connection.getresponse()
        self.assertEqual(response.status, 400)
        self.assertEqual(response.getheader("Connection"), "close")
        response.read()
        connection.close()
        self.assertEqual(self.up.received, [])

    def test_content_length_requires_ascii_decimal_digits(self):
        for value in ("+2", "-1", "2_0", "²", ""):
            with self.subTest(content_length=value):
                connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
                connection.putrequest("POST", "/v1/chat/completions")
                connection.putheader("Content-Length", value)
                connection.endheaders()
                response = connection.getresponse()
                self.assertEqual(response.status, 400)
                self.assertEqual(response.getheader("Connection"), "close")
                response.read()
                connection.close()
        self.assertEqual(self.up.received, [])

    def test_content_length_with_leading_zeroes_is_bounded_without_integer_overflow(self):
        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        connection.putrequest("POST", "/v1/chat/completions")
        connection.putheader("Content-Length", "0" * 5000 + "1")
        connection.endheaders()
        connection.send(b"x")
        response = connection.getresponse()
        self.assertEqual(response.status, 415)
        body = json.loads(response.read())
        self.assertEqual(body["error"], "unsupported content type")
        connection.close()



class ResponseLimitTests(ProxyHarness, unittest.TestCase):
    def test_oversized_upstream_json_is_rejected(self):
        self.proxy.cfg.max_response = 32
        status, body = _call(self.base, "/v1/chat/completions", _chat("a" * 100))
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(body), {"error": "upstream response too large"})

class ResponseUnmaskExpansionTests(ProxyHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.proxy.cfg.max_response = 8192
        self.proxy.redactor = Redactor(
            Policy(custom=[{"name": "BLOB", "pattern": "X{1000}"}])
        )

    def _request(self, path):
        return _call(self.base, path, _chat("X" * 1000))

    def test_json_unmask_expansion_is_bounded_before_serialization(self):
        status, body = self._request("/repeat-json")
        self.assertEqual(status, 502)
        self.assertEqual(
            json.loads(body),
            {"error": "upstream response too large after unmasking"},
        )

    def test_text_unmask_expansion_is_bounded_before_encoding(self):
        status, body = self._request("/repeat-text")
        self.assertEqual(status, 502)
        self.assertEqual(
            json.loads(body),
            {"error": "upstream response too large after unmasking"},
        )

    def test_sse_unmask_expansion_is_bounded_per_event(self):
        status, body = self._request("/repeat-sse")
        self.assertEqual(status, 200)
        self.assertLessEqual(len(body), self.proxy.cfg.max_response)
        self.assertIn(
            "redactproxy_upstream_errors_total 1",
            self.proxy.metrics.render(),
        )


class AuthAndMetricsTests(ProxyHarness, unittest.TestCase):
    token = "test-proxy-token-0123456789abcdef-xyz"

    def test_unauthorized_request_body_closes_connection(self):
        connection = http.client.HTTPConnection(*self.proxy.server_address, timeout=10)
        connection.request(
            "POST",
            "/v1/chat/completions",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        self.assertEqual(response.status, 401)
        self.assertEqual(response.getheader("Connection"), "close")
        response.read()
        connection.close()
        self.assertEqual(self.up.received, [])

    def test_requires_token(self):
        status, _ = _call(self.base, "/v1/chat/completions", _chat("hi"))
        self.assertEqual(status, 401)
        status, _ = _call(self.base, "/v1/chat/completions", _chat("hi"),
                          headers={"X-Redact-Proxy-Token": "wrong"})
        self.assertEqual(status, 401)
        self.assertEqual(self.up.received, [])

    def test_token_allows_and_metrics_count(self):
        auth = {"X-Redact-Proxy-Token": self.token}
        status, _ = _call(self.base, "/v1/chat/completions", _chat("Mail a@b.com"), headers=auth)
        self.assertEqual(status, 200)
        status, body = _call(self.base, "/_metrics", method="GET", headers=auth)
        text = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("redactproxy_requests_total 1", text)
        self.assertIn('redactproxy_findings_total{type="EMAIL"} 1', text)
        self.assertNotIn("a@b.com", text)



class MalformedStreamControlEventTests(unittest.TestCase):
    def test_content_block_stop_with_untrusted_index_does_not_crash_or_flush(self):
        vault = Vault()
        token = vault.token_for("EMAIL", "private@example.com")
        self.assertEqual(token, "[EMAIL_1]")
        events = [
            b'data: {"type":"content_block_delta","index":0,"delta":{"text":"[EMAIL_"}}\n\n',
            b'data: {"type":"content_block_stop","index":[]}\n\n',
            b'data: {"type":"content_block_delta","index":0,"delta":{"text":"1]"}}\n\n',
            b'data: {"type":"message_stop"}\n\n',
        ]
        output = b"".join(sse_unmask(io.BytesIO(b"".join(events)), vault))
        self.assertIn(b"private@example.com", output)
        self.assertNotIn(b"[EMAIL_1]", output)

if __name__ == "__main__":
    unittest.main()
