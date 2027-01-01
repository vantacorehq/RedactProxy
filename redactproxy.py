#!/usr/bin/env python3
"""RedactProxy — прокси-шлюз, маскирующий PII и секреты в запросах к LLM API.

Запрос клиента маскируется, уходит провайдеру, а в ответе (JSON и SSE-стрим)
обратимые токены заменяются исходными значениями. Секреты («redact») необратимы.
Значения PII и секретов никогда не попадают в логи, метрики и исключения.

Разделы модуля: 1) детекторы, 2) ядро, 3) HTTP-прокси, 4) CLI.
"""
from __future__ import annotations

import argparse
import copy
import hmac
import http.client
import ipaddress
import json
import logging
import math
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional

__version__ = "0.2.0"

log = logging.getLogger("redactproxy")

# =====================================================================
# РАЗДЕЛ 1. ДЕТЕКТОРЫ
# =====================================================================


@dataclass(frozen=True)
class Detector:
    """Описание одного детектора чувствительных данных."""

    name: str
    pattern: "re.Pattern[str]"
    validator: Optional[Callable[[str], bool]] = None
    group: int = 0
    priority: int = 50
    default_action: str = "mask"  # mask | redact | block | allow


def _digits(value: str) -> str:
    """Оставляет в строке только цифры."""
    return re.sub(r"\D", "", value)


def luhn(value: str) -> bool:
    """Проверка номера карты по алгоритму Луна (13-19 цифр, не все одинаковые)."""
    d = _digits(value)
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def iban(value: str) -> bool:
    """Проверка IBAN: длина 15-34 и контрольная сумма mod-97."""
    s = re.sub(r"\s", "", value).upper()
    if not 15 <= len(s) <= 34 or not s.isalnum():
        return False
    rearranged = s[4:] + s[:4]
    try:
        number = int("".join(str(int(c, 36)) for c in rearranged))
    except ValueError:
        return False
    return number % 97 == 1


_INN10 = [2, 4, 10, 3, 5, 9, 4, 6, 8]
_INN12_1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
_INN12_2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]


def inn(value: str) -> bool:
    """Проверка ИНН (10 и 12 цифр) по контрольным суммам ФНС."""
    d = [int(c) for c in _digits(value)]

    def ctrl(coefs: List[int], digs: List[int]) -> int:
        return sum(c * x for c, x in zip(coefs, digs)) % 11 % 10

    if len(d) == 10:
        return ctrl(_INN10, d[:9]) == d[9]
    if len(d) == 12:
        return ctrl(_INN12_1, d[:10]) == d[10] and ctrl(_INN12_2, d[:11]) == d[11]
    return False


def snils(value: str) -> bool:
    """Проверка СНИЛС: контрольное число из последних двух цифр."""
    d = _digits(value)
    if len(d) != 11:
        return False
    total = sum(int(d[i]) * (9 - i) for i in range(9))
    if total < 100:
        ctrl = total
    elif total in (100, 101):
        ctrl = 0
    else:
        ctrl = total % 101
        if ctrl in (100, 101):
            ctrl = 0
    return ctrl == int(d[9:])


def phone(value: str) -> bool:
    """Телефон: от 10 до 15 цифр."""
    return 10 <= len(_digits(value)) <= 15


def ipv4(value: str) -> bool:
    """Validate IPv4 and leave unspecified and all loopback addresses untouched."""
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return not address.is_unspecified and not address.is_loopback


_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

def ipv6(value: str) -> bool:
    """Validate IPv6 and leave unspecified/loopback addresses untouched."""
    try:
        address = ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return not address.is_unspecified and not address.is_loopback


_IPV6 = r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"

DEFAULT_DETECTORS: List[Detector] = [
    Detector("PRIVATE_KEY",
             re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
             priority=1, default_action="redact"),
    Detector("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
             priority=5, default_action="redact"),
    Detector("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
             priority=5, default_action="redact"),
    Detector("GITHUB_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
             priority=5, default_action="redact"),
    Detector("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
             priority=5, default_action="redact"),
    Detector("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
             priority=5, default_action="redact"),
    Detector("PYPI_TOKEN", re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}\b"),
             priority=5, default_action="redact"),
    Detector("HF_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
             priority=5, default_action="redact"),
    Detector("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
             priority=5, default_action="redact"),
    Detector("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
             priority=5, default_action="redact"),
    Detector("STRIPE_WEBHOOK_SECRET", re.compile(r"\bwhsec_[A-Za-z0-9]{16,}\b"),
             priority=5, default_action="redact"),
    Detector("AWS_SECRET_ACCESS_KEY",
             re.compile(r"\baws_secret_access_key\s*[:=]\s*([A-Za-z0-9/+=]{32,})", re.I),
             group=1, priority=5, default_action="redact"),
    Detector("API_KEY", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}\b"),
             priority=5, default_action="redact"),
    Detector("SLACK_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
             priority=5, default_action="redact"),
    Detector("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
             priority=6, default_action="redact"),
    Detector("BEARER_TOKEN", re.compile(r"\bbearer\s+([A-Za-z0-9._~+/=-]{16,})", re.I),
             group=1, priority=7, default_action="redact"),
    Detector("URL_CREDENTIALS",
             re.compile(r"\b[a-z][a-z0-9+.-]*://([^\s:/@]+:[^\s@/]+)@", re.I),
             group=1, priority=8, default_action="redact"),
    Detector("SECRET",
             re.compile(r"\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|token|пароль)"
                        r"\b\s*[:=]\s*[\"']?([^\s\"',;]{4,})", re.I),
             group=1, priority=9, default_action="redact"),
    Detector("CREDIT_CARD", re.compile(r"(?<![\d-])(?:\d[ -]?){13,19}(?![\d-])"),
             validator=luhn, priority=20),
    Detector("IBAN", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", re.I),
             validator=iban, priority=21),
    Detector("INN", re.compile(r"\bинн\b\D{0,3}(\d{12}|\d{10})\b", re.I),
             validator=inn, group=1, priority=30),
    Detector("SNILS", re.compile(r"\b\d{3}-\d{3}-\d{3}[ -]\d{2}\b"),
             validator=snils, priority=30),
    Detector("PASSPORT_RU", re.compile(r"паспорт\D{0,15}(\d{2}\s?\d{2}\s?\d{6})", re.I),
             group=1, priority=30),
    Detector("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
             priority=31),
    Detector("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
             priority=40),
    Detector("PHONE",
             re.compile(r"(?<![\w+])(?:\+\d{1,3}|8)[\s\-(]*\d{2,4}[\s\-)]*\d{2,4}[\s\-]*\d{2,4}"
                        r"(?:[\s\-]*\d{2,4})?(?!\w)|(?<!\w)\d{3}[ .-]\d{3}[ .-]\d{4}(?!\w)"),
             validator=phone, priority=50),
    Detector("IP_ADDRESS", re.compile(r"\b(?:" + _OCTET + r"\.){3}" + _OCTET + r"\b"),
             validator=ipv4, priority=60),
    Detector("IPV6_ADDRESS", re.compile(_IPV6),
             validator=ipv6, priority=60),
]


def build_custom(spec: dict) -> Detector:
    """Строит детектор из описания в политике (поле custom)."""
    name = spec.get("name")
    pattern = spec.get("pattern")
    group = spec.get("group", 0)
    priority = spec.get("priority", 45)
    action = spec.get("action", "mask")
    ignore_case = spec.get("ignore_case", False)
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,99}", name):
        raise ValueError("custom detector name must be a valid identifier of at most 100 characters")
    allowed_fields = {"name", "pattern", "group", "priority", "action", "ignore_case"}
    unknown_fields = set(spec) - allowed_fields
    if unknown_fields:
        raise ValueError("unknown custom detector field(s): " + ", ".join(sorted((str(key) for key in unknown_fields))))
    if not isinstance(pattern, str):
        raise ValueError("custom detector pattern must be a string")
    if not pattern or len(pattern) > MAX_CUSTOM_PATTERN_CHARS:
        raise ValueError(f"custom detector pattern must contain 1..{MAX_CUSTOM_PATTERN_CHARS} characters")
    if re.search(r"\\[1-9]|\\g[<{]", pattern):
        raise ValueError("custom detector backreferences are not supported")
    if re.search(r"\([^)]*[+*{][^)]*\)[+*{]", pattern):
        raise ValueError("nested quantified groups are not supported")
    if re.search(r"\([^)]*\|[^)]*\)[+*{]", pattern):
        raise ValueError("quantified alternation groups are not supported")
    for quantifier in re.finditer(r"\{(\d+)(?:,(\d*))?\}", pattern):
        lower = int(quantifier.group(1))
        upper = int(quantifier.group(2)) if quantifier.group(2) else lower
        if lower > 1000 or upper > 1000:
            raise ValueError("custom detector repetition bounds must not exceed 1000")
    if not isinstance(group, int) or isinstance(group, bool) or group < 0:
        raise ValueError("custom detector group must be a non-negative integer")
    if not isinstance(priority, int) or isinstance(priority, bool):
        raise ValueError("custom detector priority must be an integer")
    if not isinstance(action, str) or action.lower() not in {"mask", "redact", "block", "allow"}:
        raise ValueError("custom detector action is invalid")
    if not isinstance(ignore_case, bool):
        raise ValueError("custom detector ignore_case must be a boolean")
    try:
        compiled = re.compile(pattern, re.I if ignore_case else 0)
    except re.error as error:
        raise ValueError("custom detector pattern is invalid") from error
    if group > compiled.groups:
        raise ValueError("custom detector group exceeds the pattern's capture groups")
    return Detector(
        name=name.upper(),
        pattern=compiled,
        group=group,
        priority=priority,
        default_action=action.lower(),
    )


# =====================================================================
# РАЗДЕЛ 2. ЯДРО
# =====================================================================

TOKEN_RE = re.compile(r"\[[A-Z][A-Z0-9_]*_\d+\]")
PARTIAL_RE = re.compile(r"\[[A-Z0-9_]{0,128}$")
SKIP_KEYS = {"model", "role", "type", "object", "stop_reason", "finish_reason"}


class BlockedError(Exception):
    """Запрос заблокирован политикой. Хранит только типы, не значения."""

    def __init__(self, kinds) -> None:
        self.kinds: List[str] = sorted(set(kinds))
        super().__init__("request blocked by policy: " + ", ".join(self.kinds))


class UnsupportedBody(Exception):
    """Тип тела запроса не поддерживается (fail-closed)."""


class ResponseTooLarge(Exception):
    """A transformed upstream response exceeded its configured byte budget."""


@dataclass
class Finding:
    """Одна находка: тип, границы в тексте и применённое действие."""

    kind: str
    start: int
    end: int
    action: str


class Vault:
    """Хранилище соответствий токен ↔ значение на время одного запроса."""

    def __init__(self) -> None:
        self._by_token: Dict[str, str] = {}
        self._by_value: Dict[tuple, str] = {}
        self._counts: Counter = Counter()
        self._reserved: set = set()

    def reserve_text(self, text: str) -> None:
        """Keep user-supplied token-looking strings distinct from generated tokens."""
        self._reserved.update(TOKEN_RE.findall(text))

    def token_for(self, kind: str, value: str) -> str:
        """Возвращает токен вида [KIND_N]; одно значение — один токен."""
        key = (kind, value)
        token = self._by_value.get(key)
        if token is None:
            while True:
                self._counts[kind] += 1
                token = "[%s_%d]" % (kind, self._counts[kind])
                if token not in self._reserved and token not in self._by_token:
                    break
            self._by_value[key] = token
            self._by_token[token] = value
        return token

    def restore(self, text: str, max_output_bytes: Optional[int] = None) -> str:
        """Restore known tokens, optionally bounding UTF-8 output before joining."""
        if not self._by_token or not text:
            if max_output_bytes is not None and len(text.encode("utf-8")) > max_output_bytes:
                raise ResponseTooLarge()
            return text
        if max_output_bytes is None:
            return TOKEN_RE.sub(lambda m: self._by_token.get(m.group(0), m.group(0)), text)

        parts: List[str] = []
        output_bytes = 0
        pos = 0
        for match in TOKEN_RE.finditer(text):
            prefix = text[pos:match.start()]
            value = self._by_token.get(match.group(0), match.group(0))
            output_bytes += len(prefix.encode("utf-8")) + len(value.encode("utf-8"))
            if output_bytes > max_output_bytes:
                raise ResponseTooLarge()
            parts.extend((prefix, value))
            pos = match.end()
        tail = text[pos:]
        output_bytes += len(tail.encode("utf-8"))
        if output_bytes > max_output_bytes:
            raise ResponseTooLarge()
        parts.append(tail)
        return "".join(parts)

    def __len__(self) -> int:
        """Число токенов в хранилище."""
        return len(self._by_token)


class StreamUnmasker:
    """Восстанавливает токены в потоке кусков, удерживая «оборванный» хвост."""

    def __init__(self, vault: Vault, max_output_bytes: Optional[int] = None) -> None:
        self.vault = vault
        self.max_output_bytes = max_output_bytes
        self._emitted_bytes = 0
        self._buf = ""

    def _restore(self, text: str) -> str:
        if self.max_output_bytes is None:
            return self.vault.restore(text)
        remaining = self.max_output_bytes - self._emitted_bytes
        restored = self.vault.restore(text, remaining)
        self._emitted_bytes += len(restored.encode("utf-8"))
        return restored

    def feed(self, chunk: str) -> str:
        self._buf += chunk
        m = PARTIAL_RE.search(self._buf)
        if m:
            ready, self._buf = self._buf[: m.start()], self._buf[m.start():]
        else:
            ready, self._buf = self._buf, ""
        return self._restore(ready)

    def flush(self) -> str:
        out = self._restore(self._buf)
        self._buf = ""
        return out


@dataclass
class Policy:
    """Политика: действия по типам, отключённые детекторы, allowlist, свои детекторы."""

    actions: dict = field(default_factory=dict)
    disabled: set = field(default_factory=set)
    allowlist: set = field(default_factory=set)
    custom: list = field(default_factory=list)
    unmask_responses: bool = True
    passthrough_binary: bool = False

    @classmethod
    def from_file(cls, path) -> "Policy":
        """Читает политику из JSON; неизвестные ключи запрещены, кроме _comment."""
        if not path:
            return cls()
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("policy root must be an object")
        allowed_keys = {
            "_comment", "actions", "disabled", "allowlist", "custom",
            "unmask_responses", "passthrough_binary",
        }
        unknown_keys = set(data) - allowed_keys
        if unknown_keys:
            raise ValueError("unknown policy key(s): " + ", ".join(sorted(unknown_keys)))
        if "_comment" in data and not isinstance(data["_comment"], str):
            raise ValueError("_comment must be a string")
        for key in ("unmask_responses", "passthrough_binary"):
            if key in data and not isinstance(data[key], bool):
                raise ValueError(f"{key} must be a boolean")
        actions = data.get("actions", {})
        disabled = data.get("disabled", [])
        allowlist = data.get("allowlist", [])
        custom = data.get("custom", [])
        if not isinstance(actions, dict):
            raise ValueError("actions must be an object")
        if not isinstance(disabled, list) or not all(isinstance(x, str) for x in disabled):
            raise ValueError("disabled must be a list of detector names")
        if not isinstance(allowlist, list) or not all(isinstance(x, str) for x in allowlist):
            raise ValueError("allowlist must be a list of strings")
        if (
            not isinstance(custom, list)
            or len(custom) > MAX_CUSTOM_DETECTORS
            or not all(isinstance(x, dict) for x in custom)
        ):
            raise ValueError(f"custom must be a list of at most {MAX_CUSTOM_DETECTORS} detector objects")
        valid_actions = {"mask", "redact", "block", "allow"}
        if any(not isinstance(v, str) or v.lower() not in valid_actions for v in actions.values()):
            raise ValueError("actions contain an unsupported action")
        return cls(
            actions={str(k).upper(): v.lower() for k, v in actions.items()},
            disabled={x.upper() for x in disabled},
            allowlist=set(allowlist),
            custom=custom,
            unmask_responses=data.get("unmask_responses", True),
            passthrough_binary=data.get("passthrough_binary", False),
        )


class Redactor:
    """Поиск и маскирование чувствительных данных в тексте и JSON."""

    def __init__(self, policy: Optional[Policy] = None, extra_detectors=None) -> None:
        self.policy = policy or Policy()
        if (
            not isinstance(self.policy.custom, list)
            or len(self.policy.custom) > MAX_CUSTOM_DETECTORS
        ):
            raise ValueError(f"custom detectors must be a list of at most {MAX_CUSTOM_DETECTORS} items")
        valid_actions = {"mask", "redact", "block", "allow"}
        actions = {}
        for name, action in self.policy.actions.items():
            if not isinstance(name, str) or not name:
                raise ValueError("detector action names must be non-empty strings")
            if not isinstance(action, str) or action.lower() not in valid_actions:
                raise ValueError("detector action is invalid")
            actions[name.upper()] = action.lower()

        disabled = {d.upper() for d in self.policy.disabled}
        custom = [build_custom(spec) for spec in self.policy.custom]
        extras = list(extra_detectors or [])
        all_detectors = [*DEFAULT_DETECTORS, *custom, *extras]
        names = [det.name.upper() for det in all_detectors]
        if len(names) != len(set(names)):
            raise ValueError("detector names must be unique")
        known = set(names)
        unknown = (set(actions) | disabled) - known
        if unknown:
            raise ValueError("unknown detector name(s): " + ", ".join(sorted(unknown)))
        self.actions = actions
        self.detectors: List[Detector] = [
            det for det in all_detectors if det.name.upper() not in disabled
        ]

    def _action(self, det: Detector) -> str:
        return self.actions.get(det.name.upper(), det.default_action)

    def find(self, text: str) -> List[Finding]:
        """Prioritize matches; allow rules never suppress overlapping sensitive findings."""
        cands = []
        for det in self.detectors:
            for m in det.pattern.finditer(text):
                s, e = m.span(det.group)
                if s < 0:
                    continue
                if det.validator is not None and det.group == 0:
                    while e > s and text[e - 1] in " -":  # хвостовой пробел/дефис не часть значения
                        e -= 1
                value = text[s:e]
                if value in self.policy.allowlist:
                    continue
                if det.validator is not None and not det.validator(value):
                    continue
                cands.append((det.priority, -(e - s), s, e, det))
        cands.sort(key=lambda c: (c[0], c[1], c[2]))
        busy = bytearray(len(text))
        found: List[Finding] = []
        for _prio, _neg, s, e, det in cands:
            if e <= s:
                continue
            action = self._action(det)
            if action == "allow":
                # An allow rule exempts only its own detector. It must not
                # occupy the span and suppress an overlapping secret/PII rule.
                found.append(Finding(det.name, s, e, action))
                continue
            if any(busy[s:e]):
                continue
            busy[s:e] = b"\x01" * (e - s)
            found.append(Finding(det.name, s, e, action))
        found.sort(key=lambda f: f.start)
        return found

    def redact_text(self, text: str, vault: Vault, findings: Optional[List[Finding]] = None) -> str:
        """Маскирует текст. При действии block выбрасывает BlockedError, ничего не возвращая."""
        if not text:
            return text
        vault.reserve_text(text)
        blocked = set()
        parts: List[str] = []
        recorded: List[Finding] = []
        pos = 0
        for f in self.find(text):
            if f.action == "allow":
                continue
            if f.action == "block":
                blocked.add(f.kind)
                continue
            if f.action == "redact":
                repl = "[REDACTED:%s]" % f.kind  # секрет в Vault не попадает
            else:
                repl = vault.token_for(f.kind, text[f.start:f.end])
            parts.append(text[pos:f.start])
            parts.append(repl)
            pos = f.end
            recorded.append(f)
        if blocked:
            raise BlockedError(blocked)
        parts.append(text[pos:])
        if findings is not None:
            findings.extend(recorded)
        return "".join(parts)

    def redact_json(self, obj, vault: Vault, findings: Optional[List[Finding]] = None):
        """Рекурсивно маскирует строки; ключи не трогает, значения SKIP_KEYS пропускает."""
        self._reserve_json_tokens(obj, vault)
        return self._redact_json(obj, vault, findings)

    def _reserve_json_tokens(self, obj, vault: Vault) -> None:
        if isinstance(obj, str):
            vault.reserve_text(obj)
        elif isinstance(obj, list):
            for item in obj:
                self._reserve_json_tokens(item, vault)
        elif isinstance(obj, dict):
            for value in obj.values():
                self._reserve_json_tokens(value, vault)

    def _redact_json(self, obj, vault: Vault, findings: Optional[List[Finding]] = None):
        if isinstance(obj, str):
            return self.redact_text(obj, vault, findings)
        if isinstance(obj, list):
            return [self._redact_json(x, vault, findings) for x in obj]
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k in SKIP_KEYS and isinstance(v, str):
                    out[k] = v
                else:
                    out[k] = self._redact_json(v, vault, findings)
            return out
        return obj

    def redact_body(self, body: bytes, content_type: str, vault: Vault):
        """Маскирует тело запроса. Возвращает (новое_тело, находки). Fail-closed."""
        findings: List[Finding] = []
        if not body:
            return body, findings
        ctype = (content_type or "").split(";")[0].strip().lower()
        if ctype.endswith("json"):
            try:
                obj = json.loads(body.decode("utf-8"))
                obj = self.redact_json(obj, vault, findings)
                encoded = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            except (ValueError, RecursionError):
                # Deeply nested JSON must fail closed with a controlled response;
                # never leak parser/redactor internals or leave a worker hanging.
                raise ValueError("invalid JSON body") from None
            return encoded, findings
        if ctype.startswith("text/"):
            try:
                text = body.decode("utf-8")
            except ValueError:
                raise ValueError("invalid text body") from None
            return self.redact_text(text, vault, findings).encode("utf-8"), findings
        if self.policy.passthrough_binary:
            return body, findings
        raise UnsupportedBody(ctype or "unknown")

    @staticmethod
    def restore_json(obj, vault: Vault, max_output_bytes: Optional[int] = None, _budget=None):
        """Restore JSON string values under one aggregate UTF-8 byte budget."""
        if _budget is None and max_output_bytes is not None:
            _budget = [max_output_bytes]
        if isinstance(obj, str):
            if _budget is None:
                return vault.restore(obj)
            restored = vault.restore(obj, _budget[0])
            _budget[0] -= len(restored.encode("utf-8"))
            return restored
        if isinstance(obj, list):
            return [Redactor.restore_json(x, vault, _budget=_budget) for x in obj]
        if isinstance(obj, dict):
            return {k: Redactor.restore_json(v, vault, _budget=_budget) for k, v in obj.items()}
        return obj


# =====================================================================
# РАЗДЕЛ 3. HTTP-ПРОКСИ
# =====================================================================

AUTH_HEADER = "X-Redact-Proxy-Token"
MAX_CUSTOM_DETECTORS = 32
MAX_CUSTOM_PATTERN_CHARS = 256
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
       "trailers", "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding", "proxy-connection"}
DEFAULT_UPSTREAM = "https://api.openai.com"


def _hop_by_hop_headers(headers) -> set:
    """Return fixed hop-by-hop names plus every token nominated by Connection."""
    names = set(HOP)
    for value in headers.get_all("Connection", []) or []:
        names.update(
            token.strip().lower()
            for token in value.split(",")
            if token.strip()
        )
    return names


@dataclass
class Config:
    """Настройки прокси."""

    upstream: str = DEFAULT_UPSTREAM
    host: str = "127.0.0.1"
    port: int = 8080
    timeout: float = 120.0
    max_body: int = 10 * 1024 * 1024
    max_response: int = 50 * 1024 * 1024
    max_concurrency: int = 32
    policy_file: Optional[str] = None
    auth_token: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.upstream, str) or not self.upstream:
            raise ValueError("UPSTREAM_URL must be a non-empty string")
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("LISTEN_HOST must be a non-empty string")
        parsed = urllib.parse.urlsplit(self.upstream)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or any(char.isspace() for char in parsed.netloc)
        ):
            raise ValueError("UPSTREAM_URL must be an http(s) base URL without credentials, query, or fragment")
        try:
            upstream_port = parsed.port
        except ValueError:
            raise ValueError("UPSTREAM_URL has an invalid port") from None
        if upstream_port is not None and not 1 <= upstream_port <= 65535:
            raise ValueError("UPSTREAM_URL port is outside 1..65535")
        if not isinstance(self.port, int) or isinstance(self.port, bool) or not 0 <= self.port <= 65535:
            raise ValueError("LISTEN_PORT must be in 0..65535")
        if (
            not isinstance(self.timeout, (int, float))
            or isinstance(self.timeout, bool)
            or not math.isfinite(self.timeout)
            or self.timeout <= 0
        ):
            raise ValueError("UPSTREAM_TIMEOUT must be finite and greater than zero")
        if (
            not isinstance(self.max_body, int)
            or isinstance(self.max_body, bool)
            or self.max_body <= 0
            or self.max_body > sys.maxsize
            or not isinstance(self.max_response, int)
            or isinstance(self.max_response, bool)
            or self.max_response <= 0
            or self.max_response >= sys.maxsize
        ):
            raise ValueError("body size limits must be positive platform-sized integers")
        if not isinstance(self.max_concurrency, int) or isinstance(self.max_concurrency, bool) or not 1 <= self.max_concurrency <= 64:
            raise ValueError("MAX_CONCURRENCY must be in 1..64")
        if self.auth_token is not None and (
            not isinstance(self.auth_token, str)
            or len(self.auth_token) < 32
            or any(char.isspace() for char in self.auth_token)
        ):
            raise ValueError("PROXY_TOKEN must contain at least 32 non-whitespace characters")

    @classmethod
    def from_env(cls, env=None) -> "Config":
        e = os.environ if env is None else env

        def megabytes(name: str, default: str) -> int:
            try:
                value = float(e.get(name, default))
            except (TypeError, ValueError, OverflowError):
                raise ValueError(f"{name} must be a finite positive number") from None
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a finite positive number")
            byte_count = value * 1024 * 1024
            limit = sys.maxsize - (1 if name == "MAX_RESPONSE_MB" else 0)
            if not math.isfinite(byte_count) or byte_count > limit:
                raise ValueError(f"{name} exceeds the platform's maximum readable size")
            size = int(byte_count)
            if size <= 0:
                raise ValueError(f"{name} is too small to represent one byte")
            return size

        return cls(
            upstream=e.get("UPSTREAM_URL", DEFAULT_UPSTREAM),
            host=e.get("LISTEN_HOST", "127.0.0.1"),
            port=int(e.get("LISTEN_PORT", "8080")),
            timeout=float(e.get("UPSTREAM_TIMEOUT", "120")),
            max_body=megabytes("MAX_BODY_MB", "10"),
            max_response=megabytes("MAX_RESPONSE_MB", "50"),
            max_concurrency=int(e.get("MAX_CONCURRENCY", "32")),
            policy_file=e.get("POLICY_FILE") or None,
            auth_token=e.get("PROXY_TOKEN") or None,
        )


def _slots(obj) -> list:
    """Находит текстовые дельты с безопасными целочисленными индексами."""
    out = []
    if not isinstance(obj, dict):
        return out
    if obj.get("type") == "content_block_delta":
        delta = obj.get("delta")
        index = obj.get("index", 0)
        if (
            isinstance(delta, dict)
            and isinstance(delta.get("text"), str)
            and isinstance(index, int)
            and not isinstance(index, bool)
            and index >= 0
        ):
            out.append((("a", index), delta, "text"))
    choices = obj.get("choices")
    if isinstance(choices, list):
        for i, ch in enumerate(choices):
            if not isinstance(ch, dict):
                continue
            delta = ch.get("delta")
            index = ch.get("index", i)
            if (
                isinstance(delta, dict)
                and isinstance(delta.get("content"), str)
                and isinstance(index, int)
                and not isinstance(index, bool)
                and index >= 0
            ):
                out.append((("c", index), delta, "content"))
    return out


def _sse_line(obj) -> bytes:
    return b"data: " + json.dumps(obj, ensure_ascii=False).encode("utf-8") + b"\n"


class LimitedLineReader:
    """Bounded readline adapter for SSE streams."""

    def __init__(self, response, limit: int) -> None:
        self.response = response
        self.remaining = limit

    def readline(self) -> bytes:
        line = self.response.readline(self.remaining + 1)
        self.remaining -= len(line)
        if self.remaining < 0:
            raise ResponseTooLarge()
        return line


def sse_unmask(resp, vault: Vault, max_output_bytes: Optional[int] = None) -> Iterator[bytes]:
    """Parse complete SSE events, restore tokens, and preserve event framing."""
    unmaskers: Dict[tuple, StreamUnmasker] = {}
    last: Dict[tuple, dict] = {}

    def tails(only=None) -> List[bytes]:
        """Flush held token suffixes as standalone content events."""
        out = []
        total = 0
        for slot, um in unmaskers.items():
            if only is not None and slot not in only:
                continue
            tail = um.flush()
            if not tail:
                continue
            total += len(tail.encode("utf-8"))
            if max_output_bytes is not None and total > max_output_bytes:
                raise ResponseTooLarge()
            ev = copy.deepcopy(last[slot])
            for current, cont, key in _slots(ev):
                cont[key] = tail if current == slot else ""
            prefix = b"event: content_block_delta\n" if slot[0] == "a" else b""
            chunk = prefix + _sse_line(ev) + b"\n"
            if max_output_bytes is not None and len(chunk) > max_output_bytes:
                raise ResponseTooLarge()
            out.append(chunk)
        return out

    def emit_event(lines: List[bytes]) -> Iterator[bytes]:
        if not lines:
            return
        data_lines = []
        metadata = []
        for raw_line in lines:
            if raw_line.startswith(b"data:"):
                value = raw_line[5:].rstrip(b"\r\n")
                if value.startswith(b" "):
                    value = value[1:]
                data_lines.append(value)
            else:
                metadata.append(raw_line)

        if not data_lines:
            yield from lines
            return

        payload = b"\n".join(data_lines)
        if payload == b"[DONE]":
            yield from tails()
            yield from lines
            return

        try:
            ev = json.loads(payload.decode("utf-8"))
        except (ValueError, RecursionError):
            # Preserve malformed upstream events byte-for-byte.
            yield from lines
            return

        etype = ev.get("type") if isinstance(ev, dict) else None
        if etype == "message_stop":
            yield from tails()
        elif etype == "content_block_stop":
            # Upstream event fields are untrusted. Validate the index before
            # constructing a set or flushing per-stream state.
            index = ev.get("index", 0)
            if isinstance(index, int) and not isinstance(index, bool) and index >= 0:
                yield from tails({("a", index)})

        slots = _slots(ev)
        if not slots:
            yield from lines
            return

        snapshot = copy.deepcopy(ev)
        expanded_bytes = 0
        for slot, cont, key in slots:
            unmasker = unmaskers.get(slot)
            if unmasker is None:
                unmasker = unmaskers[slot] = StreamUnmasker(vault, max_output_bytes)
            last[slot] = snapshot
            restored = unmasker.feed(cont[key])
            expanded_bytes += len(restored.encode("utf-8"))
            if max_output_bytes is not None and expanded_bytes > max_output_bytes:
                raise ResponseTooLarge()
            cont[key] = restored

        encoded = b"".join(metadata) + _sse_line(ev)
        if max_output_bytes is not None and len(encoded) > max_output_bytes:
            raise ResponseTooLarge()
        yield encoded

    event_lines: List[bytes] = []
    for line in iter(resp.readline, b""):
        if line in (b"\n", b"\r\n"):
            yield from emit_event(event_lines)
            yield line
            event_lines = []
        else:
            event_lines.append(line)

    if event_lines:
        yield from emit_event(event_lines)
        yield b"\n"
    yield from tails()


class Metrics:
    """Потокобезопасные счётчики в формате Prometheus. Только типы и числа."""

    COUNTERS = ("requests_total", "blocked_total", "rejected_total",
                "unauthorized_total", "upstream_errors_total")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: Counter = Counter()
        self._findings: Counter = Counter()

    def inc(self, name: str, n: int = 1) -> None:
        with self._lock:
            self._counters[name] += n

    def add_findings(self, counts: Dict[str, int]) -> None:
        with self._lock:
            for kind, n in counts.items():
                self._findings[kind] += n

    def render(self) -> str:
        with self._lock:
            lines = []
            for name in self.COUNTERS:
                lines.append("# TYPE redactproxy_%s counter" % name)
                lines.append("redactproxy_%s %d" % (name, self._counters[name]))
            lines.append("# TYPE redactproxy_findings_total counter")
            for kind in sorted(self._findings):
                lines.append('redactproxy_findings_total{type="%s"} %d' % (kind, self._findings[kind]))
        return "\n".join(lines) + "\n"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return redirects to the client; never let upstream redirect the proxy elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # без chunked: стрим идёт «как есть» до закрытия соединения

    def setup(self) -> None:
        super().setup()
        # Bound request-line, header and body reads so a slow client cannot
        # occupy one of the bounded worker slots indefinitely.
        self.connection.settimeout(self.server.cfg.timeout)
    server_version = "RedactProxy/" + __version__

    def log_message(self, fmt, *args) -> None:  # request text may contain sensitive URL data
        count = getattr(self.server, "_redactproxy_access_count", 0)
        self.server._redactproxy_access_count = count + 1
        log.debug("HTTP access event recorded (count=%d)", count + 1)

    do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_PATCH = do_DELETE = lambda self: self._handle()

    # --- вспомогательные ответы ---
    def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def _relay_head(self, status: int, headers, length: Optional[int]) -> None:
        self.send_response(status)
        hop_headers = _hop_by_hop_headers(headers)
        for k, v in headers.items():
            # Content-Length is recomputed after optional response
            # unmasking. Forwarding the upstream value as well would emit
            # duplicate Content-Length headers and create ambiguous framing.
            if k.lower() in hop_headers or k.lower() in ("server", "date", "content-length"):
                continue
            self.send_header(k, v)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.send_header("Connection", "close")
        self.end_headers()

    # --- основной обработчик ---
    def _handle(self) -> None:
        srv: "ProxyServer" = self.server  # type: ignore[assignment]
        cfg, metrics, redactor = srv.cfg, srv.metrics, srv.redactor
        method = self.command
        route = self.path.split("?", 1)[0]

        # 1) health без авторизации
        if method == "GET" and route == "/_health":
            # Health is a bodyless endpoint. Close so ignored request bytes
            # can never be parsed as a second request on this connection.
            self.close_connection = True
            return self._json(200, {"status": "ok"})

        # 2) авторизация
        if cfg.auth_token:
            got = self.headers.get(AUTH_HEADER, "")
            if not hmac.compare_digest(got.encode("utf-8"), cfg.auth_token.encode("utf-8")):
                self.close_connection = True
                metrics.inc("unauthorized_total")
                return self._json(401, {"error": "unauthorized"})

        # 3) метрики
        if method == "GET" and route == "/_metrics":
            self.close_connection = True
            return self._send(200, metrics.render().encode("utf-8"), "text/plain; version=0.0.4")

        # 4) чтение тела
        transfer_encodings = self.headers.get_all("Transfer-Encoding") or []
        content_lengths = self.headers.get_all("Content-Length") or []
        if transfer_encodings:
            self.close_connection = True
            if content_lengths:
                return self._json(400, {"error": "ambiguous request body framing"})
            return self._json(411, {"error": "Transfer-Encoding request bodies are not supported"})
        if len(content_lengths) > 1:
            self.close_connection = True
            return self._json(400, {"error": "multiple Content-Length headers"})
        if method not in ("GET", "HEAD", "OPTIONS") and not content_lengths:
            self.close_connection = True
            return self._json(411, {"error": "Content-Length is required"})
        raw_length = content_lengths[0].strip(" \\t") if content_lengths else "0"
        if not raw_length or not raw_length.isascii() or not raw_length.isdecimal():
            self.close_connection = True
            return self._json(400, {"error": "bad Content-Length"})
        normalized_length = raw_length.lstrip("0") or "0"
        if len(normalized_length) > len(str(cfg.max_body)):
            self.close_connection = True
            return self._json(413, {"error": "request body too large"})
        length = int(normalized_length)
        if length > cfg.max_body:
            self.close_connection = True
            return self._json(413, {"error": "request body too large"})
        body = self.rfile.read(length) if length else b""
        if len(body) != length:
            self.close_connection = True
            return self._json(400, {"error": "incomplete request body"})

        # 5) dry-run
        if method == "POST" and route == "/_redact":
            try:
                data = json.loads(body.decode("utf-8"))
                text = data["text"]
                if not isinstance(text, str):
                    raise ValueError("text must be a string")
            except (ValueError, KeyError, TypeError, RecursionError):
                return self._json(400, {"error": "expected JSON {\"text\": \"...\"}"})
            findings: List[Finding] = []
            try:
                masked = redactor.redact_text(text, Vault(), findings)
            except BlockedError as exc:
                return self._json(422, {"blocked": exc.kinds})
            counts = Counter(f.kind for f in findings)
            return self._json(200, {"text": masked, "findings": dict(sorted(counts.items()))})

        # 6) маскирование запроса
        metrics.inc("requests_total")
        vault = Vault()
        try:
            new_body, findings = redactor.redact_body(body, self.headers.get("Content-Type", ""), vault)
        except BlockedError as exc:
            metrics.inc("blocked_total")
            log.warning("BLOCKED method=%s kinds=%s", method, exc.kinds)
            return self._json(422, {"error": {"type": "redaction_blocked", "message": str(exc),
                                              "kinds": exc.kinds}})
        except UnsupportedBody:
            metrics.inc("rejected_total")
            return self._json(415, {"error": "unsupported content type"})
        except ValueError:
            metrics.inc("rejected_total")
            return self._json(400, {"error": "invalid body (fail-closed)"})

        # 7) метрики и лог: только типы и счётчики
        counts = Counter(f.kind for f in findings)
        metrics.add_findings(counts)
        log.info("%s redacted=%s", method, dict(sorted(counts.items())))

        # 8) пересылка апстриму
        url = cfg.upstream.rstrip("/") + self.path
        hop_headers = _hop_by_hop_headers(self.headers)
        headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in hop_headers and k.lower() != AUTH_HEADER.lower()
        }
        headers["Accept-Encoding"] = "identity"
        data_out = new_body if (new_body or method in ("POST", "PUT", "PATCH")) else None
        req = urllib.request.Request(url, data=data_out, headers=headers, method=method)
        try:
            opener = urllib.request.build_opener(_NoRedirectHandler())
            resp = opener.open(req, timeout=cfg.timeout)
        except urllib.error.HTTPError as err:
            resp = err  # ответ апстрима с кодом ошибки отдаём клиенту как есть
        except Exception as exc:  # noqa: BLE001 — логируем только тип ошибки
            metrics.inc("upstream_errors_total")
            log.error("upstream error method=%s: %s", method, type(exc).__name__)
            return self._json(502, {"error": "upstream unavailable"})

        # 9) ответ клиенту
        try:
            status = resp.getcode()
            rheaders = resp.headers
            if method == "HEAD":
                raw_length = rheaders.get("Content-Length")
                try:
                    head_length = int(raw_length) if raw_length is not None else None
                    if head_length is not None and head_length < 0:
                        head_length = None
                except ValueError:
                    head_length = None
                self._relay_head(status, rheaders, head_length)
                return

            # HTTP forbids message bodies on 204 and 304 responses. A 304
            # Content-Length, when present, describes the selected
            # representation rather than the empty response body.
            if status == 204:
                self._relay_head(status, rheaders, None)
                return
            if status == 304:
                raw_length = rheaders.get("Content-Length")
                try:
                    not_modified_length = int(raw_length) if raw_length is not None else None
                    if not_modified_length is not None and not_modified_length < 0:
                        not_modified_length = None
                except ValueError:
                    not_modified_length = None
                self._relay_head(status, rheaders, not_modified_length)
                return
            if status == 205:
                self._relay_head(status, rheaders, 0)
                return

            base = (rheaders.get("Content-Type", "") or "").split(";")[0].strip().lower()
            can_unmask = redactor.policy.unmask_responses and len(vault) > 0

            if base == "text/event-stream":
                self._relay_head(status, rheaders, None)
                reader = LimitedLineReader(resp, cfg.max_response)
                chunks = sse_unmask(reader, vault, cfg.max_response) if can_unmask else iter(reader.readline, b"")
                total = 0
                try:
                    for chunk in chunks:
                        total += len(chunk)
                        if total > cfg.max_response:
                            raise ResponseTooLarge()
                        self.wfile.write(chunk)
                        self.wfile.flush()
                except ResponseTooLarge:
                    metrics.inc("upstream_errors_total")
                    log.warning("upstream stream exceeded response limit")
                except OSError:
                    log.info("client disconnected during stream")
                return

            try:
                data = resp.read(cfg.max_response + 1)
            except (OSError, http.client.HTTPException) as exc:
                metrics.inc("upstream_errors_total")
                log.error("upstream response read failed: %s", type(exc).__name__)
                return self._json(502, {"error": "upstream response unavailable"})
            if len(data) > cfg.max_response:
                metrics.inc("upstream_errors_total")
                log.warning("upstream response exceeded configured limit")
                return self._json(502, {"error": "upstream response too large"})
            if can_unmask:
                if base.endswith("json"):
                    try:
                        obj = json.loads(data.decode("utf-8"))
                        restored = Redactor.restore_json(
                            obj, vault, max_output_bytes=cfg.max_response
                        )
                        data = json.dumps(
                            restored, ensure_ascii=False, separators=(",", ":")
                        ).encode("utf-8")
                        if len(data) > cfg.max_response:
                            raise ResponseTooLarge()
                    except ResponseTooLarge:
                        metrics.inc("upstream_errors_total")
                        log.warning("upstream response exceeded limit after unmasking")
                        return self._json(502, {"error": "upstream response too large after unmasking"})
                    except (ValueError, RecursionError):
                        # Preserve upstream bytes if parsing or recursive
                        # token restoration exceeds Python's nesting limit.
                        pass
                elif base.startswith("text/"):
                    try:
                        restored = vault.restore(
                            data.decode("utf-8"), max_output_bytes=cfg.max_response
                        )
                        data = restored.encode("utf-8")
                    except ResponseTooLarge:
                        metrics.inc("upstream_errors_total")
                        log.warning("upstream response exceeded limit after unmasking")
                        return self._json(502, {"error": "upstream response too large after unmasking"})
                    except UnicodeDecodeError:
                        pass
            self._relay_head(status, rheaders, len(data))
            self.wfile.write(data)
        finally:
            resp.close()


class ProxyServer(ThreadingHTTPServer):
    """HTTP-сервер прокси: хранит конфиг, Redactor и метрики."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, cfg: Config, redactor: Optional[Redactor] = None,
                 metrics: Optional[Metrics] = None) -> None:
        if not cfg.auth_token and not _is_loopback_host(server_address[0]):
            raise ValueError("PROXY_TOKEN is required when binding a non-loopback address")
        super().__init__(server_address, _Handler)
        self.cfg = cfg
        self.redactor = redactor or Redactor(Policy.from_file(cfg.policy_file))
        self.metrics = metrics or Metrics()
        self._request_slots = threading.BoundedSemaphore(cfg.max_concurrency)

    def process_request(self, request, client_address) -> None:
        if not self._request_slots.acquire(blocking=False):
            try:
                # A close with unread request bytes can become an RST on
                # Windows, hiding the 503 from the client. Half-close after
                # the response, then drain the peer's remaining bytes for a
                # short bounded interval before releasing the socket.
                deadline = time.monotonic() + 0.25
                request.settimeout(0.25)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                )
                request.shutdown(socket.SHUT_WR)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    request.settimeout(min(0.05, remaining))
                    try:
                        if not request.recv(4096):
                            break
                    except (OSError, TimeoutError):
                        break
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._request_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()

    def handle_error(self, request, client_address) -> None:
        # Не печатаем трейсбэк с возможными данными — только тип ошибки.
        exc_type = sys.exc_info()[0]
        log.error("handler error: %s", exc_type.__name__ if exc_type else "unknown")


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def serve(cfg: Config) -> None:
    """Запускает прокси и работает до Ctrl+C."""
    redactor = Redactor(Policy.from_file(cfg.policy_file))
    if not cfg.auth_token and not _is_loopback_host(cfg.host):
        raise ValueError("PROXY_TOKEN is required when listening on a non-loopback address")
    server = ProxyServer((cfg.host, cfg.port), cfg, redactor)
    log.info("listening on http://%s:%d", cfg.host, server.server_address[1])
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("stopping")
    finally:
        server.server_close()


# =====================================================================
# РАЗДЕЛ 4. CLI
# =====================================================================


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="redactproxy", description="Прокси-маскировщик PII и секретов для LLM API")
    parser.add_argument("--version", action="version", version="redactproxy " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="запустить прокси")
    p_serve.add_argument("--upstream", help="URL апстрима (env UPSTREAM_URL)")
    p_serve.add_argument("--host", help="адрес прослушивания (env LISTEN_HOST)")
    p_serve.add_argument("--port", type=int, help="порт (env LISTEN_PORT)")
    p_serve.add_argument("--policy", help="путь к policy.json (env POLICY_FILE)")
    p_serve.add_argument("--token", help="токен доступа к прокси (env PROXY_TOKEN)")

    p_scan = sub.add_parser("scan", help="замаскировать stdin; находки — в stderr")
    p_scan.add_argument("--policy", help="путь к policy.json")

    args = parser.parse_args(argv)
    level = getattr(logging, os.environ.get("LOG_LEVEL", "INFO").upper(), logging.INFO)
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    try:
        if args.command == "serve":
            env_cfg = Config.from_env()
            cfg = Config(
                upstream=args.upstream or env_cfg.upstream,
                host=args.host or env_cfg.host,
                port=args.port if args.port is not None else env_cfg.port,
                timeout=env_cfg.timeout,
                max_body=env_cfg.max_body,
                max_response=env_cfg.max_response,
                max_concurrency=env_cfg.max_concurrency,
                policy_file=args.policy or env_cfg.policy_file,
                auth_token=args.token if args.token is not None else env_cfg.auth_token,
            )
            serve(cfg)
            return 0

        redactor = Redactor(Policy.from_file(args.policy))
        vault = Vault()
        findings: List[Finding] = []
        try:
            out = redactor.redact_text(sys.stdin.read(), vault, findings)
        except BlockedError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        sys.stdout.write(out)
        sys.stdout.flush()
        print(json.dumps({"findings": sorted({f.kind for f in findings})}), file=sys.stderr)
        return 0
    except (OSError, ValueError, KeyError, TypeError, re.error) as exc:
        print("ошибка: %s" % type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
