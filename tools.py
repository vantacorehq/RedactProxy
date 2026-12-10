#!/usr/bin/env python3
"""Служебные утилиты RedactProxy (только стандартная библиотека).

Команды:
  python tools.py list              — таблица детекторов (имя, приоритет, действие)
  python tools.py check policy.json — полная проверка политики тем же валидатором, что использует прокси
  python tools.py bench [-n 2000]   — замер скорости маскирования
"""
import argparse
import json
import re
import sys
import time
from pathlib import Path

from redactproxy import DEFAULT_DETECTORS, Policy, Redactor, Vault


MAX_CUSTOM_DETECTORS = 32
MAX_BENCH_ITERATIONS = 10_000_000


def check_policy(path) -> list:
    """Возвращает ошибки политики; проверяет её тем же кодом, что и runtime."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        return ["не удалось прочитать файл: %s" % (exc.strerror or "ошибка ввода-вывода")]
    except (UnicodeError, ValueError):
        return ["файл не является корректным UTF-8 JSON"]
    if not isinstance(data, dict):
        return ["корень политики должен быть объектом"]

    custom = data.get("custom", [])
    if not isinstance(custom, list):
        return ["custom: ожидается список"]
    if len(custom) > MAX_CUSTOM_DETECTORS:
        return ["custom: допускается не более %d детекторов" % MAX_CUSTOM_DETECTORS]

    try:
        policy = Policy.from_file(path)
    except (ValueError, TypeError, re.error) as exc:
        return ["политика отклонена: %s" % str(exc)]

    known = {det.name for det in DEFAULT_DETECTORS}
    custom_names = set()
    errors = []
    for index, spec in enumerate(custom):
        name = spec.get("name")
        if not isinstance(name, str):
            continue  # Redactor below reports the malformed custom detector.
        name = name.upper()
        if name in known or name in custom_names:
            errors.append("custom[%d]: повторяющееся имя детектора %s" % (index, name))
        custom_names.add(name)

    known.update(custom_names)
    for kind in data.get("actions", {}):
        if not isinstance(kind, str) or not kind:
            errors.append("actions: имена типов должны быть непустыми строками")
            continue
        if kind.upper() not in known:
            errors.append("actions: неизвестный тип %s" % kind)
    for kind in data.get("disabled", []):
        if kind.upper() not in known:
            errors.append("disabled: неизвестный тип %s" % kind)
    if errors:
        return errors

    try:
        Redactor(policy)
    except (ValueError, TypeError, re.error) as exc:
        return ["политика отклонена: %s" % str(exc)]
    return []


def cmd_list(_args) -> int:
    print("%-16s %-9s %s" % ("ТИП", "ПРИОРИТЕТ", "ДЕЙСТВИЕ"))
    for det in sorted(DEFAULT_DETECTORS, key=lambda d: (d.priority, d.name)):
        print("%-16s %-9d %s" % (det.name, det.priority, det.default_action))
    return 0


def cmd_check(args) -> int:
    errors = check_policy(args.policy)
    if errors:
        for err in errors:
            print("ОШИБКА:", err, file=sys.stderr)
        return 1
    print("Политика корректна.")
    return 0


def cmd_bench(args) -> int:
    if not 1 <= args.n <= MAX_BENCH_ITERATIONS:
        print("ОШИБКА: число итераций должно быть в диапазоне 1..%d" % MAX_BENCH_ITERATIONS,
              file=sys.stderr)
        return 2
    sample = ("Клиент ivan@corp.ru, тел. +7 (495) 123-45-67, карта 4111 1111 1111 1111, "
              "ключ AKIAIOSFODNN7EXAMPLE, хост 10.20.30.40. Обычный текст без данных. " * 3)
    redactor = Redactor()
    start = time.perf_counter()
    for _ in range(args.n):
        redactor.redact_text(sample, Vault(), [])
    elapsed = max(time.perf_counter() - start, 1e-9)
    kb = len(sample.encode("utf-8")) * args.n / 1024
    print("итераций: %d, время: %.2f с, скорость: %.0f КБ/с, %.0f запросов/с"
          % (args.n, elapsed, kb / elapsed, args.n / elapsed))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="tools.py", description="Утилиты RedactProxy")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="показать встроенные детекторы").set_defaults(func=cmd_list)
    p_check = sub.add_parser("check", help="проверить policy.json")
    p_check.add_argument("policy")
    p_check.set_defaults(func=cmd_check)
    p_bench = sub.add_parser("bench", help="замер скорости")
    p_bench.add_argument("-n", type=int, default=2000, help="число итераций (1..10000000)")
    p_bench.set_defaults(func=cmd_bench)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
