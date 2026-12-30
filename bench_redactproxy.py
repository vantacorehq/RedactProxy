"""Deterministic microbenchmark for RedactProxy's text redaction hot path.

Run with: python bench_redactproxy.py
The benchmark is local-only: it does not start a proxy or contact an upstream API.
"""
import hashlib
import platform
import statistics
import sys
import time

from redactproxy import Redactor, Vault


WARMUPS = 3
SAMPLES = 101
CASES = (
    ("small", 1024, 500),
    ("medium", 8192, 100),
    ("large", 65536, 20),
)
SEED = (
    "contact alice@example.com; callback +1-415-555-0199; "
    "credential AKIAIOSFODNN7EXAMPLE; ordinary model traffic. "
)


def make_payload(size: int) -> str:
    repeats = (size + len(SEED) - 1) // len(SEED)
    return (SEED * repeats)[:size]


def run_sample(redactor: Redactor, payload: str, iterations: int) -> tuple[float, str]:
    digest = hashlib.sha256()
    started = time.perf_counter()
    for _ in range(iterations):
        output = redactor.redact_text(payload, Vault())
        if "alice@example.com" in output or "AKIAIOSFODNN7EXAMPLE" in output:
            raise RuntimeError("redaction invariant failed")
        digest.update(output.encode("utf-8"))
    return time.perf_counter() - started, digest.hexdigest()


def main() -> int:
    redactor = Redactor()
    print("benchmark=redactproxy-text-redaction")
    print(f"python={sys.version.split()[0]}")
    print(f"implementation={platform.python_implementation()}")
    print(f"architecture={platform.machine()}")
    print(f"operating_system={platform.platform()}")
    print(f"warmups={WARMUPS}")
    print(f"samples={SAMPLES}")

    for name, size, iterations in CASES:
        payload = make_payload(size)
        expected_digest = None
        for _ in range(WARMUPS):
            _, digest = run_sample(redactor, payload, iterations)
            if expected_digest is None:
                expected_digest = digest
            elif digest != expected_digest:
                raise RuntimeError("warmup output checksum changed")

        durations = []
        for _ in range(SAMPLES):
            elapsed, digest = run_sample(redactor, payload, iterations)
            if digest != expected_digest:
                raise RuntimeError("sample output checksum changed")
            durations.append(elapsed)

        durations.sort()
        median = statistics.median(durations)
        p95 = durations[int((len(durations) - 1) * 0.95)]
        p99 = durations[int((len(durations) - 1) * 0.99)]
        total_bytes = size * iterations
        print(f"case={name}")
        print(f"payload_bytes={size}")
        print(f"iterations_per_sample={iterations}")
        print(f"latency_p50_ms={median * 1000:.3f}")
        print(f"latency_p95_ms={p95 * 1000:.3f}")
        print(f"latency_p99_ms={p99 * 1000:.3f}")
        print(f"requests_per_second_p50={iterations / median:.2f}")
        print(f"requests_per_second_p99={iterations / p99:.2f}")
        print(f"input_bytes_per_second_p50={total_bytes / median:.2f}")
        print(f"output_checksum={expected_digest}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
