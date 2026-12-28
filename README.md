# RedactProxy

> **Run (loopback):** `UPSTREAM_URL=https://api.openai.com PROXY_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')" python redactproxy.py serve --host 127.0.0.1 --port 8080 --policy policy.example.json`
> **Benchmark:** `python bench_redactproxy.py` — local-only 1 KiB, 8 KiB, and 64 KiB text-redaction workloads; 3 warmups and 21 measured samples per case, with output-invariant checks and checksums.
> **Performance figures:** emitted for the current Python runtime and host. The microbenchmark measures the redaction hot path, not end-to-end proxy/network throughput.

> **Run (loopback):** `UPSTREAM_URL=https://api.openai.com PROXY_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')" python redactproxy.py serve --host 127.0.0.1 --port 8080 --policy policy.example.json`
> **Benchmark:** no benchmark harness or measured throughput/latency figures are documented in the current repository README. Do not treat invented or cross-machine figures as results; add a benchmark only with a defined payload mix, upstream stub, concurrency, warmup, repetitions, and correctness checks.

## Animated walkthrough

![RedactProxy request-flow walkthrough](docs/demo.gif)

<p align="center">
  <img src="docs/architecture.svg" alt="Traffic gateway" width="100%">
</p>
Privacy filtering for OpenAI-compatible and Anthropic API traffic.

RedactProxy is a Python HTTP gateway that inspects JSON and text request bodies, applies configurable policies to detected sensitive values, forwards sanitized requests to an upstream model API, and restores reversible tokens in supported response fields.

## Capabilities

- Detects 28 built-in classes of secrets and identifiers, including API credentials, private keys, payment identifiers, government identifiers, email addresses, phone numbers, and IP addresses.
- Applies one policy action per match: `mask`, `redact`, `block`, or `allow`.
- Supports OpenAI-compatible and Anthropic request paths, including supported Server-Sent Events response fields.
- Preserves JSON object keys and skips configured protocol metadata values.
- Exposes health, Prometheus metrics, and a policy dry-run endpoint.
- Bounds request and response sizes, including expansion caused by restoring masked values in JSON, text, and SSE responses, and bounds concurrent handlers.
- Uses the Python standard library at runtime; Python 3.10 or newer is required.

## Request flow

```text
Client -> authenticate -> inspect -> apply policy -> sanitize
                                             |
                                             v
                                        Upstream API
                                             |
Client <- restore supported tokens <- response / SSE
```

## Quick start

```bash
export UPSTREAM_URL=https://api.openai.com
export PROXY_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python redactproxy.py serve --host 127.0.0.1 --port 8080 --policy policy.example.json
```

Send traffic to the local proxy while retaining the provider's authorization header:

```bash
curl http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -H "X-Redact-Proxy-Token: $PROXY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Contact ivan@corp.ru"}]}'
```

For Anthropic, set `UPSTREAM_URL=https://api.anthropic.com`.

## Policy

Start with [policy.example.json](policy.example.json). Policies can configure actions by detector type, disable detectors, define exact-value allowlists, add regular-expression detectors, control response restoration, and opt into binary passthrough. Unknown top-level keys and unknown custom-detector fields are rejected so misspelled security settings cannot silently fall back to defaults; `_comment` is the only accepted annotation field.

Validate a policy before starting the proxy:

```bash
python tools.py list
python tools.py check policy.json
```

CLI options take precedence over environment variables.

| Setting | CLI option | Default |
|---|---|---|
| `UPSTREAM_URL` | `--upstream` | `https://api.openai.com` |
| `LISTEN_HOST` | `--host` | `127.0.0.1` |
| `LISTEN_PORT` | `--port` | `8080` |
| `UPSTREAM_TIMEOUT` | — | 120 seconds |
| `MAX_BODY_MB` | — | 10 |
| `MAX_RESPONSE_MB` | — | 50 |
| `MAX_CONCURRENCY` | — | 32; range 1–64 |
| `POLICY_FILE` | `--policy` | unset |
| `PROXY_TOKEN` | `--token` | required off loopback |
| `LOG_LEVEL` | — | `INFO` |

When listening on a non-loopback address, the proxy requires a token containing at least 32 non-whitespace characters. Upstream URLs must use HTTP(S) and cannot contain credentials, queries, or fragments.

## Local endpoints

| Endpoint | Purpose |
|---|---|
| `GET /_health` | Health response; unauthenticated |
| `GET /_metrics` | Prometheus counters |
| `POST /_redact` | Policy dry run for a JSON text value |

Other paths are forwarded upstream. Proxy-generated responses include 400, 401, 411, 413, 415, 422, 502, and 503 for the corresponding request, policy, upstream, and capacity conditions.

## Verification

```bash
python -m unittest -v test_redactproxy
docker build -t redactproxy .
```

## Security and protocol boundaries

- Only string values in JSON and `text/*` bodies are inspected. Binary bodies are rejected unless `passthrough_binary` is enabled.
- SSE restoration covers OpenAI `choices[].delta.content` and Anthropic `content_block_delta.delta.text`. Function-call arguments and other response fields are not restored.
- Detection uses regular expressions and checksums. It reduces exposure but cannot guarantee discovery of every sensitive value.
- Chunked request bodies are unsupported. Response compression is disabled with `Accept-Encoding: identity`.
- RedactProxy does not terminate TLS. Put it behind a TLS terminator or inside a trusted network.
- Sensitive values are excluded from logs, metrics, and exceptions; detector types and counters are recorded instead.

## Extension API

Pass additional detectors through `Redactor(extra_detectors=[...])`, or subclass `Redactor` and override `find()`.

## License

See [LICENSE](LICENSE).
