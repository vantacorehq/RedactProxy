<p align="center">
  <img src="banner.svg" alt="RedactProxy — privacy boundary for model traffic" width="100%">
</p>

# RedactProxy

**A fail-closed privacy gateway for LLM API traffic.**

RedactProxy detects personally identifiable information and secrets in JSON and text requests, replaces selected values before forwarding them to an upstream model API, then restores reversible tokens in supported responses. It supports OpenAI-compatible and Anthropic endpoints, including Server-Sent Events.

Python 3.10+. Standard library only. No runtime dependencies.

## Data path

```text
Client
  │  JSON / text
  ▼
RedactProxy ── detect ── apply policy ── sanitize
  │                                      │
  │                                      ▼
  │                                  Model API
  │                                      │
  │                          JSON / text / SSE
  │                                      ▼
  └──────────── restore reversible tokens ──► Client
```

Each detector match receives one of four policy actions:

- **mask** — replace the value with a reversible token such as `[EMAIL_1]`.
- **redact** — replace it with `[REDACTED:TYPE]` without retaining the original value.
- **block** — reject the request with HTTP 422; nothing is sent upstream.
- **allow** — pass the value through unchanged.

Dictionary keys are preserved. Protocol metadata values in `model`, `role`, `type`, `object`, `stop_reason`, and `finish_reason` are skipped; other values, including `id`, are scanned. Overlapping matches are resolved by lower priority number, then by longer match.

## Run

```bash
export UPSTREAM_URL=https://api.openai.com
export PROXY_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python redactproxy.py serve --host 127.0.0.1 --port 8080 --policy policy.example.json
```

Send requests to the proxy and retain the provider's normal authorization header. Authenticate to the proxy separately:

```bash
curl http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -H "X-Redact-Proxy-Token: $PROXY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Contact ivan@corp.ru"}]}'
```

For Anthropic, set `UPSTREAM_URL=https://api.anthropic.com`.

## Built-in detection

The 28 built-in detector types cover credentials and secrets, payment identifiers, government identifiers, and contact/network identifiers. Secret-oriented types include private keys, AWS/GitHub/GitLab/npm/PyPI/Hugging Face/Google/Stripe credentials, Slack tokens, JWTs, bearer tokens, URL credentials, and generic secrets. Identifier types include credit cards (Luhn), IBAN (mod-97), INN, SNILS, Russian passports, SSNs, email, phone, IPv4, and IPv6.

List detector names and priorities:

```bash
python tools.py list
```

## Policy and configuration

Start from [policy.example.json](policy.example.json). A policy can configure per-type `actions`, disable detectors, define exact-value allowlists, add custom regular-expression detectors, control response unmasking, and opt into binary passthrough.

Validate a policy before deployment:

```bash
python tools.py check policy.json
```

CLI flags take precedence over environment variables.

| Setting | CLI flag | Default |
|---|---|---|
| `UPSTREAM_URL` | `--upstream` | `https://api.openai.com` |
| `LISTEN_HOST` | `--host` | `127.0.0.1` |
| `LISTEN_PORT` | `--port` | `8080` |
| `UPSTREAM_TIMEOUT` | — | `120` seconds |
| `MAX_BODY_MB` | — | `10` |
| `MAX_RESPONSE_MB` | — | `50` |
| `MAX_CONCURRENCY` | — | `32` (range 1–64) |
| `POLICY_FILE` | `--policy` | unset |
| `PROXY_TOKEN` | `--token` | required off loopback |
| `LOG_LEVEL` | — | `INFO` |

The proxy requires a token of at least 32 non-whitespace characters when listening on a non-loopback address. Upstream URLs must use HTTP(S) and cannot contain credentials, queries, or fragments. Request and response sizes and concurrent handlers are bounded; overload is rejected with 503.

## Local endpoints

- `GET /_health` — unauthenticated health response.
- `GET /_metrics` — Prometheus counters, including request and finding totals by type.
- `POST /_redact` — policy dry run for a JSON text value.

Other paths are forwarded upstream. Proxy-generated status codes include 400 (invalid body), 401 (invalid proxy token), 411 (chunked request), 413 (body limit), 415 (unsupported body type), 422 (policy block), and 502 (upstream unavailable).

## Extending

Pass additional detectors through `Redactor(extra_detectors=[...])`, or subclass `Redactor` and override `find()`. The test suite includes a `NameRedactor` example.

A stdin-to-stdout scan is also available:

```bash
echo "write to ivan@corp.ru" | python redactproxy.py scan --policy policy.example.json
```

## Verification

```bash
python -m unittest -v test_redactproxy
docker build -t redactproxy .
docker run --rm -p 8080:8080 \
  -e PROXY_TOKEN="$PROXY_TOKEN" \
  -e UPSTREAM_URL=https://api.openai.com redactproxy
```

## Security model and boundaries

- Only string values in JSON and `text/*` bodies are inspected. Binary bodies are rejected unless `passthrough_binary` is enabled.
- SSE restoration covers OpenAI `choices[].delta.content` and Anthropic `content_block_delta.delta.text`; function-call arguments and other response fields are not restored.
- Detection uses regular expressions and checksums. It reduces exposure but cannot guarantee discovery of every sensitive value.
- Chunked request bodies are unsupported. Response compression is disabled with `Accept-Encoding: identity`.
- RedactProxy does not terminate TLS. Place it behind a TLS terminator or inside a trusted network.
- PII and secret values are excluded from logs, metrics, and exceptions; only detector types and counters are recorded.

See [LICENSE](LICENSE) for licensing.
