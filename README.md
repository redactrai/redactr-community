<p align="center"><img src="assets/logo.svg" width="88" alt="redactr-community logo" /></p>

# redactr-community

[![CI](https://github.com/redactrai/redactr-community/actions/workflows/ci.yml/badge.svg)](https://github.com/redactrai/redactr-community/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![License](https://img.shields.io/badge/License-AGPL%20v3-A42E2B?logo=gnu&logoColor=white)
![Tests](https://img.shields.io/badge/tests-passing-brightgreen?logo=go&logoColor=white)
![Telemetry](https://img.shields.io/badge/telemetry-opt--in%20%C2%B7%20anonymous-46E5A0?logoColor=white)
![PRs welcome](https://img.shields.io/badge/PRs-welcome-ff69b4)

Free, source-available (AGPL-3.0) **regex-only** redaction proxy. Runs locally and strips
secrets/PII (API keys, emails, SSNs, connection strings, …) out of your AI tools' HTTPS
requests before they leave your machine.

Part of [Redactr](https://redactrai.com). The community edition is regex-only; the full
product adds statistical + ML detection, agent sandboxing, and a team control plane.

## Quick start

Install with Homebrew (macOS):
```bash
brew install redactrai/tap/redactr
```

Run any AI tool through it. This **starts the proxy if it isn't already running**, then launches the
tool in a shell that already has the redaction proxy attached:
```bash
redactr run claude        # also: codex, copilot, or any command
```
On first run it prints a one-time `sudo` line to trust the local CA. After that, secrets/PII in the
tool's outbound HTTPS requests are redacted before they ever leave your machine.

Other commands:
- `redactr shell` — open an interactive shell with the proxy attached
- `redactr start` — run the proxy in the foreground
- `redactr ca` — print CA-trust instructions
- `redactr enable` — trust the CA, start the daemon, and set the system proxy
- `redactr disable` — revert the system proxy and stop the daemon
- `redactr status` — show daemon, CA trust, and system proxy state
- `redactr doctor` — run status checks plus a live interception probe
- `redactr allow <host>` — add a host to the MITM allowlist
- `redactr telemetry on|off|status`
- `redactr serve [--listen host:port]` — run the detection service (see below)

On **Windows or Linux** (or to install manually on macOS), grab a binary for your OS and chip from the **[Releases page](https://github.com/redactrai/redactr-community/releases)** — `.zip` for Windows (x64), `.tar.gz` for Linux (x64/arm64) and macOS. Each release ships SHA-256 checksums.

Set `REDACTR_STRICT=1` where the proxy starts to refuse (HTTP 403) requests to allow-listed hosts that it cannot inspect (unknown encoding, WebSocket, a body it cannot read) instead of passing them through. Plain-HTTP requests to other hosts have their JSON bodies redacted; the proxy refuses them (HTTP 403) only when it cannot read the body, as for every host. With `REDACTR_STRICT=1` set, `run`, `shell` and `enable` do not use a running proxy that is not strict.

Requests to AWS hosts (amazonaws.com) signed with AWS Signature V4 (Bedrock) pass unredacted with `X-Redactr-Status: passthrough`, because a redaction would break the signature. Strict mode refuses them. See [docs/known-limits.md](docs/known-limits.md).

## Corporate root CAs
redactr verifies the certificate of each upstream server and `https://` proxy. If your network
uses its own root CA, set one of these variables to its PEM file before the proxy starts:
- `NODE_EXTRA_CA_CERTS`: adds the certificates to the system roots.
- `SSL_CERT_FILE`: adds the certificates to the system roots on macOS and Windows. On Linux, it
  replaces the default system bundle file. redactr still reads the system certificate directories
  (or `SSL_CERT_DIR`, if set), so the file need not hold every root.

A certificate failure returns `502 Bad Gateway` with the cause. A proxy that already runs keeps
the variables it started with, so restart it after a change. redactr ignores its own CA in these
variables. Other upstream errors (a non-certificate error or a failed TLS handshake) still drop
the connection without a 502.

## Detection service (Presidio-compatible)

`redactr serve` answers Presidio's `POST /analyze`, `POST /anonymize` and `GET /health` on
`127.0.0.1:5002`. Detection uses the same rules as the proxy. Request text is not logged.

The service has **no authentication**. Keep it on loopback or on a private network.

Run it in a container (use `docker` or `podman`):
```bash
podman build -t redactr-serve -f Containerfile .
podman run -d --rm -p 127.0.0.1:5002:5002 redactr-serve
```
Always publish the port on `127.0.0.1`, as shown.

To use it with [LiteLLM's Presidio guardrail](https://docs.litellm.ai/docs/proxy/guardrails/pii_masking_v2),
set both variables where LiteLLM runs:
```bash
export PRESIDIO_ANALYZER_API_BASE=http://127.0.0.1:5002
export PRESIDIO_ANONYMIZER_API_BASE=http://127.0.0.1:5002
```
If LiteLLM runs in a container, use the address of the service on the container network, not `127.0.0.1`.

**Required:** set `output_parse_pii: true` or `pii_entities_config` in the guardrail. Without one of
these, LiteLLM sends the text **unmasked** to the model when the service returns an error or is down.

With `output_parse_pii: true`, also set `presidio_filter_scope: input`. LiteLLM's default, `both`,
masks the response again, so you get placeholders instead of your own values. A tested configuration
is in [`test/litellm/`](test/litellm/).

### Supported entities

`GET /supportedentities` lists the types that the detector finds:
`AWS_ACCESS_KEY`, `AWS_SECRET_KEY`, `CC_EXPIRY`, `CONNECTION_STRING`, `CREDIT_CARD`,
`ENV_SECRET`, `GCP_API_KEY`, `GENERIC_SECRET`, `HIGH_ENTROPY`, `IBAN_CODE`, `IMEI`,
`INSURANCE_ID`, `IP_ADDRESS`, `JWT`, `MAC_ADDRESS`, `NL_BSN`, `PHONE_NUMBER`,
`PRIVATE_KEY`, `EMAIL_ADDRESS`, `URL_CREDENTIAL`, `US_BANK_NUMBER`, `US_DRIVER_LICENSE`,
`US_PASSPORT` and `US_SSN`.

**Not detected:** `PERSON`, `LOCATION`, `ORGANIZATION`, `DATE_TIME`, `NRP`, `US_ITIN` and the other
Presidio types that need an ML engine. This build has no such engine. A request for one of these
types in `entities` returns `[]`, **not** an error. Do not rely on the service for them.

`/analyze` accepts `ad_hoc_recognizers`. As in Presidio, their regular expressions ignore case, and
`\w`, `\d`, `\s` and `\b` are Unicode aware. They run on [Go's engine](https://pkg.go.dev/regexp/syntax):
no look-around, back-references or `[[:alpha:]]` classes. The service rejects an unsupported
expression with HTTP 400 and the name of the recognizer.

Limits for one request: 20 MB body, 100 recognizers, 100 patterns, 1000 `deny_list` words,
2000 bytes for one expression or word, and 100,000 matches. `/anonymize` also fails with HTTP 413 when
the output text is over 20 MB. Over a limit the service returns an error, never a partial result.
See the **Required** setting above.

At most as many `/analyze` and `/anonymize` requests as `GOMAXPROCS` run at the same time. Others
wait up to 30 s for a slot, then get HTTP 503. One analysis may take 30 s, then it gets HTTP 503.

## Privacy
Your code, traffic, and redacted values **never** leave your machine. The only thing that
can leave is **opt-in, anonymous** telemetry (off by default): a random session id, app
version, and OS — never content or your IP.

## Telemetry (opt-in, anonymous)
Off by default. Enable with `redactr telemetry on`. When on, it sends a heartbeat
every ~10 min containing only: a random session id (rotated daily), the app version, and your
OS. The collector derives country/city from Cloudflare's edge and **discards your IP**. It
never sees your code, traffic, or redacted values. Source: `telemetry/worker/`.

## Build
    make build && make test
