#!/usr/bin/env bash
# End-to-end test: client -> LiteLLM (Presidio guardrail) -> mock model,
# with LiteLLM calling `redactr serve` in a second container.
#
# Usage: run.sh <redactr-image>
# The image must start the service on 0.0.0.0:5002 with no arguments.
set -euo pipefail

# LiteLLM v1.113.4 and golang:1.26-alpine, pinned by multi-arch index digest.
LITELLM_IMAGE=ghcr.io/berriai/litellm@sha256:81d3e9bd0f7f2009b8da0fcf2c047f8b83b1dabbd040e62db613cb43ea597bed
GO_IMAGE=docker.io/library/golang@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd

EMAIL='a@b.co'
IBAN='NL91ABNA0417164300'
# The non-ASCII prefix catches byte offsets used as code point offsets.
PROMPT="Zoë 🎉 mail $EMAIL and pay $IBAN today"

[ $# -eq 1 ] || { echo "usage: $0 <redactr-image>" >&2; exit 2; }
REDACTR_IMAGE=$1
for tool in podman curl python3; do
	command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 2; }
done
podman image exists "$REDACTR_IMAGE" || { echo "no local image: $REDACTR_IMAGE" >&2; exit 2; }

DIR=$(cd "$(dirname "$0")" && pwd)
RUN="redactr-e2e-$$-$RANDOM"
TMP=$(mktemp -d)
NET='' MOCK='' REDACTR='' LITELLM='' BROKEN=''

cleanup() {
	status=$?
	trap - EXIT
	if [ "$status" -ne 0 ]; then
		for c in $MOCK $REDACTR $LITELLM $BROKEN; do
			echo "--- logs: $(podman inspect -f '{{.Name}}' "$c")" >&2
			podman logs --tail 40 "$c" >&2 2>&1 || true
		done
	fi
	# Only the IDs that this run created.
	for c in $MOCK $REDACTR $LITELLM $BROKEN; do podman rm -f -t 2 "$c" >/dev/null || true; done
	[ -z "$NET" ] || podman network rm "$NET" >/dev/null || true
	rm -rf "$TMP"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok: $*"; }

url() { # container port
	echo "http://$(podman port "$1" "$2/tcp" | head -n1)"
}

wait_for() { # container url seconds
	local end=$((SECONDS + $3))
	until curl -fsS --max-time 3 "$2" >/dev/null 2>&1; do
		[ "$(podman inspect -f '{{.State.Running}}' "$1")" = true ] || fail "container exited before ready: $(podman inspect -f '{{.Name}}' "$1")"
		[ "$SECONDS" -lt "$end" ] || fail "timeout waiting for $2"
		sleep 1
	done
}

# LiteLLM refuses to start without a master key. This one is random, local and
# only lives as long as this run.
export LITELLM_MASTER_KEY
LITELLM_MASTER_KEY=sk-$(python3 -I -c 'import secrets; print(secrets.token_hex(32))')

podman network create "$RUN" >/dev/null
NET=$RUN

MOCK=$(podman create --name "$RUN-mock" --network "$NET" --network-alias mockllm \
	-p 127.0.0.1::8080 -v "$DIR/mockllm.go:/src/mockllm.go:ro" \
	-e GOTOOLCHAIN=local -e GOTELEMETRY=off \
	"$GO_IMAGE" go run /src/mockllm.go)
REDACTR=$(podman create --pull=never --name "$RUN-redactr" --network "$NET" --network-alias redactr \
	-p 127.0.0.1::5002 "$REDACTR_IMAGE")
LITELLM=$(podman create --name "$RUN-litellm" --network "$NET" \
	-p 127.0.0.1::4000 -v "$DIR/config.yaml:/app/config.yaml:ro" \
	-e PRESIDIO_ANALYZER_API_BASE=http://redactr:5002 \
	-e PRESIDIO_ANONYMIZER_API_BASE=http://redactr:5002 \
	-e LITELLM_LOCAL_MODEL_COST_MAP=True -e LITELLM_MASTER_KEY \
	"$LITELLM_IMAGE" --config /app/config.yaml --port 4000)

podman start "$MOCK" "$REDACTR" "$LITELLM" >/dev/null
MOCK_URL=$(url "$MOCK" 8080)
REDACTR_URL=$(url "$REDACTR" 5002)
LITELLM_URL=$(url "$LITELLM" 4000)
wait_for "$MOCK" "$MOCK_URL/health" 120
wait_for "$REDACTR" "$REDACTR_URL/health" 30
wait_for "$LITELLM" "$LITELLM_URL/health/readiness" 180
# Kept for check 3. A stopped container has no address.
REDACTR_IP=$(podman inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$REDACTR")
pass "mock, redactr and LiteLLM are ready"

python3 -I -c 'import json,sys; print(json.dumps({"model":"mock","messages":[{"role":"user","content":sys.argv[1]}]}))' \
	"$PROMPT" >"$TMP/request.json"

# A connection to a stopped service can hang until LiteLLM's own timeout, which
# is longer than one minute.
chat() { # writes $TMP/response.json, prints the HTTP status
	curl -sS --max-time 400 -o "$TMP/response.json" -w '%{http_code}' \
		-H 'Content-Type: application/json' \
		-H "Authorization: Bearer $LITELLM_MASTER_KEY" --data-binary "@$TMP/request.json" \
		"$LITELLM_URL/v1/chat/completions"
}

mock_requests() { curl -fsS --max-time 10 "$MOCK_URL/requests" >"$TMP/mock.json"; }

# 1. The mock gets placeholders, the client gets the original values.
code=$(chat) || fail "request to LiteLLM did not complete"
[ "$code" = 200 ] || fail "HTTP $code: $(cat "$TMP/response.json")"
mock_requests
python3 -I - "$TMP/mock.json" "$TMP/response.json" "$PROMPT" "$EMAIL" "$IBAN" <<'PY' || fail "masking or restore is wrong"
import json, re, sys

mock_file, response_file, prompt, email, iban = sys.argv[1:]
bodies = json.load(open(mock_file, encoding="utf-8"))
if len(bodies) != 1:
    sys.exit(f"mock got {len(bodies)} requests, want 1")
for value in (email, iban, iban[-10:]):
    if value in bodies[0]:
        sys.exit(f"mock received {value!r}: {bodies[0]}")
sent = json.loads(bodies[0])["messages"][-1]["content"]
want = r"Zoë 🎉 mail <EMAIL_ADDRESS_\d+> and pay <IBAN_CODE_\d+> today"
if not re.fullmatch(want, sent):
    sys.exit(f"mock content {sent!r} does not match {want!r}")
got = json.load(open(response_file, encoding="utf-8"))["choices"][0]["message"]["content"]
if got != prompt:
    sys.exit(f"client got {got!r}, want {prompt!r}")
PY
pass "mock never received the values; client response has them restored"

# 2. Without redactr the request fails and nothing reaches the mock.
podman stop -t 5 "$REDACTR" >/dev/null
code=$(chat) || fail "request to LiteLLM did not complete"
[ "$code" -ge 400 ] || fail "request succeeded with redactr stopped (HTTP $code)"
grep -qi presidio "$TMP/response.json" || fail "HTTP $code is not a guardrail error: $(cat "$TMP/response.json")"
mock_requests
python3 -I -c 'import json,sys; n=len(json.load(open(sys.argv[1]))); sys.exit(0 if n==1 else f"mock got {n-1} request(s) with redactr stopped")' \
	"$TMP/mock.json" || fail "text was sent without masking"
pass "redactr stopped: HTTP $code, nothing sent to the mock"

# 3. A service that answers HTTP 500 also stops the request. A stand-in takes
# over the name and the address of "redactr", because the real service cannot be
# made to fail. LiteLLM can keep the old address, so it must stay the same.
podman rm "$REDACTR" >/dev/null
REDACTR=''
BROKEN=$(podman create --name "$RUN-broken" --network "$NET:ip=$REDACTR_IP,alias=redactr" \
	-p 127.0.0.1::5002 -v "$DIR/mockllm.go:/src/mockllm.go:ro" \
	-e MOCK_STATUS=500 -e PORT=5002 -e GOTOOLCHAIN=local -e GOTELEMETRY=off \
	"$GO_IMAGE" go run /src/mockllm.go)
podman start "$BROKEN" >/dev/null
BROKEN_URL=$(url "$BROKEN" 5002)
wait_for "$BROKEN" "$BROKEN_URL/health" 120

code=$(chat) || fail "request to LiteLLM did not complete"
[ "$code" -ge 400 ] || fail "request succeeded with a failing service (HTTP $code)"
curl -fsS --max-time 10 "$BROKEN_URL/requests" |
	python3 -I -c 'import json,sys; sys.exit(0 if json.load(sys.stdin) else "no request")' ||
	fail "LiteLLM never called the failing service"
mock_requests
python3 -I -c 'import json,sys; n=len(json.load(open(sys.argv[1]))); sys.exit(0 if n==1 else f"mock got {n-1} request(s) with a failing service")' \
	"$TMP/mock.json" || fail "text was sent without masking"
pass "service returned 500: HTTP $code, nothing sent to the mock"

echo PASS
