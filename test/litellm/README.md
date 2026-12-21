# LiteLLM end-to-end test

Checks that LiteLLM's Presidio guardrail works with `redactr serve`.

    podman build -t redactr-serve -f Containerfile .   # in the repository root
    ./run.sh redactr-serve

Needs podman, curl and python3 on the host. Exit code 0 means pass. The script
removes only the containers and the network that it created.

LiteLLM uses about 750 MB of memory. On a 2 GiB podman machine, stop other large
containers first. If not, the kernel can kill LiteLLM.

It checks:

1. The mock model never receives the e-mail address or the IBAN. It receives
   `<EMAIL_ADDRESS_n>` and `<IBAN_CODE_n>`.
2. The client response has the original values.
3. With redactr stopped, the request fails and nothing reaches the mock.
4. With a service that answers HTTP 500, the request fails and nothing reaches
   the mock. A second `mockllm.go` container takes the name and address of
   redactr for this check.

Files: `config.yaml` (LiteLLM), `mockllm.go` (mock provider, run with `go run`
in a container), `run.sh`.

No real AI provider or API key is used. LiteLLM needs a master key to start, so
`run.sh` makes a random one for each run. The network has normal outbound access,
but the only configured model is the mock.

`presidio_filter_scope: input` is required for restore. With LiteLLM's default,
`both`, the client gets `<EMAIL_ADDRESS>` instead of its value (tested with
v1.113.4). See `initialize_presidio` in
`litellm/proxy/guardrails/guardrail_initializers.py`.

To update LiteLLM, change the digest in `run.sh`. The pinned digest is
`ghcr.io/berriai/litellm:v1.113.4`. Its cosign signature was not checked.

## Supported entities

`redactr serve` finds only the types that `GET /supportedentities` lists (e-mail address, phone
number, credit card, IBAN, IP address, `US_SSN`, `NL_BSN`, keys, tokens and passwords; the full list
is in the main README). It does **not** detect `PERSON`, `LOCATION`, `ORGANIZATION`, `DATE_TIME`,
`NRP`, `US_ITIN` and other types that need an ML engine. A guardrail that asks for only these types
gets `[]`, not an error, and LiteLLM sends the text unmasked.
