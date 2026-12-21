# Known limits of secret detection

These cases are known and deliberate. Do not rely on `redactr` for them.

The keyword rules are the same as in the previous release. Extensions of them
caused too many false positives and were removed.

## Not detected

A value in this list is still redacted if another rule (e-mail, high entropy and
so on) matches it.

- A quoted key, as in JSON or YAML: `"password": "..."`. In the tool input and
  output that the proxy reads, the member name is used and the value is redacted.
- Keys that end in `_PASS`, such as `DB_PASS=...`.
- Database URLs with the schemes `postgresql`, `mongodb+srv`, `rediss`, `amqps`
  or `scheme+driver`, and passwords in URLs that are not `http` or `https`.
- Passwords in `.netrc` files, and passwords given to `curl -u` or `--user`.
- A password in prose ("the password is ...", "passcode is ..."). Only `password: ...` and `password=...` forms, with the keyword `passcode` too, are redacted.
- Student and registration numbers.
- A short or low-entropy session or cookie value.
- Of a password with spaces, only the first word is redacted, also when a member
  name in tool data marks it.
- A URL password that starts with a format slot or variable, or that is only `*`.
- A URL password that starts with digits then `/`, `?` or `#`, such as `https://deploy:7#Gx9kQ2@host.com`: the digits read as a port, so the first characters of the password leak.

## Not inspected

- A request signed with AWS Signature V4 (an `Authorization: AWS4-HMAC-SHA256`
  header or an `X-Amz-Signature` query parameter), such as a Bedrock call with
  AWS credentials. The signature covers the body, so a redaction would make AWS
  refuse the request. The body passes unchanged with `X-Redactr-Status: passthrough`;
  in strict mode the request is refused (HTTP 403).

## Redacted although it is not a secret

`redactr scan --redact` rewrites these, so review the diff afterwards.

- References and code, such as `password=${DB_PASSWORD}` or `os.getenv(...)`.
- Counts and types, such as `max_tokens: 128000` or `token_type=Bearer_token`.
- A shell working directory, such as `PWD=/home/a`.
- An empty assignment takes the next line: `DB_PASSWORD=` then `DB_HOST=db`.

## Redacted too much

- Unknown JSON members in a proxied request are scanned fully, so an id-shaped value in an unlisted member can be redacted (the safe direction). Add the member name to `idMembers` in `internal/proxy/body.go` to exempt it.
- A keyword match includes the key name, not only the value.
- A database connection-string match runs to the next white space.

## Proxy

- The proxy does not scan `encrypted_*`, `signature`, `*Signature`,
  `*_signature` and `reasoning_opaque` string members: a change makes the
  provider reject the request.
- Plain-HTTP requests to hosts that are not on the allowlist (for example a LAN
  gateway) have their JSON bodies redacted. Other bodies pass, also with
  `REDACTR_STRICT=1`. `redactr run` and `shell` do not add a `NO_PROXY` entry for
  loopback: a client sends `http://localhost:4000` to the proxy unless your own
  `NO_PROXY` names it.
- `redactr scan` prints a warning for each class of path it does not read: `vendor`
  folders (use `--include-vendor` to read them), `node_modules`, binary files (a NUL
  byte in the first 8000 bytes) and the `.git` folder, of which only config files and
  hooks are scanned, never objects. UTF-16 files with a byte order mark are decoded
  and scanned. `--redact` never rewrites a file in `.git`.
- `redactr run` and `shell` compare `NO_PROXY` entries with allow-listed host
  names only. An IP address or a CIDR range (`10.0.0.0/8`) is kept as it is and
  is not resolved: if a provider name resolves into such a range, traffic to it
  can go around the proxy. Use host names in `NO_PROXY` for these cases.
- In a fetchable URL member (`image_url`, `url`, `file_uri` and so on) only the
  password in `user:pass@host` is redacted. A secret in the query, such as
  `sig=`, `token=` or `access_token=`, is not: a change would break a signed
  (presigned or SAS) URL.
- A passphrase of capitalised words and a number joined by `-` or `_`, such as
  `Summer-Holiday-Paris-2024`, is redacted. A passphrase of lower-case words, or
  words with `.` or `/`, is not found by the entropy rule: it reads as code.
- The URL path, the URL query and the headers are scanned with the credential
  rules only (AWS and GCP keys, JWT, private keys, connection strings, URL
  passwords), because the broad rules would rewrite resource ids. Auth headers,
  `key`/`token`-style query parameters and every query that holds a signature
  (`sig=`, `X-Amz-Signature=` and so on) pass unchanged.
- A request body that cannot be read (binary data, an unknown `Content-Encoding`
  or charset, a body over 100 MB when decoded) passes unchanged with
  `X-Redactr-Status: passthrough`. A multipart part with `Content-Transfer-Encoding: base64` or `quoted-printable`
  is decoded, scanned and encoded again when it changes. A part that does not
  decode is reported as not inspected.
- Real media is never scanned: images, audio, video and documents (PNG, JPEG, GIF,
  BMP, TIFF, ICO, WebP, AVIF/HEIC, MP4/MOV, WebM/MKV, Ogg, MP3, FLAC, WAV, PDF,
  OLE2 and zip-based office files) in a JSON base64 value, a multipart part or a raw
  body. Text in their metadata is not redacted: a scan could corrupt the file. A
  payload that only starts with a media magic, with plain text after it, is
  scanned as text. A crafted file with a valid header and a hidden text secret in
  its metadata is not caught.
- Many HTTP clients (Go's `net/http` for one) never send `localhost` or loopback
  addresses to a proxy, also after `redactr allow localhost`.

## Detection service (`redactr serve`)

- The score of a finding is the same for every rule (1.0). A score per rule is not planned.
- The `Containerfile` base image is not pinned by digest.
- The service has no authentication.
- A request time budget is checked between rules and words. One regex pass over a very large text cannot be stopped in the middle; pathological ad-hoc patterns on a 20 MB text can hold a slot longer than 30 s. Run `redactr serve` on loopback or behind an authenticated gateway.

## Signed requests

A request that carries an AWS Signature V4 `Authorization` header (for example
Bedrock) cannot be redacted: the signature covers the path and the body. If
`redactr` changes either, AWS answers 403 `SignatureDoesNotMatch`.
