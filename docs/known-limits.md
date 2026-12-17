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
- A password in prose ("the password is ...").
- Student and registration numbers.
- A short or low-entropy session or cookie value.
- Of a password with spaces, only the first word is redacted, also when a member
  name in tool data marks it.
- A URL password that starts with a format slot or variable, or that is only `*`.

## Redacted although it is not a secret

`redactr scan --redact` rewrites these, so review the diff afterwards.

- References and code, such as `password=${DB_PASSWORD}` or `os.getenv(...)`.
- Counts and types, such as `max_tokens: 128000` or `token_type=Bearer_token`.
- A shell working directory, such as `PWD=/home/a`.
- An empty assignment takes the next line: `DB_PASSWORD=` then `DB_HOST=db`.

## Redacted too much

- A keyword match includes the key name, not only the value.
- A database connection-string match runs to the next white space.

## Proxy

- The proxy does not scan `encrypted_*`, `signature`, `*Signature`,
  `*_signature` and `reasoning_opaque` string members: a change makes the
  provider reject the request.
- Many HTTP clients (Go's `net/http` for one) never send `localhost` or loopback
  addresses to a proxy, also after `redactr allow localhost`.
