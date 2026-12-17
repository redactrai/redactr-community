# Known limits of secret detection

These cases are known and deliberate. Do not rely on `redactr` for them.

## Not detected

- Passwords in `.netrc` files (`machine ... password ...`, `default ... password ...`).
- Passwords given to `curl -u` or `curl --user`.
- Of a multi-word quoted password, only the first word is redacted.
- A quoted password with a quote character among its first characters
  (`"it's-..."`) can be missed.
- A password with `/` in a URL that is not `http`, `https` or a database URL.
- A session value on the line after its key.
- A password on the line after its key when other text follows it on that line,
  or when the key is a quoted `pwd` or `*_pass` name.
- A spoken password ("the password is ...") made of letters and hyphens only.
- A URL password that starts with a format slot or variable and a `/`, `?` or `#`.

## Redacted although it is not a secret

`redactr scan --redact` rewrites these, so review the diff afterwards.

- Code such as `password = os.getenv(...)`.
- A closing quote with no space after the comma, such as
  `ask("Password:",default="x")`.
- A database URL with no password, or with a placeholder word (`changeme`) as
  the password. The whole URL is redacted.

## Redacted too much

- A database connection-string match can swallow a trailing quote or
  parenthesis.
