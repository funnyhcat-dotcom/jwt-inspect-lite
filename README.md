# jwt-inspect-lite

Decode JWTs locally and inspect claims, expiry, and common safety warnings.

This tiny zero-dependency CLI is useful when debugging auth flows, API requests, cookies, or support tickets. It does **not** verify signatures or attempt to bypass authentication; it only decodes and explains token contents on your machine.

## Quick start

```bash
npx jwt-inspect-lite "eyJhbGciOi..."
```

```bash
# from file
npx jwt-inspect-lite --file token.txt

# payload only
pbpaste | npx jwt-inspect-lite --format claims

# markdown report
npx jwt-inspect-lite --file token.txt --format markdown > JWT_REPORT.md
```

## Checks

- Decodes header and payload
- Shows algorithm, type, and signature presence
- Explains `exp`, `nbf`, and `iat`
- Warns on expired tokens
- Warns on `alg=none`
- Warns on missing `exp`, missing signature, future `nbf`, future `iat`, and very long lifetimes
- Notes missing `iss` and `aud`

## Output formats

- `text`
- `json`
- `markdown`
- `claims`

## License

MIT
