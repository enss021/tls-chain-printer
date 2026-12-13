# tls-chain-printer

A small Go CLI that opens a TLS connection, reads the peer certificate chain, and prints one row per link with expiry information. It is meant for quick debugging of certificate order, issuer names, and leaf lifetime.

## What it does

- Connects to `host:port` (port 443 by default) with a short dial timeout.
- Reads the certificates the server sends during the handshake.
- Shows index, days left, CA flag, not-after timestamp, and subject for every link.
- Adds the leaf issuer and SHA-256 fingerprint under the table.
- Supports `-json` for a stable object with `target`, `fetched_at`, `chain_length`, and `links`.

## Usage

```sh
go install github.com/enss021/tls-chain-printer@latest
chain example.org:443
```

```text
target: example.org:443
fetched: 2025-01-01T00:00:00Z

#  DAYS  CA   NOT AFTER                  SUBJECT
1  62    no   2025-03-04T00:00:00Z      CN=example.org
2  300   yes  2025-10-28T00:00:00Z      CN=Intermediate CA
...
```

For machine-readable output:

```sh
chain -json example.org:443
```

## Notes and limits

- The handshake skips trust verification on purpose so expired or incomplete chains can still be inspected.
- Only the certificates sent by the server are printed; the local trust store is not walked.
- Timeout defaults to 10s and can be changed with `-timeout`.
- A URL with a scheme is rejected; pass `host:port` instead.
- Exit code is 1 for fetch or output errors and 2 for bad arguments.

## Tests

```sh
go test ./...
```
