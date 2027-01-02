# vless-ws

Pure-C VLESS over WebSocket server for tiny VPS (Alpine/Debian), single process poll event loop.
Optional VLESS Encryption (ML-KEM-768 + X25519, native, 1-RTT, hand-written crypto, no dependencies).

## Versions
| Version | Notes |
|---|---|
| v1 | fork-per-connection prototype, plaintext |
| v2 | nonblocking relay, backpressure |
| v2.1 | config-file mode (secrets out of argv) |
| v3 | single-process poll |
| v3.1 | strict WS validation, bidirectional starvation fix |
| v3.2 | v3.1 + half-close tail-loss fix (plaintext) |
| v3.3 | v3.2 + ?ed= early data (query strip + Sec-WebSocket-Protocol) |
| v4 | VLESS Encryption (has stack overflow, do not use) |
| v4.1 | overflow + boundary fixes |
| v4.2 | v4.1 + ed early data (recommended) |
| v5 | DNS thread, private-target blocking, GHASH table (reference) |

## Build
cc -O2 -o vless-ws src/vless-ws.c   # v5 also needs -pthread

## Run
./vless-ws genkey
./vless-ws -c /etc/vless-ws-c.conf
