# OwnAuth backup service (Foundry side)

A tiny stateless-ish service that holds ONE encrypted vault blob per
paired phone. It runs on your own machine, bound to your tailnet or
loopback only — never a public port. It cannot decrypt anything: the
blob it stores is the same ciphertext your phone already keeps.

## Run

```sh
# first time (creates ./data)
OWNAUTH_DATA_DIR=/opt/ownauth/data OWNAUTH_PORT=8940 bun server/server.js serve
# or with Node: node server/server.js serve

# when you want to pair a phone — prints a code, valid 10 minutes, single use
OWNAUTH_DATA_DIR=/opt/ownauth/data bun server/server.js pair
```

Environment variables:

| Variable | Meaning | Default |
|---|---|---|
| `OWNAUTH_DATA_DIR` | where `state.json` and `blobs/` live | `./data` |
| `OWNAUTH_BIND` | listen address — loopback or tailnet IP only | `127.0.0.1` |
| `OWNAUTH_PORT` | listen port | `8940` |
| `TELEGRAM_BOT_TOKEN` | bot token for the three quiet alerts | unset → alerts print to the console |
| `TELEGRAM_CHAT_ID` | your chat id | unset |

The server refuses to bind `0.0.0.0`, `::`, or any public address.
Allowed: loopback, the tailnet CGNAT range (100.64.0.0/10), RFC1918
private ranges, `::1`, and ULA `fd00::/8`.

## Phone setup

In OwnAuth: Backup & settings → enter `http://<server>:8940` →
**Pair this device** → paste the pairing code → the app shows a
**recovery code** once — write it down. Automatic backup turns on and
uploads after your next vault change.

## Restore on a new phone

OwnAuth → Backup & settings → **Restore from backup server…** →
recovery code + vault password. Both are required: the recovery code
authorises the server to hand over the blob; the vault password
decrypts it. The new phone then takes over backups for that record.

## Alerts (Telegram, three cases only)

1. No backup received for 7 days → one message, re-armed when a backup
   arrives.
2. Restore request from a device id the record has never seen → one
   message immediately.
3. 5 rejected uploads in a row → one message, re-armed by a successful
   upload.

Nothing else is ever sent. Set `TELEGRAM_BOT_TOKEN` and
`TELEGRAM_CHAT_ID` on the server to enable delivery.

## Security notes

- Tokens, pairing codes, and the recovery code are stored only as
  hashes; blobs are never logged.
- `/restore` is rate-limited: 5 failed attempts per rolling hour per
  client IP, then a 1-hour lockout.
- A second device cannot overwrite a blob: uploads require the device
  token, which is issued only at pairing or after a recovery-code-
  verified restore.
