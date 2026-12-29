# SPEC — OwnAuth v2: automatic encrypted backup + quiet background service

## v1 baseline (verified good Dec 1, 2026 — do not regress)

- Static PWA, no server, no account. Source in `source/` (15 files).
- TOTP (SHA-1/256/512, 6/8 digits, any period) + HOTP; Google Authenticator
  migration import (`otpauth-migration://`).
- Vault: envelope `magic=ownauth-vault-v1`, `kdf=PBKDF2/SHA-256/310000`,
  `cipher=AES-GCM`. Wrong password and tampered ciphertext both rejected.
  Envelope contains no plaintext label, secret, or password.
- Encrypted backup export/restore already exists (manual). Plain-text
  export gated behind typing "EXPORT".
- Zero network requests in normal use. Only network touch: manual,
  user-tapped clock-drift check (`https://www.cloudflare.com/cdn-cgi/trace`).
- Tests: `bun tests/test.mjs`, 17/17 groups pass (RFC 6238 vectors,
  RFC 4226 HOTP, vault round-trip, GA migration import, no-network scan).
- Live: private repo `jasethepeople/ownauth`; public site
  `https://jasethepeople.github.io/ownauth-site/` (PWA, Add to Home screen).
- Known v1 limits: camera QR scan unreliable on the owner's phone
  (focused and clear, would not scan) — manual entry is the working path;
  clock check manual-only; countdown ring hardcodes 30 s (cosmetic).

## v2 — data model

- **Backup blob:** the exact v1 vault envelope bytes, unchanged. The phone
  uploads the envelope it already stores in localStorage. No new format.
- **Server record per paired device:** `{ device_id, blob, blob_updated_at,
  recovery_code_hash, last_seen }`. The server stores bytes opaquely.
- **Recovery code:** generated on the phone, format 4×4 characters
  (uppercase letters + digits, no ambiguous characters). Only its hash
  (SHA-256, or better a slow hash — state the choice) is stored on Foundry.
  Shown once, write-down-once. Never displayed again, never logged.
- **Device token:** random per-device token issued at pairing, stored on
  the phone, presented on every upload. Pairing code is short-lived
  (10 minutes) and single-use.

## v2 — phone app changes

- Settings: "Automatic backup" toggle (default OFF), Foundry backup URL
  field (default blank), "Pair this device", "Show recovery code" (only
  during setup), "Restore from backup".
- Upload trigger: after any vault mutation (add / edit / delete / reorder
  does NOT need a backup — only mutations that change accounts or the
  vault password). Debounce ~5 s. If off-tailnet or the service is down:
  queue, retry with backoff, stay silent.
- Upload payload: envelope bytes + device token. Nothing else.
- Restore: enter recovery code + vault password → `POST /restore` →
  server returns blob only if the recovery-code hash matches → phone
  verifies envelope magic, decrypts with the vault password, replaces the
  local vault only after a successful decrypt. Failed restore leaves the
  local vault untouched.
- The app must keep working fully offline with backup off (v1 behaviour).

## v2 — Foundry service (`server/`)

- Runtime: Node stdlib or Bun. No database (one JSON file or flat files).
- Bind: tailnet/loopback only. Never 0.0.0.0, never a public port.
- Endpoints: `POST /pair` (pairing code → device token),
  `POST /backup` (token + blob), `POST /restore` (recovery code → blob),
  `GET /health`.
- Rules: one blob per device; a second device cannot overwrite without the
  recovery code; never log a blob, token, or recovery code; rate-limit
  `/restore` attempts (e.g. 5 per hour per device, then lock out — state
  the numbers).
- Watcher: once a day, check `last_seen` per device; if > 7 days, send
  ONE Telegram message. On a restore request from a device id never seen
  before, send ONE Telegram message immediately. On repeated upload
  failures the phone reports (or the server sees 5 failed uploads),
  send ONE Telegram message. No other messages, ever.

## v2 — Telegram

- Uses the owner's existing Telegram setup. The bot token / chat id come
  from environment variables on Foundry — never hardcode them, never put
  them in the repo. Document the two variable names in REPORT.md.
- Messages are plain and short, e.g. "OwnAuth: no backup from your phone
  in 7 days — open the app once while on your home network."

## v2 — acceptance

- `bun tests/test.mjs`: 17/17 v1 groups pass + new groups pass (list them
  in REPORT.md with counts).
- End-to-end demo (scripted, no live Foundry needed): start the server
  locally, pair, change the vault, confirm the blob lands, wipe the local
  vault, restore with recovery code + password, confirm identical accounts
  and identical codes at a fixed time.
- Negative cases proven: wrong recovery code → no blob; wrong password →
  no accounts; tampered blob → rejected; server store contains no
  plaintext secret (grep the stored file).
- REPORT.md states what was verified live vs. what was not (e.g. real
  Telegram delivery needs the owner's token and is not verified here).
