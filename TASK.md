# TASK — OwnAuth v2: automatic encrypted backup + quiet background service

## What this is

OwnAuth v1 is done, verified good, and live on the owner's phone: a static
TOTP authenticator PWA (AES-256-GCM vault, PBKDF2-SHA-256 310,000 iterations,
zero network requests in normal use). The v1 source is in `source/` in this
folder — work from it, do not rewrite it from scratch.

The owner asked for two improvements (his words, Dec 1, 2026):

1. **Automatic cloud backup** — "so if I ever lose my phone" his accounts
   come back.
2. **A background service on his tailnet that only bothers him if it needs
   info** — it runs quietly and pings him only when something needs him.

## The design (already agreed with the owner — build this, do not redesign it)

- The vault is already encrypted. The backup is just the encrypted blob.
  **Nothing readable ever leaves the phone.** The server only ever holds the
  locked box.
- **Backup target is his own Foundry server** (his Oracle VM, tailnet-only),
  NOT a third-party cloud. No new third-party service, no new account.
- The phone auto-uploads the encrypted vault envelope to a small service on
  Foundry whenever the vault changes (account added / edited / deleted).
  Uploads go over the tailnet only. If the phone is off the tailnet, the
  upload waits and retries quietly — never an error popup for being offline.
- **Restore on a new phone:** open OwnAuth, tap restore, type two things —
  a recovery code he writes down once, and his vault password. All accounts
  come back. The recovery code authorises Foundry to release the blob to a
  new device; the vault password decrypts it. Neither one alone restores
  anything.
- **The background service stays quiet.** It pings him on Telegram ONLY for:
  - no backup received in 7 days,
  - a restore request from a new device,
  - repeated backup-upload failures.
  Nothing else. No daily summaries, no "all good" messages.
- **Manual entry stays the working path.** Camera QR scan did NOT work on
  his phone even focused and clear; manual secret-key entry worked. Do not
  regress manual entry, and do not make QR scan the only path anywhere.

## What to build

1. **Phone side (PWA, in `source/`):**
   - Auto-backup: after every vault change, upload the current encrypted
     envelope to the Foundry backup service (tailnet URL, configurable in
     settings, off by default until the owner turns it on and pairs it).
   - Pairing: one-time setup — the app shows a short pairing code, the
     owner types it into the Foundry service (or vice versa); after pairing,
     uploads are authenticated with a per-device token the app stores.
   - Recovery code: generate once (short, writable — e.g. 4 groups of 4
     characters), show it once for him to write down, store only its hash
     on Foundry. The app never displays it again.
   - Restore flow: new device → "Restore from backup" → enter recovery
     code + vault password → download blob → verify envelope integrity →
     decrypt → accounts back. Wrong recovery code or wrong password fails
     cleanly with a plain message, no account details leaked.
   - Keep the existing manual encrypted backup export/restore working
     unchanged (it is the offline fallback).
2. **Foundry side (small service, new, in this repo under `server/`):**
   - One tiny service (Node stdlib or Bun, no new database): stores ONE
     encrypted blob per paired device, plus the recovery-code hash, plus
     last-backup time. Tailnet-only bind. No plaintext secrets anywhere,
     ever — the server must not be able to decrypt the blob.
   - Endpoints: pair, upload blob, download blob (recovery-code gated),
     health. Reject a tampered blob (envelope magic + GCM auth tag must
     verify on the phone side; the server stores bytes opaquely and refuses
     a second device overwriting without the recovery code).
   - Telegram alerts (his existing Telegram is the channel): the three
     cases above only. No other messages.
3. **Tests (must all pass, run them):**
   - All 17 existing v1 test groups still pass unchanged.
   - New tests: backup round-trip (change vault → blob uploads → restore
     decrypts to identical accounts); wrong recovery code rejected; wrong
     vault password on restore rejected; tampered blob rejected on restore;
     offline upload retries quietly (no crash, no popup); server never sees
     a plaintext secret (assert on the stored blob); Telegram alert fires
     for a 7-day silent backup and for a new-device restore request
     (mocked Telegram call).

## Rules

- Do NOT weaken v1: keep zero network requests in normal use except the
  backup sync to Foundry over the tailnet and the existing manual
  clock-check. No analytics, no third-party calls, no new permissions.
- Do NOT change the vault format (`ownauth-vault-v1`, AES-256-GCM,
  PBKDF2-SHA-256 310,000 iterations) — the v2 app must open v1 vaults and
  v1 backups.
- Do NOT push to GitHub, deploy to Foundry, or touch any live service.
  Return the changed tree as a zip + REPORT.md. Muse verifies and deploys.
- Plain English in the UI. No profanity in anything presentable.

## Return

- A zip of the full changed tree (app + server + tests).
- REPORT.md: what changed, how to run the Foundry service, how to pair,
  how to restore, test output (all groups, with counts), and anything you
  could not verify live (say so plainly).
