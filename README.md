# OwnAuth v2 — verified source (ferry copy)

OwnAuth v2 — verified source (35/35 test groups, live rescue drill Dec 29, 2026). Public ferry copy for the v3 build. The private repo of record is elsewhere.

Layout: `source/` is the offline TOTP authenticator PWA (vault format `ownauth-vault-v1`, AES-256-GCM + PBKDF2-SHA-256); `server/` is the backup service (tailnet/loopback bind only, stores ciphertext only); `SPEC.md` and `TASK.md` are the build documents of record.

The three PWA icon PNGs under `source/icons/` are included in this copy.
