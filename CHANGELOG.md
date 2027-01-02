# Change Log

## 1.0.0-beta08 *(2027-01-02)*

- Fix uploads failing forever with "Draft revision already exists for this link" after an
  interrupted upload: `uploadRevision` now deletes the stale draft revision and retries
- `uploadFile` now deletes a stale draft through Proton's draft-deletion endpoint instead of
  moving it to trash
- Fix `uploadFile` moving a real file to trash when one with the same name already existed: it
  now throws `NodeWithSameNameExistsValidationError`
- A failed or cancelled upload now deletes its own draft
- `NodeWithSameNameExistsValidationError` exposes `existingRevisionId` and `draftRevisionId`
- Fix creating folders and uploading files randomly failing with "No direct-key signature and no
  user-id signature found" when the device clock differed even slightly from Proton's: new keys
  and their self-signatures now get the same date, valid by both clocks
- New folder/file keys now use the same layout as Proton's own clients (the primary key signs, no
  separate signing subkey). With the device clock ahead, signatures made by the old signing
  subkey could not be verified

## 1.0.0-beta07 *(2026-12-29)*

- Fix "checksum mismatch in checksum of 20 bytes" when an account holds keys the current
  password can't open: such keys are now skipped instead of failing every operation
- Derive the key password with the primary user key's salt instead of the first one returned
- `restoreSession`/`finishLogin` return null, as documented, when no user key can be decrypted
- Support two-password mode: `LoginResult.mailboxPasswordRequired` tells the host to pass the
  mailbox password to `finishLogin`

## 1.0.0-beta06*(2026-12-11)*

- Support accounts upgraded to post-quantum encryption: their ML-DSA-65+Ed25519 /
  ML-KEM-768+X25519 address keys previously failed to parse and were silently dropped,
  so listing files failed with "No working decryption method found". Operations involving
  such keys now go through BouncyCastle's OpenPGP API; classic keys still use PGPainless
- BouncyCastle upgraded to 1.87 (PGPainless 1.7.7 pinned 1.82, which lacks PQC algorithms)

## 1.0.0-beta05*(2026-11-15)*

- Optimizations to avoid CAPTCHA login issue
- Fix to clock skewing issue using x-pm-date header

## 1.0.0-beta04*(2026-08-15)*

- API error code 9001 (CAPTCHA / human verification required) now maps to a
  dedicated `HumanVerificationRequiredError` instead of the generic
  `APICodeError`, so callers can detect and explain this case specifically

## 1.0.0-beta03 *(2026-07-26)*

- Fix `createFolder` surfacing a confusing crypto-verification error instead of
  `NodeWithSameNameExistsValidationError` when the name collides with an orphaned,
  undecryptable sibling link
- `listChildren` now exposes the unencrypted name-hash on undecryptable sibling placeholders

## 1.0.0-beta02 *(2026-07-13)*

- Fix issue with parsing session key

## 1.0.0-beta01 *(2026-07-10)*

- Initial release
