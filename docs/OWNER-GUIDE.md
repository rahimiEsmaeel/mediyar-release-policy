# Policy owner guide

## First Bazaar publication

1. Complete the owner-controlled offline signing preparation. Keep the
   production signing key, backup, and passphrase in the owner-controlled
   environment. Export the P-256 public key as
   `public-keys/policy-01-public.pem`. Confirm that the public SPKI matches
   the trusted key supplied to the production app build.
2. Confirm Bazaar offers Mediyar `ir.mediyar`, version name `1.0`, version
   code `1`. Prepare a schema 1 Android Bazaar policy with
   `updatesEnabled=false`, `latestVersionCode=1`, `latestVersionName="1.0"`,
   and `minimumSupportedVersionCode=1`. Use a positive revision, current
   UTC issuance, and a UTC expiry within 72 hours of issuance.
3. Use the approved offline signer from the Mediyar app repository to sign
   with key ID `policy-01`. Copy the exact envelope bytes to
   `published/android/bazaar.json`. Git preserves the envelope bytes.
   Use the [release checklist](RELEASE-CHECKLIST.md) before merging and
   verify the public HTTPS response after merge.

The schema 1 envelope is a compact ASCII JSON object with `keyId`,
`payload`, and `signature` in that order. The latter two are unpadded
base64url. The ASN.1 DER P-256 ECDSA signature covers the ASCII prefix
`mediyar-release-policy/v1`, LF, the key ID, LF, and the original decoded
UTF-8 payload bytes, using SHA-256. The envelope ends at its closing brace.

## Later Bazaar policies

- To approve a new available Bazaar version, merge a separately approved
  change to `bazaar-release.json` with its exact version code and name.
  Verify that ordinary users can install that version from the production
  Bazaar listing and that it upgrades the earlier APK in place.
- Then open a policy-only pull request. Use the approved version metadata,
  a higher revision, and a new issuance and expiry. Set
  `updatesEnabled=true` to offer an optional update and
  `updatesEnabled=false` to publish a disabled policy. Phase 02.1 requires
  `minimumSupportedVersionCode=1` for every publication. The production URL
  and public key stay the same for these changes.
- Renew any policy the owner wants to keep current before it expires. To
  end an optional update early, publish a higher-revision disabled policy.
  When a policy expires, the app returns to normal use and retains its
  authenticated revision. A historical envelope remains in Git and CI
  reports its expiry when an unrelated change leaves its bytes intact.
- Treat changes to the validator, workflow or production trust root as
  separate security changes. Review the pull request's workflow and
  publication diff before merging. Key rotation requires a coordinated
  client trust migration.
