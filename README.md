# Mediyar Android release policy

This repository publishes the signed update policy for Mediyar on Bazaar
(`ir.mediyar`). Phase 02.1 begins with a disabled policy for Bazaar
version **1.0 (version code 1)**. The publication files appear after the
repository owner provisions the production signing identity and approves
the first publication.

| Purpose | Repository path |
| --- | --- |
| Signed Bazaar policy | `published/android/bazaar.json` |
| Verification key for `policy-01` | `public-keys/policy-01-public.pem` |
| Approved Bazaar version for the next policy | `bazaar-release.json` |

The [Bazaar policy URL](https://raw.githubusercontent.com/rahimiEsmaeel/mediyar-release-policy/main/published/android/bazaar.json)
serves the exact signed envelope from the default branch. The app verifies
the envelope against its compiled public key.

## Verify a published policy

From a trusted checkout, use Python 3 and OpenSSL to authenticate a local
envelope against the public key. If you obtained the envelope from a
different source, use the public key you already trust.

```bash
python3 -I scripts/verify-policy.py verify published/android/bazaar.json \
  --public-key public-keys/policy-01-public.pem
```

The verifier reports the authenticated target, version, revision, and
expiration. Add `--allow-historical` to authenticate an expired policy and
see its status. A new publication must be usable at validation time.

See the [owner guide](docs/OWNER-GUIDE.md) and
[release checklist](docs/RELEASE-CHECKLIST.md) for publication and renewal.
