# Bazaar policy release checklist

## Before merging

- [ ] Confirm the PC or device used for signing is under the owner's
  control and contains the approved offline signing identity.
- [ ] Confirm the ordinary-user Bazaar listing has the exact
  `ir.mediyar` version in `bazaar-release.json`. For a new optional
  version, test installation, in-place upgrade, and the store launch
  path on a representative device.
- [ ] Confirm `minimumSupportedVersionCode=1` and that the first
  publication is disabled for version `1.0 (1)`.
- [ ] Confirm the revision is higher than the last published revision and
  the new signed policy is currently valid with a lifetime of at most
  72 hours. Use the [public verifier](../README.md#verify-a-published-policy).
- [ ] Review the exact public diff. The first publication adds the
  envelope and public PEM together. Later policy releases change the
  envelope alone. Merge previous updates to Bazaar version metadata in
  their own pull request.
- [ ] Confirm **Validate Bazaar policy** passed for the proposed merge
  and that the branch has the latest `main`.

## After merging

- [ ] Fetch the [canonical Bazaar policy](https://raw.githubusercontent.com/rahimiEsmaeel/mediyar-release-policy/main/published/android/bazaar.json)
  over HTTPS into a temporary file. Compare it byte for byte with the
  published Git envelope and verify its signature with the trusted
  public key.
- [ ] Record the merged commit, public verification result, policy
  revision and UTC expiry. Confirm the affected Mediyar build shows the
  intended behavior.
- [ ] Plan to renew before expiry if the policy should remain current.
  Publish a higher-revision disabled policy if an optional offer needs
  to end early.
