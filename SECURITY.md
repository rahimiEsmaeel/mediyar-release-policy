# Security

Use [GitHub private vulnerability reporting](https://github.com/rahimiEsmaeel/mediyar-release-policy/security/advisories/new)
for suspected signing key exposure, signature validation defects, or
unexpected policy changes. Include the channel, policy revision, approximate
UTC time, and public evidence that reproduces the issue. Keep credentials,
signing material, and patient information out of reports.

The policy owner uses an offline signer. This repository and GitHub Actions
receive the public verification key and the signed envelope. Production
clients verify the envelope against a public key compiled into the app.
