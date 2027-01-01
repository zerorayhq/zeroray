# Enrollment tokens

An enrollment token lets a new ray join a ray group once.

- The token is shown only once, right after it is created. Copy it to the ray's configuration straight away.
- With a new token the dialog also shows its CA pin. For a ray token, pass the line `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=...` to the ray as an environment variable, together with the token: a ray version that supports CA pinning then trusts only these certificate authorities when it enrolls. For a data plane token, the join pin is the fingerprint of the root that signs now, the value of `dataplane.edge.joinCAFingerprint`; during a root rotation, change the pin to the new root before the old root retires (see `docs/operations/certificates.md`). The pin is public and stays visible on the token's page. Tokens from an older control plane have no pin.
- A token expires after its validity period and is used up by the first successful enrollment.
- Delete a token that you no longer need.
