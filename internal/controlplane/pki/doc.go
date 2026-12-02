// Package pki is workstream WS11: the internal component CA, component and
// ray certificates, enrollment and join tokens (IF-4), the Edge API
// EnrollmentService (IF-2), the trust bundle with the revocation list, the
// signer key behind ConfigSigner and CheckpointSigner, ray credential
// keys, and server certificates (specification sections 4.5, 5.11, 5.14,
// 6.4, 8.2 and 10 WS11).
//
// Private keys of the CA and the signer are generated and used only inside a
// PKCS#11 token (FR-CRT-04, NFR-SEC-04): the package talks to them through
// KeyStore, whose production implementation (build tag "pkcs11") creates
// sensitive, non-extractable token objects and never sees key bytes. The
// in-memory KeyStore exists for tests only and the control plane refuses it.
//
// Storage decisions (table layout, key labels, lifetimes) are recorded in
// docs/adr/0014-pki-storage-and-key-lifecycle.md.
package pki
