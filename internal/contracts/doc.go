// Package contracts defines the Go interfaces between workstreams that are
// not network contracts (specification sections 7.1 and 10, issue #9):
//
//   - the services WS1 hosts on behalf of WS2, WS3, WS9, WS10 and WS11: the
//     Edge API service implementations (EdgeImplementations), the Admin API
//     areas (AdminHandlers and the per-area *Handlers interfaces generated
//     from api/openapi/admin.yaml), and the sinks WS1 forwards edge link
//     traffic to;
//   - read interfaces for data another workstream owns, because a
//     workstream writes only its own tables (section 7.1), and providers for
//     the secret-bearing data that the configuration snapshot and credential
//     sealing need (server certificate keys, trust bundle, grant keys,
//     signing, application credentials, ray credential keys);
//   - notifications that make the control plane publish a new
//     configuration revision.
//
// Data shapes reuse the types generated from the contracts (package adminapi
// for resources, the Edge API packages for edge link messages) so that no
// second definition can drift. Subpackages hold the test support: fakes
// (in-memory fakes of every API), contracttest (conformance suites),
// protocheck, oas and tunnelframe. See README.md.
package contracts
