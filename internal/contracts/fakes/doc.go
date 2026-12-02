// Package fakes provides in-memory fakes of every ZeroRay gRPC service
// and REST API, so workstreams can test against the contracts before the
// real implementation lands (specification section 10, issue #9):
//
//   - StartEdgeAPI: the seven IF-2 Edge API services, including the IF-10
//     RecordingService;
//   - StartTunnelDataPlane and StartTunnelRay: the two ends of the
//     IF-3 tunnel control stream and data stream header;
//   - StartAdminAPI, StartEnrollAPI, StartPortalAPI, StartWebhookAPI: the
//     IF-1, IF-4, IF-6 and IF-9 REST APIs;
//   - AdminAudit: an in-memory contracts.AdminAuditAppender.
//
// Each fake starts with one call, answers from the contract examples until
// a test programs it, records every call and validates every message
// against the contract. Package contracttest holds the conformance suites
// each fake passes and each real implementation must pass too. Usage is
// documented in internal/contracts/README.md.
package fakes
