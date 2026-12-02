package fakes_test

import (
	"context"
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
)

// TestExampleDataPlaneAgainstEdgeFake shows how another workstream (here the
// data plane PEP of WS4) starts a fake and programs one answer: a policy
// deny, which the contract carries in AuthorizeResponse.decision, not as an
// error status. The body is the whole setup: start, program, use.
//
//reqtrace:ignore
func TestExampleDataPlaneAgainstEdgeFake(t *testing.T) {
	edge := fakes.StartEdgeAPI(t)
	edge.Handle(edgev1.AccessService_Authorize_FullMethodName, fakes.Unary(func(context.Context, *edgev1.AuthorizeRequest) (*edgev1.AuthorizeResponse, error) {
		return &edgev1.AuthorizeResponse{Decision: &edgev1.Decision{Outcome: &edgev1.Decision_Denial{Denial: &edgev1.Denial{Reason: edgev1.DenyReason_DENY_REASON_POLICY_DENIED}}}}, nil
	}))
	resp, err := edgev1.NewAccessServiceClient(edge.Conn()).Authorize(context.Background(), &edgev1.AuthorizeRequest{ApplicationId: "0190a5c4-1234-7abc-8def-0123456789ab"})
	if err != nil || resp.GetDecision().GetDenial() == nil || len(edge.CallsTo(edgev1.AccessService_Authorize_FullMethodName)) != 1 {
		t.Fatalf("got %v, %v", resp, err)
	}
}
