package edge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
)

// enrollStub answers Enroll with a fixed response.
type enrollStub struct {
	edgev1.EnrollmentServiceClient
	resp *edgev1.EnrollResponse
}

func (s enrollStub) Enroll(context.Context, *edgev1.EnrollRequest, ...grpc.CallOption) (*edgev1.EnrollResponse, error) {
	return s.resp, nil
}

// TestEnrollRelaysRootRotations_NFR_SEC_03 covers ADR-0094 decision 1.3
// (FR-CON-02, NFR-SEC-03): the data plane relays each signed root rotation
// of the Edge API enrollment response unchanged into IF-4
// `EnrollResponse.root_rotations`, as base64url without padding of the
// serialized SignedMessage, and leaves the property out when there is none.
func TestEnrollRelaysRootRotations_NFR_SEC_03(t *testing.T) {
	cur := fakes.NewComponentCA(t, "current")
	next := fakes.NewComponentCA(t, "next")
	now := time.Now()
	rotations := []*commonv1.SignedMessage{
		cur.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED, now),
		cur.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, now.Add(-time.Hour)),
	}
	enroll := func(t *testing.T, rr []*commonv1.SignedMessage) map[string]json.RawMessage {
		t.Helper()
		e := lockoutEdge()
		e.enroll = enrollStub{resp: &edgev1.EnrollResponse{
			RayId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a01", RayGroupId: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a02",
			CertificatePem: "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n", CaBundlePem: "x",
			TunnelEndpoints: []string{"tunnel.example.test:443"},
			NotAfter:        timestamppb.New(now.Add(30 * 24 * time.Hour)), RenewAfter: timestamppb.New(now.Add(20 * 24 * time.Hour)),
			RootRotations: rr,
		}}
		body := `{"token":"tok","csr_pem":"csr","hostname":"h","version":"1.0.0","credential_public_key":"AAAA","credential_key_proof":"AAAA"}`
		r := httptest.NewRequest(http.MethodPost, "https://tunnel.example.test/enroll/v1/enroll", strings.NewReader(body))
		r.RemoteAddr = "192.0.2.10:4000"
		w := httptest.NewRecorder()
		e.serveTunnelHTTP(w, r)
		if w.Code != http.StatusCreated {
			t.Fatalf("status %d: %s", w.Code, w.Body)
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	t.Run("relayed unchanged", func(t *testing.T) {
		out := enroll(t, rotations)
		var got []string
		if err := json.Unmarshal(out["root_rotations"], &got); err != nil {
			t.Fatalf("root_rotations: %v", err)
		}
		if len(got) != len(rotations) {
			t.Fatalf("%d root rotations relayed, want %d", len(got), len(rotations))
		}
		for i, s := range got {
			raw, err := base64.RawURLEncoding.DecodeString(s)
			if err != nil {
				t.Fatalf("entry %d is not base64url without padding: %v", i, err)
			}
			m := &commonv1.SignedMessage{}
			if err := proto.Unmarshal(raw, m); err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(m, rotations[i]) {
				t.Errorf("entry %d differs from the Edge API message", i)
			}
			if m.GetPayloadType() != raytrust.RootRotationType {
				t.Errorf("entry %d payload type %q", i, m.GetPayloadType())
			}
		}
	})
	t.Run("absent without rotations", func(t *testing.T) {
		if _, ok := enroll(t, nil)["root_rotations"]; ok {
			t.Error("root_rotations present without any rotation")
		}
	})
}
