package fakes_test

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"

	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/contracts/oas"
	"github.com/zerorayhq/zeroray/internal/contracts/protocheck"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// TestRESTFakesPassTheirContractSuites covers the WS0 acceptance criterion
// that every REST API fake passes its contract test suite.
//
//reqtrace:ignore
func TestRESTFakesPassTheirContractSuites(t *testing.T) {
	for _, contract := range oas.Contracts {
		t.Run(contract, func(t *testing.T) {
			f := fakes.StartREST(t, contract)
			contracttest.RunREST(t, contracttest.RESTTarget{
				Contract:     contract,
				BaseURL:      f.URL,
				Client:       f.Client,
				Authenticate: contracttest.DummyCredentials(contract),
				Webhooks:     true,
				// The fakes answer every valid request with a documented
				// example, so every operation with a success status must
				// succeed.
				RequireAllSuccess: true,
			})
		})
	}
}

// TestEdgeFakePassesItsContractSuite covers the WS0 acceptance criterion
// that the fake of every Edge API service passes its contract test suite.
//
//reqtrace:ignore
func TestEdgeFakePassesItsContractSuite(t *testing.T) {
	f := fakes.StartEdgeAPI(t)
	var all []string
	for _, svc := range protocheck.EdgeServices {
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(svc)
		if err != nil {
			t.Fatal(err)
		}
		methods := d.(protoreflect.ServiceDescriptor).Methods()
		for i := 0; i < methods.Len(); i++ {
			all = append(all, fmt.Sprintf("/%s/%s", svc, methods.Get(i).Name()))
		}
	}
	// The fake answers every method from the examples, so all must be OK.
	contracttest.RunEdge(t, contracttest.EdgeTarget{Conn: f.Conn(), RequireOK: all})
}

// TestTunnelFakesPassTheirContractSuites covers the WS0 acceptance criterion
// for the IF-3 control stream: each tunnel fake passes the suite the real
// other end will run against it.
//
//reqtrace:ignore
func TestTunnelFakesPassTheirContractSuites(t *testing.T) {
	t.Run("data plane", func(t *testing.T) {
		dp := fakes.StartTunnelDataPlane(t)
		contracttest.RunTunnelDataPlane(t, contracttest.TunnelDataPlaneTarget{Dial: dp.Dial})
	})
	t.Run("data plane with root rotations", func(t *testing.T) {
		dp := fakes.StartTunnelDataPlane(t)
		ca, next := fakes.NewComponentCA(t, "A"), fakes.NewComponentCA(t, "B")
		rotations := []*commonv1.SignedMessage{ca.RootRotation(next, tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, time.Now())}
		dp.SetRootRotations(rotations)
		contracttest.RunTunnelDataPlane(t, contracttest.TunnelDataPlaneTarget{Dial: dp.Dial, RootRotations: rotations})
	})
	t.Run("ray", func(t *testing.T) {
		contracttest.RunTunnelRay(t, func(t *testing.T, dial func(context.Context) (net.Conn, error)) {
			fakes.StartTunnelRay(t, dial, nil)
		})
	})
}
