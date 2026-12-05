package observability

import (
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestReplacedMatching covers the successor matching of #171 (FR-ADM-04,
// FR-MON-03, ADR-0030) without a database: each case lists the registry
// rows of one kind and the replicas that must be hidden.
func TestReplacedMatching(t *testing.T) {
	base := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	at := func(hms string) time.Time {
		d, err := time.ParseDuration(hms)
		if err != nil {
			t.Fatal(err)
		}
		return base.Add(d)
	}
	type rep struct{ key, first, last string }
	cases := []struct {
		name   string
		kind   string
		now    string
		rows   []rep
		hidden []string
	}{
		{
			// The k3d install flow of the review of #181: the install, an
			// edge upgrade, a data plane rolling restart, a backup taken
			// mid-rollout, delete and restore (the database is the backup
			// again), and the dashboard read four minutes later. The old
			// replicas were replaced less than five minutes after they
			// started.
			name: "k3d install, rollout, backup and restore (data plane)",
			kind: kindDataPlane,
			now:  "35m35s",
			rows: []rep{
				{"zeroray-dataplane-64669545c7-mxhk8", "27m40s", "30m20s"},
				{"zeroray-dataplane-5d8c564d9-dlpg8", "30m12s", "30m20s"},
				{"zeroray-dataplane-5d8c564d9-mp74c", "30m17s", "30m20s"},
				{"zeroray-dataplane-5d8c564d9-q7k2w", "31m30s", "35m35s"},
				{"zeroray-dataplane-5d8c564d9-z9r4t", "31m34s", "35m35s"},
			},
			hidden: []string{"zeroray-dataplane-64669545c7-mxhk8", "zeroray-dataplane-5d8c564d9-dlpg8", "zeroray-dataplane-5d8c564d9-mp74c"},
		},
		{
			name: "k3d install, rollout, backup and restore (control plane)",
			kind: kindControlPlane,
			now:  "35m35s",
			rows: []rep{
				{"zeroray-controlplane-7574856cb4-d9fs8", "27m30s", "30m20s"},
				{"zeroray-controlplane-797cbfdc5d-n7s7l", "29m45s", "30m20s"},
				{"zeroray-controlplane-797cbfdc5d-w2x8p", "31m10s", "35m35s"},
			},
			hidden: []string{"zeroray-controlplane-7574856cb4-d9fs8", "zeroray-controlplane-797cbfdc5d-n7s7l"},
		},
		{
			// The case of the review of #181: three replicas rolled out
			// four minutes ago, two of them die, one still reports.
			name: "rollout then two losses",
			kind: kindDataPlane,
			now:  "15m",
			rows: []rep{
				{"zeroray-dataplane-aaa-a1", "0s", "5m20s"},
				{"zeroray-dataplane-aaa-a2", "0s", "5m40s"},
				{"zeroray-dataplane-aaa-a3", "0s", "6m"},
				{"zeroray-dataplane-bbb-b1", "5m5s", "10m"},
				{"zeroray-dataplane-bbb-b2", "5m25s", "10m"},
				{"zeroray-dataplane-bbb-b3", "5m45s", "15m"},
			},
			hidden: []string{"zeroray-dataplane-aaa-a1", "zeroray-dataplane-aaa-a2", "zeroray-dataplane-aaa-a3"},
		},
		{
			// With one successor for two stale replicas, the one whose
			// last report is closest to the successor's start is the
			// replaced one; the other was lost earlier and stays down.
			name: "the closest stale replica takes the successor",
			kind: kindDataPlane,
			now:  "15m",
			rows: []rep{
				{"zeroray-dataplane-aaa-j1", "0s", "10m"},
				{"zeroray-dataplane-aaa-j2", "0s", "12m20s"},
				{"zeroray-dataplane-bbb-k1", "12m", "15m"},
			},
			hidden: []string{"zeroray-dataplane-aaa-j2"},
		},
		{
			// The closest pair (j0, k2) would leave j1 without a
			// successor: j1 may only use k2 (k1 is in its window but
			// started before j1 itself), so j0 moves to k1.
			name: "every stale replica that can be matched is",
			kind: kindDataPlane,
			now:  "15m",
			rows: []rep{
				{"zeroray-dataplane-aaa-j1", "8m", "12m"},
				{"zeroray-dataplane-aaa-j0", "0s", "12m"},
				{"zeroray-dataplane-bbb-k1", "7m30s", "15m"},
				{"zeroray-dataplane-ccc-k2", "11m58s", "15m"},
			},
			hidden: []string{"zeroray-dataplane-aaa-j0", "zeroray-dataplane-aaa-j1"},
		},
		{
			// The same ReplicaSet recreated less than CohortWindow after
			// its replicas started (a restore right after a rollout): the
			// new pods were first seen after the old ones stopped.
			name: "same generation recreated within the cohort window",
			kind: kindDataPlane,
			now:  "5m",
			rows: []rep{
				{"zeroray-dataplane-bbb-y1", "1m", "1m15s"},
				{"zeroray-dataplane-bbb-y2", "1m5s", "1m15s"},
				{"zeroray-dataplane-bbb-y3", "1m50s", "5m"},
				{"zeroray-dataplane-bbb-y4", "1m55s", "5m"},
			},
			hidden: []string{"zeroray-dataplane-bbb-y1", "zeroray-dataplane-bbb-y2"},
		},
		{
			// A scale-up shortly before a loss looks like maxSurge (see
			// ADR-0030): the loss is hidden.
			name: "scale-up then loss (known limitation)",
			kind: kindDataPlane,
			now:  "15m",
			rows: []rep{
				{"zeroray-dataplane-aaa-s1", "0s", "15m"},
				{"zeroray-dataplane-aaa-s2", "0s", "12m"},
				{"zeroray-dataplane-aaa-s3", "11m", "15m"},
			},
			hidden: []string{"zeroray-dataplane-aaa-s2"},
		},
		{
			// Names without "-" share the empty generation: replicas
			// started together are a cohort, so a young one that dies
			// is shown down (#142).
			name: "dash-free names started together, one dies young",
			kind: kindDataPlane,
			now:  "5m",
			rows: []rep{
				{"dp1", "0s", "5m"},
				{"dp2", "10s", "3m"},
				{"dp3", "20s", "5m"},
			},
			hidden: nil,
		},
		{
			// Dash-free peers first seen more than CohortWindow apart: the
			// later one counts as the successor of a young replica that
			// dies (known limitation, ADR-0030, #142).
			name: "dash-free names started apart, one dies young (known limitation)",
			kind: kindDataPlane,
			now:  "5m",
			rows: []rep{
				{"dp1", "0s", "3m"},
				{"dp2", "2m", "5m"},
			},
			hidden: []string{"dp1"},
		},
		{
			// Non-Kubernetes names whose prefixes differ are different
			// generations, so a peer installed with a young replica that
			// dies counts as its successor (known limitation, #142).
			name: "non-Kubernetes names, one dies young (known limitation)",
			kind: kindDataPlane,
			now:  "5m",
			rows: []rep{
				{"edge-fra-1", "0s", "3m"},
				{"edge-ams-1", "10s", "5m"},
			},
			hidden: []string{"edge-fra-1"},
		},
		{
			// Two Deployments of the same kind installed together: their
			// ReplicaSets are different generations, so a young replica of
			// one is hidden by a later replica of the other (known
			// limitation, ADR-0030, #142).
			name: "two Deployments installed together, one dies young (known limitation)",
			kind: kindDataPlane,
			now:  "5m",
			rows: []rep{
				{"zeroray-dataplane-eu-7c9d5f8b4-e1x2a", "0s", "3m"},
				{"zeroray-dataplane-us-5b6f7d9c8-u3y4b", "10s", "5m"},
			},
			hidden: []string{"zeroray-dataplane-eu-7c9d5f8b4-e1x2a"},
		},
		{
			// The same two Deployments, but the replica dies more than
			// ReplacementWindow after the other Deployment's replica was
			// first seen: it is shown down (#142).
			name: "two Deployments, loss after the replacement window",
			kind: kindDataPlane,
			now:  "12m",
			rows: []rep{
				{"zeroray-dataplane-eu-7c9d5f8b4-e1x2a", "0s", "10m"},
				{"zeroray-dataplane-us-5b6f7d9c8-u3y4b", "10s", "12m"},
			},
			hidden: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{th: Thresholds{}.withDefaults()}
			var rows []componentRow
			names := map[uuid.UUID]string{}
			for _, r := range tc.rows {
				id := uuid.New()
				names[id] = r.key
				rows = append(rows, componentRow{id: id, kind: tc.kind, key: r.key, name: r.key, firstSeen: at(r.first), lastSeen: at(r.last)})
			}
			var got []string
			for id := range s.replaced(rows, at(tc.now)) {
				got = append(got, names[id])
			}
			sort.Strings(got)
			want := append([]string(nil), tc.hidden...)
			sort.Strings(want)
			if len(got) != len(want) {
				t.Fatalf("hidden = %v, want %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("hidden = %v, want %v", got, want)
				}
			}
		})
	}
}

func TestGeneration(t *testing.T) {
	for key, want := range map[string]string{
		"zeroray-dataplane-5d8c564d9-dlpg8": "zeroray-dataplane-5d8c564d9",
		"controlplane-0":                    "controlplane",
		"dp1":                               "",
		"-x":                                "",
		// Names of #142: two Deployments of one kind are two generations,
		// and so are non-Kubernetes names with different prefixes.
		"zeroray-dataplane-eu-7c9d5f8b4-e1x2a": "zeroray-dataplane-eu-7c9d5f8b4",
		"zeroray-dataplane-us-5b6f7d9c8-u3y4b": "zeroray-dataplane-us-5b6f7d9c8",
		"edge-fra-1":                           "edge-fra",
	} {
		if got := generation(key); got != want {
			t.Errorf("generation(%q) = %q, want %q", key, got, want)
		}
	}
}
