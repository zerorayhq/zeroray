package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/internal/operator"
	"github.com/zerorayhq/zeroray/internal/platform/config"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

// TestRunRequiresInstance_FR_ADM_08: the operator refuses to start without
// an instance name (ADR-0085 owner decision 3).
func TestRunRequiresInstance_FR_ADM_08(t *testing.T) {
	err := run(context.Background(), nil, env(map[string]string{
		"ZERORAY_OPERATOR_NAMESPACE":                          "zeroray-operator",
		"ZERORAY_OPERATOR_ADMIN_API_URL":                      "https://admin.example.com/api/admin/v1",
		"ZERORAY_OPERATOR_TOKENS_SYSTEM_ADMINISTRATOR_SECRET": "sys",
	}), &bytes.Buffer{}, nil)
	if err == nil || !strings.Contains(err.Error(), "operator.instance is required") {
		t.Fatalf("err %v", err)
	}
}

// TestRunRejectsUnknownArgs_FR_ADM_08: stray arguments are an error.
func TestRunRejectsUnknownArgs_FR_ADM_08(t *testing.T) {
	if err := run(context.Background(), []string{"extra"}, env(nil), &bytes.Buffer{}, nil); err == nil {
		t.Fatal("accepted a stray argument")
	}
}

// TestReadmeDocumentsConfiguration_FR_ADM_08: every configuration variable
// is documented for the chart (WS12).
func TestReadmeDocumentsConfiguration_FR_ADM_08(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range config.EnvNames(config.EnvPrefix, operator.Defaults()) {
		if strings.HasPrefix(n, "ZERORAY_LOG_") || strings.HasPrefix(n, "ZERORAY_OBSERVABILITY_") {
			continue
		}
		if !strings.Contains(string(raw), n) {
			t.Errorf("README.md does not document %s", n)
		}
	}
}
