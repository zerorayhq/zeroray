package pki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// SecretReader reads Kubernetes TLS secrets (type kubernetes.io/tls) for the
// kubernetes_secret certificate source (FR-CRT-01).
type SecretReader interface {
	ReadTLSSecret(ctx context.Context, namespace, name string) (certPEM, keyPEM []byte, err error)
}

// Paths of the in-cluster service account (mounted by Kubernetes).
const (
	serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"
)

// KubernetesSecretReader reads secrets from the Kubernetes API with the pod's
// service account, with plain HTTPS and no client library. The Helm chart
// grants the control plane "get" on the named secrets only (WS12).
type KubernetesSecretReader struct {
	// BaseURL is the API server, for example https://10.43.0.1:443.
	BaseURL string
	// TokenFile holds the bearer token; it is re-read on every call because
	// projected tokens rotate.
	TokenFile string
	Client    *http.Client
}

// NewInClusterSecretReader configures the reader from the environment
// Kubernetes provides to every pod.
func NewInClusterSecretReader() (*KubernetesSecretReader, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("pki: not running in Kubernetes (KUBERNETES_SERVICE_HOST unset)")
	}
	caPEM, err := os.ReadFile(serviceAccountDir + "/ca.crt")
	if err != nil {
		return nil, fmt.Errorf("pki: read service account CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("pki: service account CA contains no certificate")
	}
	return &KubernetesSecretReader{
		BaseURL:   "https://" + net.JoinHostPort(host, port),
		TokenFile: serviceAccountDir + "/token",
		Client: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		}},
	}, nil
}

// ReadTLSSecret implements SecretReader.
func (k *KubernetesSecretReader) ReadTLSSecret(ctx context.Context, namespace, name string) ([]byte, []byte, error) {
	token, err := os.ReadFile(k.TokenFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read service account token: %w", err)
	}
	u := k.BaseURL + "/api/v1/namespaces/" + url.PathEscape(namespace) + "/secrets/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	resp, err := k.Client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("kubernetes API answered %d for secret %s/%s", resp.StatusCode, namespace, name)
	}
	var secret struct {
		Type string            `json:"type"`
		Data map[string][]byte `json:"data"` // base64 in JSON, decoded by encoding/json
	}
	if err := json.Unmarshal(body, &secret); err != nil {
		return nil, nil, fmt.Errorf("decode secret: %w", err)
	}
	if secret.Type != "kubernetes.io/tls" {
		return nil, nil, fmt.Errorf("secret %s/%s has type %q, want kubernetes.io/tls", namespace, name, secret.Type)
	}
	crt, key := secret.Data["tls.crt"], secret.Data["tls.key"]
	if len(crt) == 0 || len(key) == 0 {
		return nil, nil, fmt.Errorf("secret %s/%s lacks tls.crt or tls.key", namespace, name)
	}
	return crt, key, nil
}
