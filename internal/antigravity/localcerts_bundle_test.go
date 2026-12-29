package antigravity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBundleContainsCert(t *testing.T) {
	dir := t.TempDir()

	// Create a synthetic pre-existing corporate CA bundle (without agy-byom's CA).
	corpKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate corp key: %v", err)
	}
	corpTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Corp Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	corpDER, err := x509.CreateCertificate(rand.Reader, corpTmpl, corpTmpl, &corpKey.PublicKey, corpKey)
	if err != nil {
		t.Fatalf("create corp cert: %v", err)
	}
	corpPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: corpDER})
	corpPath := filepath.Join(dir, "cacert-corp.pem")
	if err := os.WriteFile(corpPath, corpPEM, 0o600); err != nil {
		t.Fatalf("write corp bundle: %v", err)
	}

	t.Setenv("SSL_CERT_FILE", corpPath)

	paths, err := EnsureLocalCerts(filepath.Join(dir, "certs"))
	if err != nil {
		t.Fatalf("EnsureLocalCerts: %v", err)
	}
	if paths.BundlePath == "" {
		t.Fatalf("expected BundlePath to be generated from SSL_CERT_FILE")
	}

	// Generated ca-bundle.pem must include BOTH the local CA and the corp CA.
	hasLocal, err := BundleContainsCert(paths.BundlePath, paths.CACert)
	if err != nil {
		t.Fatalf("BundleContainsCert(bundle, local): %v", err)
	}
	if !hasLocal {
		t.Fatalf("expected generated bundle to contain local CA")
	}
	hasCorp, err := BundleContainsCert(paths.BundlePath, corpPath)
	if err != nil {
		t.Fatalf("BundleContainsCert(bundle, corp): %v", err)
	}
	if !hasCorp {
		t.Fatalf("expected generated bundle to contain pre-existing corp CA")
	}

	// Pre-existing corp bundle must NOT be mutated and must NOT contain the local CA.
	corpHasLocal, err := BundleContainsCert(corpPath, paths.CACert)
	if err != nil {
		t.Fatalf("BundleContainsCert(corp, local): %v", err)
	}
	if corpHasLocal {
		t.Fatalf("expected pre-existing corp bundle to remain untouched without local CA")
	}
}
