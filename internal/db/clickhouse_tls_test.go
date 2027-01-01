package db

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

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/stretchr/testify/require"
)

func writeCA(t *testing.T) (string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "ca.crt")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return path, cert
}

func TestParseCHDSN_CAFileVerifiesAgainstThatCA(t *testing.T) {
	path, cert := writeCA(t)
	opts, err := parseCHDSN("clickhouse://u:p%40ss@graph-clickhouse:9440/graph?secure=true&dial_timeout=5s&ca_file=" + path)
	require.NoError(t, err)
	require.NotNil(t, opts.TLS)
	require.False(t, opts.TLS.InsecureSkipVerify)
	want := x509.NewCertPool()
	want.AddCert(cert)
	require.True(t, want.Equal(opts.TLS.RootCAs), "the CA file is the only root")
	require.NotContains(t, opts.Settings, chCAFileParam, "ca_file is never sent to the server as a setting")
	require.Equal(t, 5*time.Second, opts.DialTimeout, "the other parameters still apply")
	require.Equal(t, "p@ss", opts.Auth.Password)
	require.Equal(t, []string{"graph-clickhouse:9440"}, opts.Addr)
}

func TestParseCHDSN_WithoutCAFileIsTheDriversParse(t *testing.T) {
	opts, err := parseCHDSN("clickhouse://u:p@ch:9440/graph?secure=true&skip_verify=true")
	require.NoError(t, err)
	require.True(t, opts.TLS.InsecureSkipVerify)
	require.Nil(t, opts.TLS.RootCAs)

	opts, err = parseCHDSN("clickhouse://u:p@ch:9000/graph")
	require.NoError(t, err)
	require.Nil(t, opts.TLS)
}

func TestParseCHDSN_Compression(t *testing.T) {
	path, _ := writeCA(t)
	for _, tc := range []struct {
		name, dsn string
		method    clickhouse.CompressionMethod
		absent    bool
	}{
		{"native default", "clickhouse://u:p@ch:9440/db?secure=true", clickhouse.CompressionLZ4, false},
		{"native with CA", "clickhouse://u:p@ch:9440/db?secure=true&ca_file=" + path, clickhouse.CompressionLZ4, false},
		{"false", "clickhouse://u:p@ch:9440/db?compress=false", 0, true},
		{"zero", "clickhouse://u:p@ch:9440/db?compress=0", 0, true},
		{"none", "clickhouse://u:p@ch:9440/db?compress=none", clickhouse.CompressionNone, false},
		{"zstd", "clickhouse://u:p@ch:9440/db?compress=zstd", clickhouse.CompressionZSTD, false},
		{"https", "https://u:p@ch:8443/db?secure=true", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := parseCHDSN(tc.dsn)
			require.NoError(t, err)
			if tc.absent {
				require.Nil(t, opts.Compression)
			} else {
				require.NotNil(t, opts.Compression)
				require.Equal(t, tc.method, opts.Compression.Method)
			}
		})
	}
}

func TestParseCHDSN_Refusals(t *testing.T) {
	path, _ := writeCA(t)
	notPEM := filepath.Join(t.TempDir(), "junk")
	require.NoError(t, os.WriteFile(notPEM, []byte("not a certificate"), 0o600))
	for name, dsn := range map[string]string{
		"ca_file without secure":    "clickhouse://u:p@ch:9440/graph?ca_file=" + path,
		"ca_file with skip_verify":  "clickhouse://u:p@ch:9440/graph?secure=true&skip_verify=true&ca_file=" + path,
		"empty ca_file":             "clickhouse://u:p@ch:9440/graph?secure=true&ca_file=",
		"ca_file twice":             "clickhouse://u:p@ch:9440/graph?secure=true&ca_file=" + path + "&ca_file=" + path,
		"missing file":              "clickhouse://u:p@ch:9440/graph?secure=true&ca_file=/nonexistent/ca.crt",
		"file holds no certificate": "clickhouse://u:p@ch:9440/graph?secure=true&ca_file=" + notPEM,
	} {
		_, err := parseCHDSN(dsn)
		require.Error(t, err, name)
	}
	_, err := parseCHDSN("clickhouse://u:secret-pw@ch:9x/graph?secure=true&ca_file=x")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret-pw", "a parse error never echoes the DSN")
}
