package db

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"

	"github.com/ClickHouse/clickhouse-go/v2"
)

// chCAFileParam names a PEM CA bundle in a ClickHouse DSN that the server
// certificate must chain to. clickhouse-go has no such option (it checks only
// against the system roots, or not at all with skip_verify), and it sends an
// unknown parameter to the server as a query setting, so parseCHDSN takes it
// out before the driver parses the rest.
const chCAFileParam = "ca_file"

// parseCHDSN parses a clickhouse:// DSN, adding ca_file's CA as the only
// roots the server certificate is checked against.
func parseCHDSN(dsn string) (*clickhouse.Options, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		// url.Error carries the whole DSN, password included
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("parseCHDSN: invalid DSN: %w", err)
	}
	q := u.Query()
	hasCompress := q.Has("compress")
	files, ok := q[chCAFileParam]
	if ok && (len(files) != 1 || files[0] == "") {
		return nil, fmt.Errorf("parseCHDSN: %s must be given once, with a path", chCAFileParam)
	}
	if ok {
		q.Del(chCAFileParam)
		u.RawQuery = q.Encode()
		dsn = u.String()
	}
	opts, err := parseDriverDSN(dsn)
	if err != nil {
		return nil, err
	}
	if !hasCompress && opts.Protocol == clickhouse.Native && opts.Compression == nil {
		opts.Compression = &clickhouse.Compression{Method: clickhouse.CompressionLZ4}
	}
	if !ok {
		return opts, nil
	}
	switch {
	case opts.TLS == nil:
		return nil, fmt.Errorf("parseCHDSN: %s needs secure=true", chCAFileParam)
	case opts.TLS.InsecureSkipVerify:
		return nil, fmt.Errorf("parseCHDSN: %s and skip_verify contradict each other", chCAFileParam)
	}
	pem, err := os.ReadFile(files[0])
	if err != nil {
		return nil, fmt.Errorf("parseCHDSN: read %s: %w", chCAFileParam, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("parseCHDSN: %s %s: %w", chCAFileParam, files[0], errNoCACert)
	}
	opts.TLS.RootCAs = roots
	return opts, nil
}

var errNoCACert = errors.New("no PEM certificate")

func parseDriverDSN(dsn string) (*clickhouse.Options, error) {
	opts, err := clickhouse.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("parseCHDSN: %w", err)
	}
	return opts, nil
}
