// Package certupdater provides a Redfish/IPMI client for querying and
// uploading TLS certificates to BMC (Baseboard Management Controller)
// devices, as well as helpers for loading local certificate files.
package certupdater

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// LoadCertificate reads a PEM-encoded certificate from filename and returns
// the parsed x509.Certificate. It returns an error if the file cannot be
// read, if no PEM block is found, or if the certificate cannot be parsed.
func LoadCertificate(filename string) (*x509.Certificate, error) {
	cert_pem, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	cert_der, _ := pem.Decode(cert_pem)
	if cert_der == nil {
		return nil, fmt.Errorf("no PEM block found in %s", filename)
	}

	cert, err := x509.ParseCertificate(cert_der.Bytes)
	if err != nil {
		return nil, err
	}
	return cert, nil
}
