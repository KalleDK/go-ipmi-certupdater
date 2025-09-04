package certupdater

import (
	"crypto/x509"
	"encoding/pem"
	"os"
)

func LoadCertificate(filename string) (*x509.Certificate, error) {
	cert_pem, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	cert_der, _ := pem.Decode(cert_pem)

	cert, err := x509.ParseCertificate(cert_der.Bytes)
	if err != nil {
		return nil, err
	}
	return cert, nil
}
