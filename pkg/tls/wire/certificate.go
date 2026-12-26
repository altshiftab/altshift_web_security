package wire

import (
	"fmt"
)

// ParseLeafCertificate reads the server's own certificate, in DER, out of the body of a Certificate
// message as TLS 1.2 and older have it. Those that follow it are its issuers'. It returns nothing for a
// message that carries no certificate.
func ParseLeafCertificate(body []byte) ([]byte, error) {
	certificates, err := NewReader(body).Uint24LengthPrefixed()
	if err != nil {
		return nil, fmt.Errorf("uint24 length prefixed (certificate list): %w", err)
	}

	if certificates.Empty() {
		return nil, nil
	}

	leaf, err := certificates.Uint24LengthPrefixed()
	if err != nil {
		return nil, fmt.Errorf("uint24 length prefixed (certificate): %w", err)
	}

	return leaf.Rest(), nil
}
