package probe

import (
	"slices"
	"testing"

	"github.com/altshiftab/altshift_web_security/pkg/tls/wire"
)

func TestCertificateCollector(t *testing.T) {
	t.Parallel()

	const (
		ecdheRsa   = 0xc02f
		ecdheEcdsa = 0xc02b
		dhAnon     = 0x0034
		tls13      = 0x1301
	)

	// message is a Certificate message holding one certificate of four bytes.
	message := func(certificate string) []byte {
		return append([]byte{0, 0, 7, 0, 0, 4}, certificate...)
	}
	flight := func(version uint16, suite uint16, certificateMessage []byte) *wire.Flight {
		return &wire.Flight{
			ServerHello:      &wire.ServerHello{Version: version, CipherSuite: suite},
			CertificateBytes: certificateMessage,
		}
	}

	testCases := []struct {
		name           string
		flights        []*wire.Flight
		expected       []string
		expectedMissed []string
	}{
		{name: "nothing", flights: []*wire.Flight{nil, {}}},
		{
			name: "one of each kind, each seen twice",
			flights: []*wire.Flight{
				flight(wire.VersionTls12, ecdheRsa, message("rsa1")),
				flight(wire.VersionTls12, ecdheEcdsa, message("ecc1")),
				flight(wire.VersionTls10, ecdheRsa, message("rsa1")),
				flight(wire.VersionTls12, ecdheEcdsa, message("ecc1")),
			},
			expected: []string{"ecc1", "rsa1"},
		},
		{
			name: "one kind never gets to be shown",
			flights: []*wire.Flight{
				flight(wire.VersionTls12, ecdheRsa, nil),
				flight(wire.VersionTls12, ecdheEcdsa, message("ecc1")),
				flight(wire.VersionTls12, ecdheRsa, message("rsa1")[:7]),
			},
			expected:       []string{"ecc1"},
			expectedMissed: []string{"RSA"},
		},
		{
			name: "one handshake cut short is made up for by another",
			flights: []*wire.Flight{
				flight(wire.VersionTls12, ecdheRsa, message("rsa1")),
				flight(wire.VersionTls12, ecdheRsa, nil),
			},
			expected: []string{"rsa1"},
		},
		{
			name:           "an empty list where a certificate was called for",
			flights:        []*wire.Flight{flight(wire.VersionTls12, ecdheRsa, []byte{0, 0, 0})},
			expectedMissed: []string{"RSA"},
		},
		{
			name: "handshakes that show none",
			flights: []*wire.Flight{
				flight(wire.VersionTls13, tls13, nil),
				flight(wire.VersionTls12, dhAnon, nil),
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			collector := newCertificateCollector()
			for _, flight := range testCase.flights {
				collector.addFlight(flight)
			}

			var got []string
			for _, certificate := range collector.leafCertificates() {
				got = append(got, string(certificate))
			}
			if !slices.Equal(got, testCase.expected) {
				t.Errorf("leafCertificates() = %q, want %q", got, testCase.expected)
			}
			if missed := collector.missed(); !slices.Equal(missed, testCase.expectedMissed) {
				t.Errorf("missed() = %q, want %q", missed, testCase.expectedMissed)
			}
		})
	}
}
