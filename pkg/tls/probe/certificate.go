package probe

import (
	"maps"
	"slices"
	"sync"

	"github.com/altshiftab/altshift_web_security/pkg/tls/cipher_suite"
	"github.com/altshiftab/altshift_web_security/pkg/tls/wire"
)

// certificateCollector gathers the certificates a server shows as its own over the handshakes of a run.
//
// Every handshake below TLS 1.3 carries one in the clear, so enumerating the cipher suites draws out the
// certificate of each kind of key the server has.
type certificateCollector struct {
	mutex sync.Mutex
	// certificates are the distinct ones seen, keyed by their DER.
	certificates map[string]struct{}
	// read has the kinds of key whose certificate was in a handshake that called for one, and whether
	// it could be read in any of them.
	read map[cipher_suite.Authentication]bool
}

func newCertificateCollector() *certificateCollector {
	return &certificateCollector{
		certificates: map[string]struct{}{},
		read:         map[cipher_suite.Authentication]bool{},
	}
}

func (collector *certificateCollector) add(certificate []byte) {
	if len(certificate) == 0 {
		return
	}

	collector.mutex.Lock()
	defer collector.mutex.Unlock()

	collector.certificates[string(certificate)] = struct{}{}
}

// addFlight takes the certificate out of what a server answered a hello with. One that is missing, as
// where the server stopped partway, is no reason to fail the handshake: what was negotiated is known
// all the same.
func (collector *certificateCollector) addFlight(flight *wire.Flight) {
	if flight == nil || flight.ServerHello == nil || flight.Alert.Fatal() {
		return
	}

	// TLS 1.3 sends it encrypted.
	if flight.ServerHello.Version >= wire.VersionTls13 {
		return
	}

	suite := cipher_suite.ById(flight.ServerHello.CipherSuite)
	if suite == nil || suite.Authentication == cipher_suite.AuthenticationAnonymous {
		return
	}

	certificate, err := wire.ParseLeafCertificate(flight.CertificateBytes)
	read := err == nil && len(certificate) != 0

	if read {
		collector.add(certificate)
	}

	collector.mutex.Lock()
	defer collector.mutex.Unlock()

	collector.read[suite.Authentication] = collector.read[suite.Authentication] || read
}

// leafCertificates returns the certificates in an order that does not depend on which handshake
// finished first.
func (collector *certificateCollector) leafCertificates() [][]byte {
	collector.mutex.Lock()
	defer collector.mutex.Unlock()

	var certificates [][]byte
	for _, certificate := range slices.Sorted(maps.Keys(collector.certificates)) {
		certificates = append(certificates, []byte(certificate))
	}

	return certificates
}

// missed names the kinds of key the server has a certificate for that no handshake got to show.
func (collector *certificateCollector) missed() []string {
	collector.mutex.Lock()
	defer collector.mutex.Unlock()

	var missed []string
	for authentication, read := range collector.read {
		if !read {
			missed = append(missed, string(authentication))
		}
	}

	slices.Sort(missed)

	return missed
}
