package analysis

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	"github.com/altshiftab/altshift_web_security/pkg/tls/connection_analysis/rule_id"
	"github.com/altshiftab/altshift_web_security/pkg/tls/observation"
	"github.com/altshiftab/altshift_web_security/pkg/tls/wire"
	"github.com/altshiftab/utils_go/pkg/sarif"
)

// debianPublicKey is the public half of rsa1024/ssl/le32/1-rnd.key in
// https://github.com/badkeys/debianopenssl.
const debianPublicKey = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCyxuehg/eg5At6HoGkD2S+GLQD6J0FahACHaT+9qJh2eHp3eVkwO0TK7dL9PIP+jBkG6us7w3CbYbnqtMskWO+9CYFhAC1kRa2KcbdhjfnfgxfhPFnwDUNl4R4V827/bTN3TW6DGbW68ws+LCK/WVqokg6UiGHo0lvXbUruFVyTQIDAQAB"

const (
	ecdsaPublicKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcBkPZBdrSWuVYY9jcaJD+QeLO7SExz8+WaQEeMCJ/q5cj/R0y7Z4IcqRQnPXrue+JicrWth5I2oIXI5XXH8y8A=="
	// ed448CertificateData is a certificate for a key of a type that neither x509 nor any list knows.
	ed448CertificateData = "MIIBbDCB7aADAgECAhQBQ9/trtNQnyVAjL1fTucUrM8eIjAFBgMrZXEwFzEVMBMGA1UEAwwMZXhhbXBsZS50ZXN0MB4XDTI2MTIyNjEyNTUzNVoXDTM2MTIyMzEyNTUzNVowFzEVMBMGA1UEAwwMZXhhbXBsZS50ZXN0MEMwBQYDK2VxAzoATrfJ+BWfEEwQRrdWFCcs8H4hDVeNhdbujNGpO1rZuVZcsEq69CgXON8noy3taiyS99veGxiNzsyAozIwMDAdBgNVHQ4EFgQUNwOo0RJCKaTnq9aV7jdWfsWp7cMwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXEDcwCCg6RQnKpL1i7spziJBYfFmXSCBnUlBqRA/pf3RAviRwYXhVv/I577ji/0tOnAxhO4swh64N2HCAB1KR+tCqfxaMzE5KSASEUswBA4z7NYFolhLIi/YhO1e4Fgi0hq70e0eJjGWAcEIU0Vw/5ByGj7MwA="
)

// everyKey is a blocklist that knows every key it is asked for.
type everyKey struct{}

func (everyKey) Lookup([sha256.Size]byte) (string, bool) { return "a list of every key", true }

// issuerKey signs the certificates below. It is as good as any, and fixed so that they are too.
var issuerKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

var (
	soundCertificate  = mustCertificate(ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef")).Public())
	debianCertificate = mustCertificate(mustPublicKey(debianPublicKey))
	ecdsaCertificate  = mustCertificate(mustPublicKey(ecdsaPublicKey))
	ed448Certificate  = mustDecode(ed448CertificateData)
)

func mustDecode(encoded string) []byte {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		panic(err)
	}

	return data
}

func mustPublicKey(encoded string) any {
	key, err := x509.ParsePKIXPublicKey(mustDecode(encoded))
	if err != nil {
		panic(err)
	}

	return key
}

func mustCertificate(publicKey any) []byte {
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.test"}}

	certificate, err := x509.CreateCertificate(nil, template, template, publicKey, issuerKey)
	if err != nil {
		panic(err)
	}

	return certificate
}

// oneKey is a blocklist that knows a single key.
type oneKey [sha256.Size]byte

func (k oneKey) Lookup(keyHash [sha256.Size]byte) (string, bool) {
	return "a test list", keyHash == k
}

func TestAnalyzeCertificateKeys(t *testing.T) {
	t.Parallel()

	certificate, err := x509.ParseCertificate(soundCertificate)
	if err != nil {
		t.Fatalf("x509 parse certificate: %v", err)
	}
	soundKeyHash, ok := compromised_key.KeyHash(certificate.PublicKey)
	if !ok {
		t.Fatal("the key of the sound certificate cannot be hashed")
	}

	testCases := []struct {
		name         string
		certificates [][]byte
		// session is that of a server that speaks only TLS 1.3; without one, the server speaks more.
		session    *observation.Session
		blocklists []compromised_key.Blocklist
		// expected are the rules reported, and expectedText what the first says, among other things.
		expected     []string
		expectedText []string
	}{
		{name: "a sound key", certificates: [][]byte{soundCertificate}},
		{
			name:         "a debian key behind a sound one",
			certificates: [][]byte{soundCertificate, debianCertificate},
			expected:     []string{rule_id.CertificateKeyCompromised},
			expectedText: []string{"1 certificate(s)", "CVE-2008-0166"},
		},
		{
			name:         "a key on a list the caller gave",
			certificates: [][]byte{soundCertificate, debianCertificate},
			blocklists:   []compromised_key.Blocklist{oneKey(soundKeyHash)},
			expected:     []string{rule_id.CertificateKeyCompromised},
			expectedText: []string{"2 certificate(s)", "a test list", "CVE-2008-0166"},
		},
		{
			name:         "an ecdsa key is looked up too",
			certificates: [][]byte{ecdsaCertificate},
			blocklists:   []compromised_key.Blocklist{everyKey{}},
			expected:     []string{rule_id.CertificateKeyCompromised},
			expectedText: []string{"a list of every key"},
		},
		{
			name:         "a key of a type no list covers is not a pass",
			certificates: [][]byte{soundCertificate, ed448Certificate},
			expected:     []string{rule_id.CheckNotDetermined},
			expectedText: []string{"key type of 1 of the server's certificates"},
		},
		{
			name:         "no certificate is not a pass",
			expected:     []string{rule_id.CheckNotDetermined},
			expectedText: []string{"showed no certificate"},
		},
		{
			name:         "nor is a tls 1.3 session that failed, which is what there is to tell",
			session:      &observation.Session{Error: "the connection budget was exhausted"},
			expected:     []string{rule_id.CheckNotDetermined},
			expectedText: []string{"the connection budget was exhausted"},
		},
		{
			name:         "nor one that failed without saying why",
			session:      &observation.Session{},
			expected:     []string{rule_id.CheckNotDetermined},
			expectedText: []string{"no session could be established"},
		},
		{
			name:         "a tls 1.3 session without a certificate",
			session:      &observation.Session{Established: true},
			expected:     []string{rule_id.CheckNotDetermined},
			expectedText: []string{"showed no certificate"},
		},
		{
			name:         "an unreadable certificate is not a pass, nor does it hide the others",
			certificates: [][]byte{[]byte("not a certificate"), debianCertificate},
			expected:     []string{rule_id.CertificateKeyCompromised, rule_id.CheckNotDetermined},
			expectedText: []string{"1 certificate(s)"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			observed := cleanObservation()
			observed.LeafCertificates = testCase.certificates
			if testCase.session != nil {
				observed.Versions = []*observation.Version{
					refusedVersion(wire.VersionTls12),
					acceptedVersion(wire.VersionTls13, 0x1302),
				}
				observed.Session = testCase.session
			}

			results := analyzeCertificateKeys(observed, testCase.blocklists)

			ids := ruleIds(&sarif.Run{Results: results})
			if strings.Join(ids, ",") != strings.Join(testCase.expected, ",") {
				t.Fatalf("analyzeCertificateKeys() = %v, want %v", ids, testCase.expected)
			}

			for _, text := range testCase.expectedText {
				if !strings.Contains(results[0].Message.Text, text) {
					t.Errorf("message = %q, want it to hold %q", results[0].Message.Text, text)
				}
			}
		})
	}
}

func TestAnalyzeConnection_LooksKeysUp(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		certificate []byte
		blocklists  []compromised_key.Blocklist
		expected    bool
	}{
		{name: "among debian's, unasked", certificate: debianCertificate, expected: true},
		{name: "a sound key", certificate: soundCertificate},
		{
			name:        "in the lists given",
			certificate: soundCertificate,
			blocklists:  []compromised_key.Blocklist{everyKey{}},
			expected:    true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			observed := cleanObservation()
			observed.LeafCertificates = [][]byte{testCase.certificate}

			run, err := AnalyzeConnection(observed, testCase.blocklists...)
			if err != nil {
				t.Fatalf("AnalyzeConnection() = %v, want nil", err)
			}
			if got := slices.Contains(ruleIds(run), rule_id.CertificateKeyCompromised); got != testCase.expected {
				t.Errorf("AnalyzeConnection() reported %v, want the key among them: %v", ruleIds(run), testCase.expected)
			}
		})
	}
}
