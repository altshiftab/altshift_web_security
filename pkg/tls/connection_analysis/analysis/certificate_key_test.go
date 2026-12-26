package analysis

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	"github.com/altshiftab/altshift_web_security/pkg/tls/connection_analysis/rule_id"
	"github.com/altshiftab/utils_go/pkg/sarif"
)

// debianPublicKey is the public half of rsa1024/ssl/le32/1-rnd.key in
// https://github.com/badkeys/debianopenssl.
const debianPublicKey = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCyxuehg/eg5At6HoGkD2S+GLQD6J0FahACHaT+9qJh2eHp3eVkwO0TK7dL9PIP+jBkG6us7w3CbYbnqtMskWO+9CYFhAC1kRa2KcbdhjfnfgxfhPFnwDUNl4R4V827/bTN3TW6DGbW68ws+LCK/WVqokg6UiGHo0lvXbUruFVyTQIDAQAB"

// issuerKey signs the certificates below. It is as good as any, and fixed so that they are too.
var issuerKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

var (
	soundCertificate  = mustCertificate(ed25519.NewKeyFromSeed([]byte("0123456789abcdef0123456789abcdef")).Public())
	debianCertificate = mustCertificate(mustPublicKey(debianPublicKey))
)

func mustPublicKey(encoded string) any {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		panic(err)
	}
	key, err := x509.ParsePKIXPublicKey(data)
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
		blocklists   []compromised_key.Blocklist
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
			name:         "no certificate is not a pass",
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
