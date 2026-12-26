package main

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	"github.com/altshiftab/altshift_web_security/pkg/tls/connection_analysis/rule_id"
)

func TestSplitTarget(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		target       string
		expectedHost string
		expectedPort int
		expectError  bool
	}{
		{name: "a bare host", target: "example.com", expectedHost: "example.com", expectedPort: 443},
		{name: "a host and a port", target: "example.com:8443", expectedHost: "example.com", expectedPort: 8443},
		{
			// A URL is a reasonable thing to paste out of a browser, and the
			// scheme and path are not part of a host.
			name:         "a url",
			target:       "https://example.com/a/path",
			expectedHost: "example.com",
			expectedPort: 443,
		},
		{
			name:         "a url with a port",
			target:       "https://example.com:8443/a/path",
			expectedHost: "example.com",
			expectedPort: 8443,
		},
		{name: "an ipv4 address", target: "192.0.2.1", expectedHost: "192.0.2.1", expectedPort: 443},
		{name: "an ipv4 address and a port", target: "192.0.2.1:8443", expectedHost: "192.0.2.1", expectedPort: 8443},
		{
			// A bare IPv6 address is full of colons, none of which introduces a
			// port.
			name:         "a bare ipv6 address",
			target:       "2001:db8::1",
			expectedHost: "2001:db8::1",
			expectedPort: 443,
		},
		{
			name:         "a bracketed ipv6 address and a port",
			target:       "[2001:db8::1]:8443",
			expectedHost: "2001:db8::1",
			expectedPort: 8443,
		},
		{
			name:         "a bracketed ipv6 address with no port",
			target:       "[2001:db8::1]",
			expectedHost: "2001:db8::1",
			expectedPort: 443,
		},
		{name: "surrounding space", target: "  example.com  ", expectedHost: "example.com", expectedPort: 443},
		{name: "nothing", target: "", expectError: true},
		{name: "only space", target: "   ", expectError: true},
		{name: "a port that is not a number", target: "example.com:https", expectError: true},
		{name: "a port outside the range", target: "example.com:70000", expectError: true},
		{name: "a port of zero", target: "example.com:0", expectError: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			host, port, err := splitTarget(testCase.target)

			if testCase.expectError {
				if err == nil {
					t.Fatalf("splitTarget(%q) = %q, %d, want an error", testCase.target, host, port)
				}

				return
			}

			if err != nil {
				t.Fatalf("splitTarget(%q) error = %v", testCase.target, err)
			}

			if host != testCase.expectedHost {
				t.Errorf("host = %q, want %q", host, testCase.expectedHost)
			}

			if port != testCase.expectedPort {
				t.Errorf("port = %d, want %d", port, testCase.expectedPort)
			}
		})
	}
}

// The subcommand's own declaration being wrong is a mistake in this program rather
// than in what a user typed, and Validate is what catches it before a parse that
// happens to reach it.
func TestSubcommandDeclarationsAreValid(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		subcommand *command
	}{
		{name: "headers", subcommand: newHeadersCommand()},
		{name: "tls", subcommand: newTlsCommand()},
		{name: "security-txt", subcommand: newSecurityTxtCommand()},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if err := testCase.subcommand.parser.Validate(); err != nil {
				t.Errorf("the %s parser's own declaration is wrong: %v", testCase.name, err)
			}
		})
	}
}

// The blocklist a user names has to reach the keys the server shows.
func TestRunTls_BadkeysBlocklist(t *testing.T) {
	t.Parallel()

	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	// The probe breaks off most of its handshakes, which the server would report one by one.
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)

	keyHash, ok := compromised_key.KeyHash(server.Certificate().PublicKey)
	if !ok {
		t.Fatal("the server's key cannot be hashed")
	}

	// An entry is the first 15 bytes of a key's hash and the number of the collection it is from.
	const entryHashSize = 15
	other := keyHash
	other[0] ^= 0xff

	directory := t.TempDir()
	writeList := func(name string, hash []byte) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, append(bytes.Clone(hash[:entryHashSize]), 1), 0o600); err != nil {
			t.Fatalf("os write file: %v", err)
		}

		return path
	}

	testCases := []struct {
		name        string
		blocklist   string
		expected    bool
		expectError bool
	}{
		{name: "no list"},
		{name: "a list that holds the key", blocklist: writeList("held.dat", keyHash[:]), expected: true},
		{name: "a list that does not", blocklist: writeList("other.dat", other[:])},
		{name: "a list that is not there", blocklist: filepath.Join(directory, "missing.dat"), expectError: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			settings := &tlsSettings{
				target:           server.Listener.Addr().String(),
				timeoutSeconds:   5,
				asJson:           true,
				badkeysBlocklist: testCase.blocklist,
			}

			err := runTls(t.Context(), settings, &out)
			if (err != nil) != testCase.expectError {
				t.Fatalf("runTls() = %v, want an error: %v", err, testCase.expectError)
			}
			if got := strings.Contains(out.String(), rule_id.CertificateKeyCompromised); got != testCase.expected {
				t.Errorf("the key was reported: %v, want %v", got, testCase.expected)
			}
		})
	}
}
