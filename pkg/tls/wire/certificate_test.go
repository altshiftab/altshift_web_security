package wire

import (
	"bytes"
	"testing"
)

func TestParseLeafCertificate(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		body        []byte
		expected    []byte
		expectError bool
	}{
		{name: "one certificate", body: []byte{0, 0, 5, 0, 0, 2, 'a', 'b'}, expected: []byte("ab")},
		{name: "the first of two", body: []byte{0, 0, 9, 0, 0, 2, 'a', 'b', 0, 0, 1, 'c'}, expected: []byte("ab")},
		{name: "no certificate", body: []byte{0, 0, 0}},
		{name: "nothing at all", expectError: true},
		{name: "a list cut short", body: []byte{0, 0, 9, 0, 0, 2, 'a', 'b'}, expectError: true},
		{name: "a certificate longer than its list", body: []byte{0, 0, 5, 0, 0, 3, 'a', 'b'}, expectError: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			leaf, err := ParseLeafCertificate(testCase.body)
			if (err != nil) != testCase.expectError {
				t.Fatalf("ParseLeafCertificate() error = %v, want error %v", err, testCase.expectError)
			}
			if !bytes.Equal(leaf, testCase.expected) {
				t.Errorf("ParseLeafCertificate() = %q, want %q", leaf, testCase.expected)
			}
		})
	}
}
