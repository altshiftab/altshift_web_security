package analysis

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"strings"

	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	"github.com/altshiftab/altshift_web_security/pkg/tls/connection_analysis/analysis/internal"
	"github.com/altshiftab/altshift_web_security/pkg/tls/connection_analysis/rule_id"
	"github.com/altshiftab/altshift_web_security/pkg/tls/observation"
	"github.com/altshiftab/utils_go/pkg/sarif"
)

const certificateKeyCheck = "certificate key"

// noCertificateReason tells why there is no certificate to look at. A server that speaks nothing older than
// TLS 1.3 shows it only in the session that is completed, so without one it had no chance to.
func noCertificateReason(result *observation.Observation) string {
	if session := result.Session; onlyTls13(result) && session != nil && !session.Established {
		return noSessionReason(session)
	}

	return "the server showed no certificate"
}

// analyzeCertificateKeys looks the keys of the server's certificates up among Debian's weak OpenSSL
// keys, and then in whichever other blocklists are given.
func analyzeCertificateKeys(
	result *observation.Observation,
	blocklists []compromised_key.Blocklist,
) []*sarif.Result {
	if len(result.LeafCertificates) == 0 {
		return []*sarif.Result{internal.MakeNotDeterminedResult(certificateKeyCheck, noCertificateReason(result))}
	}

	blocklists = append([]compromised_key.Blocklist{compromised_key.DebianOpenssl}, blocklists...)

	var compromised []string
	var unreadable int
	var unsupported int

	for _, leafCertificate := range result.LeafCertificates {
		certificate, err := x509.ParseCertificate(leafCertificate)
		if err != nil || certificate == nil {
			unreadable++

			continue
		}

		// Such a key is on no list, whether or not others hold it, so not finding it means nothing.
		if _, ok := compromised_key.KeyHash(certificate.PublicKey); !ok {
			unsupported++

			continue
		}

		if source, found := compromised_key.Find(certificate.PublicKey, blocklists...); found {
			compromised = append(
				compromised,
				fmt.Sprintf("SHA-256 fingerprint %x, known from %s", sha256.Sum256(leafCertificate), source),
			)
		}
	}

	var results []*sarif.Result

	if len(compromised) != 0 {
		finding := internal.WithMessage(
			internal.MakeResult(rule_id.CertificateKeyCompromised),
			fmt.Sprintf(
				"The server presents %d certificate(s) whose private key is publicly known: %s. Anyone holding it "+
					"can pose as the server to every client that trusts the certificate. Replacing the certificate "+
					"is not enough: the key has to be replaced too, and the certificate revoked.",
				len(compromised),
				strings.Join(compromised, "; "),
			),
		)
		results = append(results, internal.WithProperty(finding, "certificates", compromised))
	}

	if unreadable != 0 {
		results = append(
			results,
			internal.MakeNotDeterminedResult(
				certificateKeyCheck,
				fmt.Sprintf("%d of the server's certificates could not be read", unreadable),
			),
		)
	}

	if unsupported != 0 {
		results = append(
			results,
			internal.MakeNotDeterminedResult(
				certificateKeyCheck,
				fmt.Sprintf(
					"no list of compromised keys covers the key type of %d of the server's certificates",
					unsupported,
				),
			),
		)
	}

	return results
}
