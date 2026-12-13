package fingerprint

import (
	"crypto/tls"

	"github.com/p4gefau1t/trojan-go/log"
)

func ParseCipher(s []string) []uint16 {
	all := tls.CipherSuites()
	var result []uint16
	for _, name := range s {
		found := false
		for _, suite := range all {
			if suite.Name == name {
				result = append(result, suite.ID)
				found = true
				break
			}
		}
		if !found {
			log.Warn("invalid cipher suite", name, "skipped")
		}
	}
	return result
}
