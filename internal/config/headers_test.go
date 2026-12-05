package config

import "testing"

func TestHeadersFingerprintIsStableAndRouteSpecific(t *testing.T) {
	if got := HeadersFingerprint(nil); got != "" {
		t.Errorf("nil headers fingerprint = %q, want empty", got)
	}
	if got := HeadersFingerprint(Headers{}); got != "" {
		t.Errorf("empty headers fingerprint = %q, want empty", got)
	}

	a := HeadersFingerprint(Headers{"X-Route": "gateway-a", "X-Project": "ops"})
	b := HeadersFingerprint(Headers{"x-project": "ops", "x-route": "gateway-a"})
	if a == "" || a != b {
		t.Errorf("fingerprint should ignore map order and header-name case: %q != %q", a, b)
	}
	if got := HeadersFingerprint(Headers{"X-Route": "gateway-b", "X-Project": "ops"}); got == a {
		t.Error("different routing header values must have different fingerprints")
	}
	if HeadersFingerprint(Headers{"a": "bc"}) == HeadersFingerprint(Headers{"ab": "c"}) {
		t.Error("length-prefixed fields must avoid ambiguous concatenations")
	}
}

func TestSensitiveHeaderNameRedactsCredentialMarkers(t *testing.T) {
	for _, name := range []string{
		"X-Gateway-Credential",
		"X-Bearer-Token",
		"X-Session-ID",
		"X-JWT",
		"X-Passwd",
	} {
		t.Run(name, func(t *testing.T) {
			if !SensitiveHeaderName(name) {
				t.Errorf("SensitiveHeaderName(%q) = false, want true", name)
			}
		})
	}
	if SensitiveHeaderName("X-Proxy-Project") {
		t.Error("SensitiveHeaderName(X-Proxy-Project) = true, want false")
	}
}
