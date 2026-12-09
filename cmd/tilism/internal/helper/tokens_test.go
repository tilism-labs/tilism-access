package helper

import "testing"

func TestAnAudienceIsShownOnlyWhenItsURLIsAnOriginInItsOneSpelling(t *testing.T) {
	const tenant, pin = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", "sha256:" +
		"abababababababababababababababababababababababababababababababab"
	for _, row := range []struct {
		url string
		ok  bool
	}{
		{"https://coordinator.example.com:8443", true},
		{"https://coordinator.example.com\tx", false},
		{"https://coordinator.example.com x", false},
		{"https://coordinator.example.@com:8443", false},
		{"https://Coordinator.example.com", false},
	} {
		_, rows, err := audience("tlmaccess-call", tenant+" "+row.url+" "+pin)
		if (err == nil) != row.ok || (row.ok && (len(rows) == 0 || rows[0].Value != row.url)) {
			t.Errorf("%q: rows %v, err %v", row.url, rows, err)
		}
	}
}
