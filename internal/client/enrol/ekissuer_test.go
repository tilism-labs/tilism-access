package enrol

import (
	"strings"
	"testing"
)

func TestTrustedEKIssuerTrustsOnlyTheListedIssuers(t *testing.T) {
	organizations := []string{"Infineon Technologies AG", "STMicroelectronics NV", "Nuvoton Technology Corporation", "Nationz Technologies Inc",
		"Nations Technologies Inc.", "NSING Technologies Pte. Ltd.", "Microsoft Corporation", "Google LLC", "Aliyun"}
	tests := []struct {
		name   string
		issuer string
		want   bool
	}{
		{"an Infineon CA as the certificate prints it", "CN=Infineon OPTIGA(TM) RSA Manufacturing CA 034,O=Infineon Technologies AG,C=DE", true},
		{"a CN of Intel PTT, which has no O", "CN=CSME ADL PTT  01SVN", true},
		{"a CN of the other Intel chain", "CN=ODCA CA1", true},
		{"a CN of Azure's virtual TPM CA", "CN=Global Virtual TPM CA - 01", true},
		{"an O with an escaped comma that is not listed", `CN=x,O=Infineon Technologies AG\,Evil`, false},
		{"an empty issuer, a certificate that names none", "", false},
		{"swtpm's CA", "CN=swtpm-localca", false},
		{"an O that is not listed", "CN=CSME ADL PTT  01SVN,O=Evil Corp", false},
		{"older Intel PTT, whose certificate the host does not read", "CN=Intel PTT EK,O=Intel Corporation", false},
		{"an O in another case", "O=infineon technologies ag", false},
		{"an O with more after a listed one", "O=Infineon Technologies AG Evil", false},
		{"2 Os, 1 of them listed", "O=Infineon Technologies AG,O=Evil Corp", false},
		{"a CN that is only the prefix's start", "CN=CSMEvil", false},
		{"a CN that has the prefix inside it", "CN=Evil CSME ADL", false},
		{"2 CNs, with no O", "CN=CSME one,CN=evil", false},
		{"a listed O hidden in an escaped CN, which a Contains would take", `CN=swtpm\,O=Infineon Technologies AG`, false},
		{"a text with no attribute type", "Infineon Technologies AG", false},
		{"an attribute with no type", "=Infineon Technologies AG", false},
		{"a backslash that ends the text", `O=Infineon Technologies AG\`, false},
		{"a newline after a listed O", "O=Infineon Technologies AG\n", false},
		{"a text over the cap", "O=" + strings.Repeat("a", 1100), false},
	}
	for _, o := range organizations {
		tests = append(tests, struct {
			name   string
			issuer string
			want   bool
		}{"the listed O " + o, "CN=A CA,O=" + o + ",C=XX", true})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := TrustedEKIssuer(tc.issuer); got != tc.want {
				t.Errorf("TrustedEKIssuer(%q) = %v, want %v", tc.issuer, got, tc.want)
			}
		})
	}
}
