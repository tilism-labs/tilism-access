package enrol

import (
	"strings"

	"github.com/tilism-labs/tilism-access/internal/hostanchor"
)

// TrustedEKIssuer is whether issuer, an enrol answer's `ek_issuer`, names a TPM that tilism trusts to keep a delegate key. It
// passes 1 `O=` that exactly matches a listed organization or, with no `O=`, 1 `CN=` that starts with a listed prefix, and
// anything else is refused. It is no attestation: a root that lies can print any issuer.
func TrustedEKIssuer(issuer string) bool {
	if !hostanchor.ValidIssuer(issuer) {
		return false
	}
	attrs, ok := issuerAttributes(issuer)
	if !ok {
		return false
	}
	if orgs := attrs["O"]; len(orgs) > 0 {
		return len(orgs) == 1 && trustedOrganization(orgs[0])
	}
	cns := attrs["CN"]
	return len(cns) == 1 && trustedCommonNamePrefix(cns[0])
}

// trustedOrganization is whether o is the `O=` of a TPM maker or cloud whose EK certificate is kept in the TPM's own NV storage
// or issued by the cloud's own CA.
func trustedOrganization(o string) bool {
	switch o {
	case "Infineon Technologies AG", "STMicroelectronics NV", "Nuvoton Technology Corporation", "Nationz Technologies Inc",
		"Nations Technologies Inc.", "NSING Technologies Pte. Ltd.", "Microsoft Corporation", "Google LLC", "Aliyun":
		return true
	}
	return false
}

// trustedCommonNamePrefix is whether cn, the `CN=` of an issuer with no `O=`, starts with the name of an Intel PTT chain or of
// Azure's virtual TPM CA.
func trustedCommonNamePrefix(cn string) bool {
	for _, prefix := range [...]string{"CSME ", "ODCA ", "Global Virtual TPM CA - "} {
		if strings.HasPrefix(cn, prefix) {
			return true
		}
	}
	return false
}

// issuerAttributes is the values of each attribute type in issuer, in order, with `\` escapes removed, split at an unescaped `,`
// or `+`. It returns false for an attribute with no `=` or no type, and for a `\` that ends the text.
func issuerAttributes(issuer string) (map[string][]string, bool) {
	attrs := map[string][]string{}
	var typ, value strings.Builder
	inValue, escaped := false, false
	finish := func() bool {
		if !inValue || typ.Len() == 0 {
			return false
		}
		attrs[typ.String()] = append(attrs[typ.String()], value.String())
		typ.Reset()
		value.Reset()
		inValue = false
		return true
	}
	for _, r := range issuer {
		part := &typ
		if inValue {
			part = &value
		}
		switch {
		case escaped:
			part.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == ',' || r == '+':
			if !finish() {
				return nil, false
			}
		case r == '=' && !inValue:
			inValue = true
		default:
			part.WriteRune(r)
		}
	}
	if escaped || !finish() {
		return nil, false
	}
	return attrs, true
}
