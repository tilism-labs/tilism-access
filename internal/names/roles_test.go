package names

import "testing"

func TestEveryRoleHasTypesWithCertificateTypesAndAllowsNoNilKey(t *testing.T) {
	for i, r := range []KeyRole{
		HostKey, ReportKey, FetcherKey, DelegateKey, FileCAKey, TPMCAKey, RelayKey, LoginKey, ReadKey, ReadKeyFile, AgentKey,
		SyncKey, OwnerKeyFile, OwnerSecurityKey, RecoveryKeyFile, AppKey, DeviceKey, SealKeyHolder, HandleKey, InviteKey, FIDOKey,
		ReleaseKey,
	} {
		if len(r.types) == 0 || r.Allows(nil) {
			t.Errorf("role %d of the table, of %v, has no type or allows a nil key", i, r.types)
		}
		for _, typ := range r.types {
			if certTypes[typ] == "" {
				t.Errorf("role %d of the table names %s, which has no certificate type", i, typ)
			}
		}
	}
}
