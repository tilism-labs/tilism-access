package cahosted

import (
	"errors"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/ca"
	"github.com/tilism-labs/tilism-access/pkg/hostedca"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
)

func TestBinderAnswersABindJobWithABindingThatTheOwnersDeviceAccepts(t *testing.T) {
	nonce := make([]byte, hostedca.NonceLen)
	nonce[0] = 7
	job := func(edit func(j *cav1.BindJob)) *cav1.BindJob {
		j := &cav1.BindJob{Tenant: tenantN(1), AdminKeys: []string{lineN(adminA), lineN(adminB)}, Threshold: 1, Nonce: nonce}
		edit(j)
		return j
	}
	for _, row := range []struct {
		name  string
		job   *cav1.BindJob
		full  bool
		keyed bool
		want  error
	}{
		{"a job of a run", job(func(*cav1.BindJob) {}), false, true, nil},
		{"an anchor that holds the vendor relay key", job(func(j *cav1.BindJob) { j.AdminKeys = []string{lineN(adminA), lineN(vendorRelay)} }), false, false, ca.ErrBindRefused},
		{"the vendor tenant", job(func(j *cav1.BindJob) { j.Tenant = cav1.VendorTenant }), false, false, ca.ErrBindRefused},
		{"an anchor with a threshold of 0", job(func(j *cav1.BindJob) { j.Threshold = 0 }), false, false, ca.ErrBindRefused},
		{"a nonce of 31 bytes", job(func(j *cav1.BindJob) { j.Nonce = nonce[:31] }), false, false, ca.ErrBindRefused},
		{"a new tenant when the hosted CA holds all the current keys it may", job(func(*cav1.BindJob) {}), true, false, ca.ErrBindRefused},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _ := openStore(t, nil)
			if row.full {
				s.maxCurrent = 0
			}
			entry, err := NewBinder(s, signerN(vendorRelay), nil).Bind(t.Context(), row.job, epoch)
			if !errors.Is(err, row.want) {
				t.Fatalf("Bind = %v, want %v", err, row.want)
			}
			p, held := s.Pending(tenantN(1), epoch)
			if held != row.keyed {
				t.Fatalf("the store holds a pending key: %v, want %v", held, row.keyed)
			}
			if row.want != nil {
				return
			}
			run := hostedca.Run{Tenant: tenantN(1), AdminKeys: []string{lineN(adminB), lineN(adminA)}, AdminThreshold: 1, Nonce: [hostedca.NonceLen]byte(nonce)}
			b, err := hostedca.Check(t.Context(), newVerifier(t), signerN(vendorRelay).PublicKey(), run, entry.GetObject(), entry.GetSigs())
			if err != nil || b.RoutineCA != lineOf(p.Signer.PublicKey()) {
				t.Errorf("Check = %+v, %v; want the binding of the pending key %s", b, err, lineOf(p.Signer.PublicKey()))
			}
		})
	}
}
