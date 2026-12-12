package publish

import (
	"errors"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/held"
	"github.com/tilism-labs/tlmaccess/internal/client/kept"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
)

// A record joins the kept set or the keep queue before it is settled, so a keep that fails never loses a record that a host is
// judged by, and a cap or a failing store never stops a revocation. Each run that keeps the set takes the queue in first.

// keptOrQueued keeps took for status ([kept.Posted]) and queues it when that fails, and reports whether either held, which is
// when the caller may settle them.
func (p Publisher) keptOrQueued(owner, tenant string, took []*commonv1.Entry) bool {
	keepErr := kept.Posted(owner, tenant, took)
	if keepErr == nil {
		return true
	}
	if err := held.QueueKeep(owner, took); err != nil {
		say(p.Admin.Err, "this device could not add the records that it posted to the ones that tlmaccess status checks each server by, nor hold them to add later, so tlmaccess publish posts again those that it holds, and tlmaccess status does not judge the servers by the others: %v\n", errors.Join(keepErr, err))
		return false
	}
	say(p.Admin.Err, "this device could not add the records that it posted to the ones that tlmaccess status checks each server by, so it holds them and the next tlmaccess status or tlmaccess publish adds them: %v\n", keepErr)
	return true
}

// keepQueued drops each queued record once it is kept. A keep that fails leaves the queue for the next run and never stops
// the publish, because the records are posted and the queue holds them.
func (p Publisher) keepQueued(owner, tenant string) {
	q := p.readQueue(owner, tenant)
	if len(q.entries) == 0 {
		return
	}
	if err := kept.Posted(owner, tenant, q.entries); err != nil {
		say(p.Admin.Err, "this device still could not add the records that it posted to the ones that tlmaccess status checks each server by, so it holds them for the next run: %v\n", err)
		return
	}
	p.dropQueued(owner, q.ids)
}

// keepQueue's unread is what a file of the queue or its listing did not read, which leaves every host that the run judges
// unable to be checked, because the scope of what it lacks is unknown.
type keepQueue struct {
	entries []*commonv1.Entry
	ids     []string
	unread  bool
}

func (p Publisher) readQueue(owner, tenant string) keepQueue {
	recs, skipped, err := held.Queued(owner, tenant)
	if err != nil {
		say(p.Admin.Err, "this device could not read the records that it posted and holds to add to the ones that tlmaccess status checks each server by: %v\n", err)
		return keepQueue{unread: true}
	}
	q := keepQueue{unread: len(skipped) > 0}
	for _, f := range skipped {
		say(p.Admin.Err, "this device could not read the held file %s of the records that it posted: %v\n", canon.Quote([]byte(f.File)), f.Why)
	}
	for _, r := range recs {
		e, err := r.Entry()
		if err != nil {
			q.unread = true
			continue
		}
		q.entries, q.ids = append(q.entries, e), append(q.ids, r.ID)
	}
	return q
}

// queuedForStatus takes the keep queue into set so that no host is judged without a record that this device posted. The run
// saves set and drops the queue ([Publisher.dropQueued]) only once its keep of the set holds ([recordsCheck.keep]).
func (p Publisher) queuedForStatus(owner, tenant string, set *kept.Set) (q keepQueue, changed bool) {
	q = p.readQueue(owner, tenant)
	return q, set.TakePosted(tenant, q.entries)
}

// dropQueued takes ids out of the keep queue, once the kept set holds them. A drop that fails is said in 1 line and leaves the
// record queued, which the next run takes in again with no change.
func (p Publisher) dropQueued(owner string, ids []string) {
	for _, id := range ids {
		if err := held.DropQueued(owner, id); err != nil {
			say(p.Admin.Err, "this device could not drop the record %s from the ones that it holds to add to what tlmaccess status checks each server by: %v\n", id, err)
		}
	}
}
