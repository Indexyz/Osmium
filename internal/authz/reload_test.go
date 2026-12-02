package authz

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// failingPersister rejects full-document saves; other methods are unused here.
type failingPersister struct {
	Persister
	err error
}

func (p failingPersister) SaveDocument(Document) error { return p.err }

// A reload whose persistence fails must not activate: otherwise the revision
// lives in memory only and silently reverts at the next restart.
func TestReloadFailsClosedWhenPersistenceFails(t *testing.T) {
	st := NewStore(mustParse(t, doc(`{"id":"g1","subjects":[{"user_id":"u-alice"}],"hosts":{"ids":["host-123"]},"logins":["ops"]}`)))
	before := st.Current()
	notified := 0
	st.OnChange(func(*Snapshot) { notified++ })
	st.SetPersister(failingPersister{err: errors.New("disk full")})

	if _, err := st.ReloadPreservingEnrolled(mustParse(t, doc(""))); err == nil {
		t.Fatal("reload succeeded although persistence failed")
	}
	if st.Current() != before || notified != 0 {
		t.Fatalf("failed reload was activated: revision %d -> %d, listeners notified %d times", before.Revision, st.Current().Revision, notified)
	}
}

func TestDiffReloadReportsRevertedObjects(t *testing.T) {
	file := doc(`{"id":"g-file","subjects":[{"user_id":"u-alice"}],"hosts":{"ids":["host-123"]},"logins":["ops"]}`)
	st := NewStore(mustParse(t, file))
	if _, _, err := st.DeleteGrant("g-file"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertGrant(Grant{ID: "g-api", Subjects: []SubjectSelector{{UserID: "u-bob"}}, Hosts: HostSelector{IDs: []string{"host-123"}}, Logins: []string{"ops"}}); err != nil {
		t.Fatal(err)
	}
	before := st.Current()
	merged, err := st.ReloadPreservingEnrolled(mustParse(t, file))
	if err != nil {
		t.Fatal(err)
	}
	d := DiffReload(before, merged)
	if !slices.Equal(d.GrantsAdded, []string{"g-file"}) || !slices.Equal(d.GrantsRemoved, []string{"g-api"}) || len(d.HostsAdded)+len(d.HostsRemoved) != 0 {
		t.Fatalf("diff = %+v", d)
	}
	if DiffReload(merged, merged).Empty() != true {
		t.Fatal("identical snapshots reported as different")
	}
}

type recordingPersister struct {
	Persister
	admins, disabled []SubjectSelector
	saves            int
}

func (p *recordingPersister) SaveAdminsAndDisabledUsers(admins, disabled []SubjectSelector) error {
	p.admins, p.disabled = admins, disabled
	p.saves++
	return nil
}

// With a persister, a file reload must not undo admin API changes: a grant
// removed through the API stays removed even though the file still has it,
// while admins and disabled_users follow the file.
func TestReloadAdminsAndDisabledKeepsAPIManagedPolicy(t *testing.T) {
	file := doc(`{"id":"g-file","subjects":[{"user_id":"u-alice"}],"hosts":{"ids":["host-123"]},"logins":["ops"]}`)
	st := NewStore(mustParse(t, file))
	p := &recordingPersister{}
	if _, _, err := st.DeleteGrant("g-file"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertGrant(Grant{ID: "g-api", Subjects: []SubjectSelector{{UserID: "u-bob"}}, Hosts: HostSelector{IDs: []string{"host-456"}}, Logins: []string{"ops"}}); err != nil {
		t.Fatal(err)
	}
	st.SetPersister(p)
	if d := st.Current().Check(bob, "host-456", "ops"); !d.Allowed {
		t.Fatalf("precondition: bob denied: %+v", d)
	}

	edited := strings.Replace(file, `"admins":[{"group":"admins"}]`, `"admins":[{"group":"new-admins"}],"disabled_users":[{"user_id":"u-bob"}]`, 1)
	snap, err := st.ReloadAdminsAndDisabled(mustParse(t, edited))
	if err != nil {
		t.Fatal(err)
	}
	if d := snap.Check(alice, "host-123", "ops"); d.Allowed {
		t.Fatal("reload restored a grant that was deleted through the API")
	}
	if d := snap.Check(bob, "host-456", "ops"); d.Allowed || d.Reason != "user_disabled" {
		t.Fatalf("disabled_users from file not applied: %+v", d)
	}
	doc := snap.Document()
	if len(doc.Grants) != 1 || doc.Grants[0].ID != "g-api" || len(doc.Hosts) != 2 {
		t.Fatalf("API-managed policy changed: grants=%+v hosts=%d", doc.Grants, len(doc.Hosts))
	}
	if len(doc.Admins) != 1 || doc.Admins[0].Group != "new-admins" {
		t.Fatalf("admins = %+v", doc.Admins)
	}
	if p.saves != 1 || len(p.admins) != 1 || len(p.disabled) != 1 {
		t.Fatalf("persisted admins=%+v disabled=%+v saves=%d", p.admins, p.disabled, p.saves)
	}
}
