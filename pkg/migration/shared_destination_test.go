package migration

import (
	"testing"

	"github.com/lkarlslund/veksel/pkg/authz"
	"github.com/lkarlslund/veksel/pkg/model"
	"github.com/lkarlslund/veksel/pkg/service"
	"github.com/lkarlslund/veksel/pkg/store"
	"github.com/lkarlslund/veksel/pkg/store/jsonstore"
)

// An account with access to another mailbox sees that mailbox's folders, but
// an import into the account must never pick them as its destination.
func TestImportIgnoresFoldersSharedWithTheDestination(t *testing.T) {
	backend, err := jsonstore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	ts := model.NewTypedStore(backend, store.BackendJSON)
	for _, namespace := range []string{model.NSUsers, model.NSFolders, model.NSItems, model.NSRoles, model.NSGroups, model.NSPolicyBindings, model.NSPolicyIndexes} {
		if err := ts.EnsureNamespace(t.Context(), namespace); err != nil {
			t.Fatal(err)
		}
	}
	for _, user := range []string{"alice", "bob"} {
		if err := ts.UserStore().Create(t.Context(), user, user, "secret"); err != nil {
			t.Fatal(err)
		}
		if err := ts.FolderStore().CreateForUser(t.Context(), user); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := model.NewPolicyStore(ts).Create(t.Context(), model.PolicyBinding{
		Principal: model.PrincipalRef{Kind: model.PrincipalUser, ID: "alice"},
		Resource:  model.ResourceRef{Kind: model.ResourceFolder, ID: model.InboxFolderID("bob")},
		Effect:    model.EffectAllow, RoleID: authz.RoleFolderViewer, Inheritance: model.InheritanceSubtree, GrantedBy: "bob",
	}); err != nil {
		t.Fatal(err)
	}
	space := service.NewFolderSpace(ts, authz.New(ts))
	jobs, err := NewStore(t.Context(), backend)
	if err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(jobs, space)
	access := service.UserAccess("alice", "test")

	visible, err := space.ListFolders(t.Context(), access, service.FolderQuery{})
	if err != nil {
		t.Fatal(err)
	}
	sharedVisible := false
	for _, folder := range visible {
		sharedVisible = sharedVisible || folder.ID == model.InboxFolderID("bob")
	}
	if !sharedVisible {
		t.Fatal("fixture: bob's inbox is not visible to alice")
	}
	own, err := runner.ownFolders(t.Context(), access, service.FolderQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, folder := range own {
		if folder.UserID != "alice" {
			t.Fatalf("destination folders include %s of %s", folder.Path, folder.UserID)
		}
	}

	// A folder map pointing into the shared mailbox, as an earlier run
	// could have saved, is not reused.
	job, err := jobs.Create(t.Context(), Job{OwnerID: "alice", DestinationID: "alice", SourceType: "fake",
		FolderMap: map[string]string{"remote-inbox": model.InboxFolderID("bob")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Run(t.Context(), job.ID, &specialFolderSource{}); err != nil {
		t.Fatal(err)
	}
	completed, err := jobs.Get(t.Context(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := completed.FolderMap["remote-inbox"]; got != model.InboxFolderID("alice") {
		t.Fatalf("inbox mapped to %q, want alice's inbox", got)
	}
}
