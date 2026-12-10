package service

import (
	"testing"

	"github.com/lkarlslund/veksel/pkg/authz"
	"github.com/lkarlslund/veksel/pkg/model"
)

// An administrator's folder list holds their own folders and folders shared
// with them, not every mailbox the administrative role can reach.
func TestAdministratorListsOnlyOwnAndSharedFolders(t *testing.T) {
	_, ts, _ := testMailService(t)
	policies := model.NewPolicyStore(ts)
	if _, err := policies.Create(t.Context(), model.PolicyBinding{
		Principal: model.PrincipalRef{Kind: model.PrincipalUser, ID: "alice"},
		Resource:  model.ResourceRef{Kind: model.ResourceSystem, ID: model.SystemResourceID},
		Effect:    model.EffectAllow, RoleID: authz.RoleSystemAdmin, Inheritance: model.InheritanceSubtree, GrantedBy: "test",
	}); err != nil {
		t.Fatal(err)
	}
	space := NewFolderSpace(ts, authz.New(ts))
	alice := UserAccess("alice", "test")
	bobInbox := model.InboxFolderID("bob")
	if _, err := space.GetFolder(t.Context(), alice, bobInbox); err != nil {
		t.Fatalf("administrator lost access to bob's inbox: %v", err)
	}
	owners := func() map[string]bool {
		folders, err := space.ListFolders(t.Context(), alice, FolderQuery{})
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, folder := range folders {
			seen[folder.UserID+":"+folder.ID] = true
			seen[folder.UserID] = true
		}
		return seen
	}
	if seen := owners(); seen["bob"] || !seen["alice"] {
		t.Fatalf("administrator lists %v, want only alice's folders", seen)
	}
	if _, err := policies.Create(t.Context(), model.PolicyBinding{
		Principal: model.PrincipalRef{Kind: model.PrincipalUser, ID: "alice"},
		Resource:  model.ResourceRef{Kind: model.ResourceFolder, ID: bobInbox},
		Effect:    model.EffectAllow, RoleID: authz.RoleFolderViewer, Inheritance: model.InheritanceSelf, GrantedBy: "bob",
	}); err != nil {
		t.Fatal(err)
	}
	if seen := owners(); !seen["bob:"+bobInbox] {
		t.Fatal("a folder shared with the administrator is not listed")
	}
}
