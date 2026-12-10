package app

import (
	"net/http"
	"testing"
)

func TestSystemAdministratorsGrantChangeAndRevoke(t *testing.T) {
	f := newDomainAdminFixture(t)
	list := func() map[string]string { return administratorRoles(t, f, f.owner, f.ownerTok) }
	if roles := list(); roles["owner"] != "owner" || len(roles) != 1 {
		t.Fatalf("initial administrators = %v", roles)
	}

	// The only owner can neither step down nor be removed.
	f.expect(t, f.owner, f.ownerTok, http.MethodPut, "/api/v1/admin/administrators/owner", `{"role":"admin"}`, http.StatusConflict)
	f.expect(t, f.owner, f.ownerTok, http.MethodDelete, "/api/v1/admin/administrators/owner", "", http.StatusConflict)
	f.expect(t, f.owner, f.ownerTok, http.MethodPut, "/api/v1/admin/administrators/alice", `{"role":"root"}`, http.StatusBadRequest)
	f.expect(t, f.owner, f.ownerTok, http.MethodPut, "/api/v1/admin/administrators/nobody", `{"role":"admin"}`, http.StatusNotFound)

	// A delegated domain administrator cannot assign installation roles.
	f.expect(t, f.dana, f.danaTok, http.MethodPut, "/api/v1/admin/administrators/dana", `{"role":"owner"}`, http.StatusForbidden)

	f.expect(t, f.owner, f.ownerTok, http.MethodPut, "/api/v1/admin/administrators/alice", `{"role":"admin"}`, http.StatusOK)
	if roles := list(); roles["alice"] != "admin" {
		t.Fatalf("after granting admin = %v", roles)
	}
	// An administrator, unlike an owner, cannot assign roles.
	alice, aliceTok := loginAs(t, f.server, "alice")
	f.expect(t, alice, aliceTok, http.MethodGet, "/api/v1/admin/administrators", "", http.StatusOK)
	f.expect(t, alice, aliceTok, http.MethodPut, "/api/v1/admin/administrators/alice", `{"role":"owner"}`, http.StatusForbidden)

	// Promoting replaces the role rather than stacking a second one.
	f.expect(t, f.owner, f.ownerTok, http.MethodPut, "/api/v1/admin/administrators/alice", `{"role":"owner"}`, http.StatusOK)
	if roles := list(); roles["alice"] != "owner" || len(roles) != 2 {
		t.Fatalf("after promoting = %v", roles)
	}

	// With a second owner, the first can hand over and lose all authority.
	f.expect(t, alice, aliceTok, http.MethodDelete, "/api/v1/admin/administrators/owner", "", http.StatusNoContent)
	if roles := administratorRoles(t, f, alice, aliceTok); roles["owner"] != "" || roles["alice"] != "owner" {
		t.Fatalf("after handing over = %v", roles)
	}
	f.expect(t, f.owner, f.ownerTok, http.MethodGet, "/api/v1/admin/administrators", "", http.StatusForbidden)
	f.expect(t, alice, aliceTok, http.MethodDelete, "/api/v1/admin/administrators/owner", "", http.StatusNotFound)
	f.expect(t, alice, aliceTok, http.MethodDelete, "/api/v1/admin/administrators/alice", "", http.StatusConflict)
}

// administratorRoles maps each administrator to its role, as client sees it.
func administratorRoles(t *testing.T, f domainAdminFixture, client *http.Client, csrf string) map[string]string {
	t.Helper()
	admins := decodeInto[[]systemAdministrator](t, f.expect(t, client, csrf, http.MethodGet, "/api/v1/admin/administrators", "", http.StatusOK))
	roles := map[string]string{}
	for _, admin := range admins {
		roles[admin.UserID] = admin.Role
	}
	return roles
}
