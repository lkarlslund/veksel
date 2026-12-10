package app

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/lkarlslund/veksel/pkg/authz"
	"github.com/lkarlslund/veksel/pkg/model"
	"github.com/lkarlslund/veksel/pkg/store"
)

// directoryGrantedBy marks system role bindings the LDAP administrator group
// owns; the directory sync grants and revokes them, so they are shown but not
// edited here.
const directoryGrantedBy = "directory:ldap"

// systemAdministrator is one account's installation-wide administrative role.
type systemAdministrator struct {
	UserID      string    `json:"user_id"`
	DisplayName string    `json:"display_name,omitempty"`
	Enabled     bool      `json:"enabled"`
	Role        string    `json:"role"` // "owner" or "admin"
	GrantedBy   string    `json:"granted_by"`
	Directory   bool      `json:"directory"`
	CreatedAt   time.Time `json:"created_at"`
	bindingIDs  []string
}

var systemAdminRoles = map[string]string{"owner": authz.RoleSystemOwner, "admin": authz.RoleSystemAdmin}

func systemAdminRoleName(roleID string) string {
	for name, id := range systemAdminRoles {
		if id == roleID {
			return name
		}
	}
	return ""
}

// systemAdministrators lists accounts holding system.owner or system.admin
// on the installation, the stronger role first when an account holds both.
func (h *Handler) systemAdministrators(ctx context.Context) ([]systemAdministrator, error) {
	bindings, err := model.NewPolicyStore(h.ts).ListForResource(ctx, model.ResourceRef{Kind: model.ResourceSystem, ID: model.SystemResourceID})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	now := time.Now().UTC()
	byUser := map[string]*systemAdministrator{}
	for _, binding := range bindings {
		role := systemAdminRoleName(binding.RoleID)
		if role == "" || binding.Effect != model.EffectAllow || binding.Principal.Kind != model.PrincipalUser {
			continue
		}
		if !binding.ExpiresAt.IsZero() && !binding.ExpiresAt.After(now) {
			continue
		}
		admin := byUser[binding.Principal.ID]
		if admin == nil {
			admin = &systemAdministrator{UserID: binding.Principal.ID, Role: role, GrantedBy: binding.GrantedBy, CreatedAt: binding.CreatedAt}
			if user, err := h.users.Get(ctx, binding.Principal.ID); err == nil {
				admin.DisplayName, admin.Enabled = user.DisplayName, user.Enabled
			}
			byUser[binding.Principal.ID] = admin
		} else if role == "owner" && admin.Role != "owner" {
			admin.Role, admin.GrantedBy, admin.CreatedAt = role, binding.GrantedBy, binding.CreatedAt
		}
		admin.bindingIDs = append(admin.bindingIDs, binding.ID)
		if binding.GrantedBy == directoryGrantedBy {
			admin.Directory = true
		}
	}
	result := make([]systemAdministrator, 0, len(byUser))
	for _, admin := range byUser {
		result = append(result, *admin)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Role != result[j].Role {
			return result[i].Role == "owner"
		}
		return result[i].UserID < result[j].UserID
	})
	return result, nil
}

// remainingOwners counts enabled owners other than userID.
func remainingOwners(admins []systemAdministrator, userID string) int {
	count := 0
	for _, admin := range admins {
		if admin.Role == "owner" && admin.Enabled && admin.UserID != userID {
			count++
		}
	}
	return count
}

func (h *Handler) registerSystemAdminRoutes(api apiRouter) {
	api.handle("GET /api/v1/admin/administrators", h.apiAdminAdministrators)
	api.handle("PUT /api/v1/admin/administrators/{user}", h.apiAdminSetAdministrator)
	api.handle("DELETE /api/v1/admin/administrators/{user}", h.apiAdminRemoveAdministrator)
}

func (h *Handler) apiAdminAdministrators(w http.ResponseWriter, r *http.Request) {
	if !h.isAdmin(r.Context(), currentActor(r).ID) {
		jsonError(w, http.StatusForbidden, "forbidden")
		return
	}
	admins, err := h.systemAdministrators(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, admins)
}

// apiAdminSetAdministrator makes an account a system owner or administrator,
// replacing any role it held through this page. Only an owner may assign
// roles, and the last enabled owner cannot step down to administrator.
func (h *Handler) apiAdminSetAdministrator(w http.ResponseWriter, r *http.Request) {
	if !h.requireOwnerAPI(w, r) {
		return
	}
	var request struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, &request); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	roleID, ok := systemAdminRoles[request.Role]
	if !ok {
		jsonError(w, http.StatusBadRequest, `role must be "owner" or "admin"`)
		return
	}
	userID := strings.ToLower(strings.TrimSpace(r.PathValue("user")))
	user, err := h.users.Get(r.Context(), userID)
	if err != nil {
		apiError(w, err)
		return
	}
	if user.Resource != nil {
		jsonError(w, http.StatusBadRequest, "a room or equipment account cannot administer the installation")
		return
	}
	admins, err := h.systemAdministrators(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	var current *systemAdministrator
	for i := range admins {
		if admins[i].UserID == userID {
			current = &admins[i]
		}
	}
	if current != nil && current.Directory {
		jsonError(w, http.StatusConflict, "this account's role comes from the directory administrator group; change it there")
		return
	}
	if current != nil && current.Role == request.Role {
		jsonResponse(w, http.StatusOK, current)
		return
	}
	if current != nil && current.Role == "owner" && remainingOwners(admins, userID) == 0 {
		jsonError(w, http.StatusConflict, "the installation needs at least one enabled owner; make another account an owner first")
		return
	}
	policies := model.NewPolicyStore(h.ts)
	binding, err := policies.Create(r.Context(), model.PolicyBinding{
		Principal: model.PrincipalRef{Kind: model.PrincipalUser, ID: userID},
		Resource:  model.ResourceRef{Kind: model.ResourceSystem, ID: model.SystemResourceID},
		Effect:    model.EffectAllow, RoleID: roleID, Inheritance: model.InheritanceSubtree,
		GrantedBy: currentActor(r).ID,
	})
	if err != nil {
		apiError(w, err)
		return
	}
	if current != nil {
		for _, id := range current.bindingIDs {
			if err := policies.Delete(r.Context(), id); err != nil && !errors.Is(err, store.ErrNotFound) {
				apiError(w, err)
				return
			}
		}
	}
	h.audit.Log(currentActor(r).ID, "system.admin.grant", userID, map[string]string{"role": request.Role, "binding_id": binding.ID})
	jsonResponse(w, http.StatusOK, systemAdministrator{UserID: userID, DisplayName: user.DisplayName, Enabled: user.Enabled, Role: request.Role, GrantedBy: binding.GrantedBy, CreatedAt: binding.CreatedAt})
}

// apiAdminRemoveAdministrator takes an account's system role away. The last
// enabled owner cannot be removed, so the installation always keeps one.
func (h *Handler) apiAdminRemoveAdministrator(w http.ResponseWriter, r *http.Request) {
	if !h.requireOwnerAPI(w, r) {
		return
	}
	userID := strings.ToLower(strings.TrimSpace(r.PathValue("user")))
	admins, err := h.systemAdministrators(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	for _, admin := range admins {
		if admin.UserID != userID {
			continue
		}
		if admin.Directory {
			jsonError(w, http.StatusConflict, "this account's role comes from the directory administrator group; remove it there")
			return
		}
		if admin.Role == "owner" && remainingOwners(admins, userID) == 0 {
			jsonError(w, http.StatusConflict, "the installation needs at least one enabled owner; make another account an owner first")
			return
		}
		for _, id := range admin.bindingIDs {
			if err := model.NewPolicyStore(h.ts).Delete(r.Context(), id); err != nil && !errors.Is(err, store.ErrNotFound) {
				apiError(w, err)
				return
			}
		}
		h.audit.Log(currentActor(r).ID, "system.admin.revoke", userID, map[string]string{"role": admin.Role})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	jsonError(w, http.StatusNotFound, "not an administrator")
}
