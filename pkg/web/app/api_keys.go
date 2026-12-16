package app

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lkarlslund/veksel/pkg/model"
	"github.com/lkarlslund/veksel/pkg/store"
)

type userAPIKeyView struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Prefix        string   `json:"prefix"`
	Scopes        []string `json:"scopes"`
	CreatedAt     string   `json:"created_at"`
	LastUsedAt    string   `json:"last_used_at,omitempty"`
	RotatedAt     string   `json:"rotated_at,omitempty"`
	RotationCount int      `json:"rotation_count,omitempty"`
	Secret        string   `json:"secret,omitempty"`
}

func projectUserAPIKey(key model.APIKey, secret string) userAPIKeyView {
	view := userAPIKeyView{
		ID: key.ID, Name: key.Name, Prefix: key.Secret, Scopes: append([]string(nil), key.Scopes...),
		CreatedAt: key.CreatedAt.UTC().Format(time.RFC3339), RotationCount: key.RotationCount, Secret: secret,
	}
	if !key.LastUsedAt.IsZero() {
		view.LastUsedAt = key.LastUsedAt.UTC().Format(time.RFC3339)
	}
	if !key.RotatedAt.IsZero() {
		view.RotatedAt = key.RotatedAt.UTC().Format(time.RFC3339)
	}
	return view
}

func (h *Handler) apiUserAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := h.apiKeys.ListByUser(r.Context(), settingsUserID(r))
	if err != nil {
		apiError(w, err)
		return
	}
	views := make([]userAPIKeyView, 0, len(keys))
	for _, key := range keys {
		views = append(views, projectUserAPIKey(key, ""))
	}
	jsonResponse(w, http.StatusOK, views)
}

func (h *Handler) apiCreateUserAPIKey(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Name        string   `json:"name"`
		WriteAccess bool     `json:"write_access"`
		Scopes      []string `json:"scopes"`
	}
	if err := decodeJSON(r, &request); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	if request.Name == "" || len(request.Name) > 200 {
		jsonError(w, http.StatusBadRequest, "a key name of at most 200 characters is required")
		return
	}
	scopes := request.Scopes
	if len(scopes) == 0 {
		scopes = []string{model.APIKeyScopeMCPRead}
		if request.WriteAccess {
			scopes = append(scopes, model.APIKeyScopeMCPWrite)
		}
	}
	if status, message := h.checkRequestedAPIKeyScopes(r, scopes); status != http.StatusOK {
		jsonError(w, status, message)
		return
	}
	key, secret, err := h.apiKeys.CreateWithScopes(r.Context(), settingsUserID(r), request.Name, scopes)
	if err != nil {
		apiError(w, err)
		return
	}
	h.auditSettings(r, "api_key.create", key.ID, map[string]string{"scopes": strings.Join(key.Scopes, ","), "name": request.Name})
	jsonResponse(w, http.StatusCreated, projectUserAPIKey(*key, secret))
}

// apiKeyScopeOption describes one scope the key dialog offers. ReadOnly
// scopes are the ones the read-only preset selects.
type apiKeyScopeOption struct {
	Scope       string `json:"scope"`
	Label       string `json:"label"`
	Description string `json:"description"`
	ReadOnly    bool   `json:"read_only"`
}

var apiKeyScopeCatalog = []apiKeyScopeOption{
	{model.APIKeyScopeMCPRead, "Read through MCP", "Model Context Protocol clients can search and read mail, calendars, contacts, tasks and files.", true},
	{model.APIKeyScopeMCPWrite, "Change through MCP", "MCP clients can create drafts, events, contacts and files, change folders and flags, copy and move items, and use recoverable trash.", false},
	{model.APIKeyScopeAPIRead, "Read the REST API", "Requests with the X-API-Key header can read through the same API this interface uses.", true},
	{model.APIKeyScopeAPIWrite, "Change through the REST API", "Requests with the X-API-Key header can make changes through the same API this interface uses.", false},
	{model.APIKeyScopeAPIImpersonate, "Act as other accounts", "With X-Veksel-Act-As and a reason in X-Veksel-Act-Reason, REST requests run as that account, for example to manage its mail. Every request is audited under your name.", false},
	{model.APIKeyScopeKeysManage, "Manage API keys", "REST requests can create, rotate and revoke your API keys.", false},
}

// apiUserAPIKeyScopes lists the scopes the caller may put on a new key.
func (h *Handler) apiUserAPIKeyScopes(w http.ResponseWriter, r *http.Request) {
	options := make([]apiKeyScopeOption, 0, len(apiKeyScopeCatalog))
	for _, option := range apiKeyScopeCatalog {
		if status, _ := h.checkRequestedAPIKeyScopes(r, []string{option.Scope}); status == http.StatusOK {
			options = append(options, option)
		}
	}
	jsonResponse(w, http.StatusOK, map[string]any{"scopes": options})
}

// checkRequestedAPIKeyScopes admits MCP scopes for everyone and REST scopes
// for administrators only. A key-authenticated caller cannot issue a key
// with scopes it does not hold itself.
func (h *Handler) checkRequestedAPIKeyScopes(r *http.Request, scopes []string) (int, string) {
	caller, byKey := apiKeyFromContext(r.Context())
	for _, scope := range scopes {
		switch scope {
		case model.APIKeyScopeMCPRead, model.APIKeyScopeMCPWrite:
		case model.APIKeyScopeAPIRead, model.APIKeyScopeAPIWrite, model.APIKeyScopeKeysManage, model.APIKeyScopeAPIImpersonate, model.APIKeyScopeAll:
			if !h.isAdmin(r.Context(), settingsUserID(r)) {
				return http.StatusForbidden, "REST API scopes require a system administrator"
			}
		default:
			return http.StatusBadRequest, "invalid API key scope " + strconv.Quote(scope)
		}
		if byKey && !caller.permits(scope) {
			return http.StatusForbidden, "cannot grant a scope the current API key does not hold"
		}
	}
	return http.StatusOK, ""
}

func (h *Handler) apiRotateUserAPIKey(w http.ResponseWriter, r *http.Request) {
	key, err := h.apiKeys.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		jsonError(w, http.StatusNotFound, "API key not found")
		return
	}
	if err != nil {
		apiError(w, err)
		return
	}
	if key.UserID != settingsUserID(r) {
		jsonError(w, http.StatusForbidden, "forbidden")
		return
	}
	if status, message := h.checkRequestedAPIKeyScopes(r, key.EffectiveScopes()); status != http.StatusOK {
		jsonError(w, status, message)
		return
	}
	rotated, secret, err := h.apiKeys.Rotate(r.Context(), key.ID)
	if errors.Is(err, model.ErrAPIKeyRevoked) {
		jsonError(w, http.StatusConflict, "API key is revoked")
		return
	}
	if err != nil {
		apiError(w, err)
		return
	}
	h.auditSettings(r, "api_key.rotate", key.ID, map[string]string{
		"scopes": strings.Join(rotated.Scopes, ","), "name": rotated.Name,
		"rotation_count": strconv.Itoa(rotated.RotationCount),
	})
	jsonResponse(w, http.StatusOK, projectUserAPIKey(*rotated, secret))
}

func (h *Handler) apiDeleteUserAPIKey(w http.ResponseWriter, r *http.Request) {
	key, err := h.apiKeys.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		apiError(w, err)
		return
	}
	if key.UserID != settingsUserID(r) {
		jsonError(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := h.apiKeys.Revoke(r.Context(), key.ID); err != nil {
		apiError(w, err)
		return
	}
	h.auditSettings(r, "api_key.revoke", key.ID, map[string]string{"scopes": strings.Join(key.Scopes, ",")})
	w.WriteHeader(http.StatusNoContent)
}
