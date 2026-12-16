package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/lkarlslund/veksel/pkg/bayes"
	"github.com/lkarlslund/veksel/pkg/model"
)

// SpamClassifier is the statistical spam classifier: per-account models
// and the optional shared model.
type SpamClassifier interface {
	Stats(context.Context, string) (bayes.Stats, error)
	Reset(context.Context, string) error
	Status(context.Context) (bayes.Status, error)
	ResetGlobal(context.Context) error
	TrainWait(ctx context.Context, userID string, raw []byte, class bayes.Class) error
}

// Folder training bounds: the most recent messages of each folder learned
// by one request, by default and at most.
const (
	defaultFolderTrainLimit = 1000
	maxFolderTrainLimit     = 10000
)

// ConfigureSpamClassifier installs the statistical spam classifier.
func (h *Handler) ConfigureSpamClassifier(classifier SpamClassifier) {
	h.spamClassifier = classifier
}

// apiSpamClassifier reports, or with DELETE forgets, the current account's
// classifier model: how many spam and ham messages it learned and whether
// it scores yet.
func (h *Handler) apiSpamClassifier(w http.ResponseWriter, r *http.Request) {
	h.serveSpamClassifier(w, r, currentSubject(r).ID, "spam_classifier.reset")
}

// apiAdminUserSpamClassifier reports, or with DELETE forgets, one account's
// classifier model.
func (h *Handler) apiAdminUserSpamClassifier(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdminAPI(w, r) {
		return
	}
	h.serveSpamClassifier(w, r, r.PathValue("id"), "admin.spam_classifier.reset")
}

func (h *Handler) serveSpamClassifier(w http.ResponseWriter, r *http.Request, userID, auditAction string) {
	if h.spamClassifier == nil {
		jsonError(w, http.StatusServiceUnavailable, "the spam classifier is unavailable")
		return
	}
	if r.Method == http.MethodDelete {
		if err := h.spamClassifier.Reset(r.Context(), userID); err != nil {
			apiError(w, err)
			return
		}
		h.audit.Log(currentActor(r).ID, auditAction, userID, nil)
	}
	stats, err := h.spamClassifier.Stats(r.Context(), userID)
	if err != nil {
		apiError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, stats)
}

// apiTrainSpamClassifier teaches the current account's model, and the
// shared model when enabled, from mail the account already sorted: the
// most recent spam_limit messages of Junk as spam and ham_limit of Inbox as
// not spam. Training a message again in the same class changes nothing, so
// repeating the request is safe.
func (h *Handler) apiTrainSpamClassifier(w http.ResponseWriter, r *http.Request) {
	if h.spamClassifier == nil {
		jsonError(w, http.StatusServiceUnavailable, "the spam classifier is unavailable")
		return
	}
	request := struct {
		SpamLimit *int `json:"spam_limit"`
		HamLimit  *int `json:"ham_limit"`
	}{}
	if err := decodeJSON(r, &request); err != nil && !errors.Is(err, io.EOF) {
		jsonError(w, http.StatusBadRequest, "invalid training request")
		return
	}
	limit := func(value *int) (int, bool) {
		if value == nil {
			return defaultFolderTrainLimit, true
		}
		return *value, *value >= 0 && *value <= maxFolderTrainLimit
	}
	spamLimit, spamOK := limit(request.SpamLimit)
	hamLimit, hamOK := limit(request.HamLimit)
	if !spamOK || !hamOK {
		jsonError(w, http.StatusBadRequest, "spam_limit and ham_limit must be between 0 and 10000")
		return
	}
	subject := currentSubject(r)
	folders, err := h.workspace.ListFolders(r.Context(), currentActor(r), subject, currentActingMode(r))
	if err != nil {
		apiError(w, err)
		return
	}
	trained := map[string]int{"spam": 0, "ham": 0}
	for _, source := range []struct {
		special string
		class   bayes.Class
		name    string
		limit   int
	}{{model.SpecialUseJunk, bayes.ClassSpam, "spam", spamLimit}, {model.SpecialUseInbox, bayes.ClassHam, "ham", hamLimit}} {
		for _, folder := range folders {
			if folder.UserID != subject.ID || folder.Type != model.FolderTypeMail || folder.SpecialUse != source.special {
				continue
			}
			count, err := h.trainFromFolder(r, subject.ID, folder.ID, source.class, source.limit)
			trained[source.name] += count
			if errors.Is(err, bayes.ErrDisabled) {
				jsonError(w, http.StatusConflict, err.Error())
				return
			} else if err != nil {
				apiError(w, err)
				return
			}
		}
	}
	h.audit.Log(currentActor(r).ID, "spam_classifier.train", subject.ID, map[string]string{"spam": strconv.Itoa(trained["spam"]), "ham": strconv.Itoa(trained["ham"])})
	jsonResponse(w, http.StatusAccepted, map[string]any{"queued_spam": trained["spam"], "queued_ham": trained["ham"]})
}

// trainFromFolder queues the newest limit messages of folderID as class.
func (h *Handler) trainFromFolder(r *http.Request, userID, folderID string, class bayes.Class, limit int) (int, error) {
	queued := 0
	var before uint32
	for queued < limit {
		page, err := h.workspace.ListFullItemPage(r.Context(), currentActor(r), currentSubject(r), currentActingMode(r), folderID, before, min(200, limit-queued))
		if err != nil {
			return queued, err
		}
		for _, item := range page.Items {
			if len(item.Data) == 0 || queued >= limit {
				continue
			}
			if err := h.spamClassifier.TrainWait(r.Context(), userID, item.Data, class); err != nil {
				return queued, err
			}
			queued++
		}
		if page.NextBeforeUID == 0 || len(page.Items) == 0 {
			break
		}
		before = page.NextBeforeUID
	}
	return queued, nil
}

// apiAdminResetSharedSpamClassifier forgets the shared classifier model.
func (h *Handler) apiAdminResetSharedSpamClassifier(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdminAPI(w, r) {
		return
	}
	if h.spamClassifier == nil {
		jsonError(w, http.StatusServiceUnavailable, "the spam classifier is unavailable")
		return
	}
	if err := h.spamClassifier.ResetGlobal(r.Context()); err != nil {
		apiError(w, err)
		return
	}
	h.audit.Log(currentActor(r).ID, "admin.spam_classifier.reset_shared", "", nil)
	status, err := h.spamClassifier.Status(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, status)
}
