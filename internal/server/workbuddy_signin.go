package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"agy-byom/internal/auth"
)

func (s *Server) handleWorkBuddySignInStart(w http.ResponseWriter, _ *http.Request) {
	st, err := s.workbuddySignIn.Start()
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, auth.ErrWorkBuddySignInBusy) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error(), "status": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st})
}

func (s *Server) handleWorkBuddySignInStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.workbuddySignIn.Status()})
}

func (s *Server) handleWorkBuddySignInCancel(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.workbuddySignIn.Cancel()})
}

func (s *Server) handleWorkBuddySignOut(w http.ResponseWriter, _ *http.Request) {
	s.workbuddySignIn.Cancel()
	if err := auth.SignOutWorkBuddy(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.workbuddySignIn.Status()})
}

// handleWorkBuddyUsage reports personal-account WorkBuddy credits and
// per-grant package details. GET may return a snapshot younger than a minute;
// POST asks WorkBuddy again.
func (s *Server) handleWorkBuddyUsage(w http.ResponseWriter, r *http.Request) {
	if !auth.WorkBuddySignedIn() {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "signedIn": false})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	snap, err := auth.WorkBuddyUsage(ctx, r.Method == http.MethodPost)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "signedIn": true, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "signedIn": true, "account": snap})
}
