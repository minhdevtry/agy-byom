package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"agy-byom/internal/auth"
)

func (s *Server) handleDevinSignInStart(w http.ResponseWriter, _ *http.Request) {
	st, err := s.devinSignIn.Start()
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, auth.ErrDevinSignInBusy) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error(), "status": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st})
}

func (s *Server) handleDevinSignInStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.devinSignIn.Status()})
}

func (s *Server) handleDevinSignInCancel(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.devinSignIn.Cancel()})
}

// handleDevinSignInToken accepts a manually pasted session token:
// {"token": "devin-session-token$..."}.
func (s *Server) handleDevinSignInToken(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 32*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "reading body: " + err.Error()})
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &in); err != nil || strings.TrimSpace(in.Token) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "expected JSON {\"token\": \"devin-session-token$...\"}"})
		return
	}
	st, err := s.devinSignIn.SubmitToken(in.Token)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrDevinSignInBusy) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error(), "status": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st})
}

func (s *Server) handleDevinSignOut(w http.ResponseWriter, _ *http.Request) {
	s.devinSignIn.Cancel()
	if err := auth.SignOutDevin(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": s.devinSignIn.Status()})
}
