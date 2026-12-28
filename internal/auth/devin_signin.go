package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// devin_signin.go — the Devin sign-in state machine.
//
// Unlike Kiro/ChatGPT there is no browser OAuth round-trip to implement:
// Cognition's inference tokens are minted by first-party apps, so "signing
// in" means (a) adopting a token already present on this machine, or (b)
// validating and saving a token the user pastes. The state machine exists so
// the Studio UI has one coherent flow to render: scan → validate → done,
// with an awaiting_token resting state when nothing is detected.

// DevinSignInStatus is the JSON shape the Studio UI polls.
type DevinSignInStatus struct {
	State        string        `json:"state"` // idle | scanning | validating | awaiting_token | done | failed | canceled
	Error        string        `json:"error,omitempty"`
	Warning      string        `json:"warning,omitempty"`
	Source       string        `json:"source,omitempty"` // devin-cli | devin-desktop | paste
	SourceLabel  string        `json:"sourceLabel,omitempty"`
	TokenPreview string        `json:"tokenPreview,omitempty"`
	SignedIn     bool          `json:"signedIn"`
	Sources      []DevinSource `json:"sources,omitempty"`
}

// devinSourceLabel renders a human-readable credential origin.
func devinSourceLabel(source string) string {
	switch source {
	case "devin-cli":
		return "Devin CLI"
	case "devin-desktop":
		return "Devin Desktop"
	case "paste":
		return "pasted token"
	case "provider-key":
		return "provider entry key"
	case "signin":
		return "saved token"
	default:
		return source
	}
}

// devinTokenPreview masks a token for display: prefix + first/last fragment.
func devinTokenPreview(tok string) string {
	if len(tok) <= 32 {
		return tok
	}
	return tok[:26] + "…" + tok[len(tok)-4:]
}

// statusSnapshot enriches a state snapshot with the live credential view.
func statusSnapshot(st DevinSignInStatus) DevinSignInStatus {
	if st.State == "" {
		st.State = "idle"
	}
	st.SignedIn = DevinSignedIn()
	if a, err := DevinAuthFor(context.Background(), ""); err == nil {
		st.TokenPreview = devinTokenPreview(a.Token)
		if st.SourceLabel == "" {
			st.SourceLabel = devinSourceLabel(a.Source)
		}
	} else if st.Source != "" {
		st.SourceLabel = devinSourceLabel(st.Source)
	}
	return st
}

// ErrDevinSignInBusy is returned when a sign-in attempt is already running.
var ErrDevinSignInBusy = errors.New("a Devin sign-in is already in progress")

// DevinValidateFunc verifies a candidate token against the upstream. The
// server layer injects it so auth stays free of upstream wire details.
type DevinValidateFunc func(ctx context.Context, token string) error

// DevinSignIn is agy-byom's one Devin sign-in at a time.
type DevinSignIn struct {
	mu       sync.Mutex
	st       DevinSignInStatus
	validate DevinValidateFunc
	timer    *time.Timer
}

// NewDevinSignIn creates the state machine; validate may be nil (token is
// then adopted without an upstream probe — the first real request decides).
func NewDevinSignIn(validate DevinValidateFunc) *DevinSignIn {
	return &DevinSignIn{validate: validate}
}

func (s *DevinSignIn) setLocked(st DevinSignInStatus) {
	st.SignedIn = DevinSignedIn()
	s.st = st
}

func (s *DevinSignIn) cancelTimerLocked() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}

// armLocked expires interactive states after 10 minutes.
func (s *DevinSignIn) armLocked() {
	s.cancelTimerLocked()
	s.timer = time.AfterFunc(10*time.Minute, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.st.State == "scanning" || s.st.State == "validating" || s.st.State == "awaiting_token" {
			s.setLocked(DevinSignInStatus{State: "canceled", Error: "sign-in timed out"})
		}
	})
}

// Status returns the current snapshot.
func (s *DevinSignIn) Status() DevinSignInStatus {
	s.mu.Lock()
	st := s.st
	s.mu.Unlock()
	return statusSnapshot(st)
}

// Cancel aborts an in-progress scan/validation or resets a finished flow.
func (s *DevinSignIn) Cancel() DevinSignInStatus {
	s.mu.Lock()
	s.cancelTimerLocked()
	if s.st.State != "done" && s.st.State != "" && s.st.State != "idle" {
		s.setLocked(DevinSignInStatus{State: "canceled"})
	}
	st := s.st
	s.mu.Unlock()
	// DevinSignedIn/AuthFor read files — never call them while holding mu.
	return statusSnapshot(st)
}

// Start kicks off detection. When a first-party token is found it is
// validated and adopted immediately; otherwise the machine rests in
// awaiting_token until SubmitToken arrives.
func (s *DevinSignIn) Start() (DevinSignInStatus, error) {
	s.mu.Lock()
	if s.st.State == "scanning" || s.st.State == "validating" {
		s.mu.Unlock()
		return s.st, ErrDevinSignInBusy
	}
	s.setLocked(DevinSignInStatus{State: "scanning"})
	s.armLocked()
	s.mu.Unlock()

	go s.scan()
	return s.Status(), nil
}

func (s *DevinSignIn) scan() {
	sources := DevinDetect()
	var found *DevinAuth
	for _, src := range sources {
		if !src.Found {
			continue
		}
		if src.Kind == "devin-cli" {
			if tok := devinScanFile(src.Path); tok != "" {
				found = &DevinAuth{Token: tok, Source: src.Kind, Path: src.Path}
				break
			}
		}
		if src.Kind == "devin-desktop" {
			if tok := devinScanFirstMatch(src.Path); tok != "" {
				found = &DevinAuth{Token: tok, Source: src.Kind, Path: src.Path}
				break
			}
		}
	}

	s.mu.Lock()
	if s.st.State != "scanning" { // canceled meanwhile
		s.mu.Unlock()
		return
	}
	if found == nil {
		s.setLocked(DevinSignInStatus{
			State:   "awaiting_token",
			Sources: sources,
			Warning: "no Devin login detected on this machine",
		})
		s.mu.Unlock()
		return
	}
	s.setLocked(DevinSignInStatus{State: "validating", Source: found.Source, Sources: sources})
	s.mu.Unlock()

	s.adopt(found.Token, found.Source, false)
}

// adopt validates the token and closes out the flow. save is only true for
// pasted tokens: scan-detected tokens already resolve live from their source
// files, and persisting a copy would shadow the fresh token when Devin
// Desktop/CLI rotates it.
func (s *DevinSignIn) adopt(token, source string, save bool) {
	var warning string
	if s.validate != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := s.validate(ctx, token)
		cancel()
		if err != nil {
			s.mu.Lock()
			if s.st.State == "validating" {
				s.setLocked(DevinSignInStatus{
					State:  "failed",
					Error:  fmt.Sprintf("token validation failed: %v", err),
					Source: source,
				})
			}
			s.mu.Unlock()
			return
		}
	} else {
		warning = "token was not validated upstream"
	}
	if save {
		if err := SaveDevinToken(token, source); err != nil {
			s.mu.Lock()
			if s.st.State == "validating" {
				s.setLocked(DevinSignInStatus{State: "failed", Error: "saving token: " + err.Error()})
			}
			s.mu.Unlock()
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelTimerLocked()
	if s.st.State == "validating" || s.st.State == "awaiting_token" {
		s.setLocked(DevinSignInStatus{State: "done", Source: source, Warning: warning})
	}
}

// SubmitToken validates and adopts a manually pasted token. It is valid from
// idle/awaiting_token/failed states; a fresh scan can be started afterwards.
func (s *DevinSignIn) SubmitToken(token string) (DevinSignInStatus, error) {
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, devinTokenPrefix) {
		return s.Status(), fmt.Errorf("not a devin session token — it starts with %q", devinTokenPrefix)
	}
	s.mu.Lock()
	if s.st.State == "scanning" || s.st.State == "validating" {
		s.mu.Unlock()
		return s.st, ErrDevinSignInBusy
	}
	s.setLocked(DevinSignInStatus{State: "validating", Source: "paste"})
	s.armLocked()
	s.mu.Unlock()

	go s.adopt(token, "paste", true)
	return s.Status(), nil
}
