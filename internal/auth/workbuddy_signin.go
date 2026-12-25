package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// ErrWorkBuddySignInBusy is returned when a WorkBuddy login is already waiting.
var ErrWorkBuddySignInBusy = errors.New("a WorkBuddy sign-in is already waiting for the browser")

// WorkBuddySignInStatus is where a WorkBuddy sign-in is.
type WorkBuddySignInStatus struct {
	State    string `json:"state"` // idle | waiting | finishing | done | failed | canceled
	URL      string `json:"url,omitempty"`
	Error    string `json:"error,omitempty"`
	Warning  string `json:"warning,omitempty"`
	User     string `json:"user,omitempty"`
	SignedIn bool   `json:"signedIn"`
}

// WorkBuddySignIn is agy-byom's one WorkBuddy sign-in at a time.
type WorkBuddySignIn struct {
	mu     sync.Mutex
	st     WorkBuddySignInStatus
	cancel context.CancelFunc
}

// NewWorkBuddySignIn returns a sign-in that is not running.
func NewWorkBuddySignIn() *WorkBuddySignIn {
	return &WorkBuddySignIn{st: WorkBuddySignInStatus{State: "idle"}}
}

func (m *WorkBuddySignIn) statusLocked() WorkBuddySignInStatus {
	st := m.st
	st.SignedIn = WorkBuddySignedIn()
	return st
}

// Status is where the sign-in is now.
func (m *WorkBuddySignIn) Status() WorkBuddySignInStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

// Start begins a browser-poll login and returns immediately with the login URL.
func (m *WorkBuddySignIn) Start() (WorkBuddySignInStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.State == "waiting" || m.st.State == "finishing" {
		return m.statusLocked(), ErrWorkBuddySignInBusy
	}
	ctx, cancel := context.WithTimeout(context.Background(), workbuddyRequestTimeout)
	state, authURL, err := startWorkBuddyAuthState(ctx)
	cancel()
	if err != nil {
		return WorkBuddySignInStatus{}, err
	}
	loginCtx, loginCancel := context.WithTimeout(context.Background(), workbuddyLoginTimeoutDur)
	m.cancel = loginCancel
	m.st = WorkBuddySignInStatus{State: "waiting", URL: authURL, SignedIn: WorkBuddySignedIn()}
	go m.poll(loginCtx, state)
	return m.st, nil
}

func (m *WorkBuddySignIn) poll(ctx context.Context, state string) {
	sess, err := finishWorkBuddyLogin(ctx, state)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.State != "waiting" && m.st.State != "finishing" {
		return
	}
	if err != nil {
		stateName := "failed"
		if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
			stateName = "canceled"
		}
		msg := err.Error()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			msg = "the WorkBuddy sign-in timed out; start it again"
			stateName = "failed"
		}
		m.st = WorkBuddySignInStatus{State: stateName, Error: msg, SignedIn: WorkBuddySignedIn()}
		return
	}
	m.st = WorkBuddySignInStatus{State: "done", User: sess.UserID, SignedIn: true}
}

// Cancel stops a sign-in that is still waiting.
func (m *WorkBuddySignIn) Cancel() WorkBuddySignInStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.State == "waiting" || m.st.State == "finishing" {
		if m.cancel != nil {
			m.cancel()
			m.cancel = nil
		}
		m.st = WorkBuddySignInStatus{State: "canceled", SignedIn: WorkBuddySignedIn()}
	}
	return m.statusLocked()
}

func startWorkBuddyAuthState(ctx context.Context) (state, authURL string, err error) {
	data, _, err := workbuddyRequest(ctx, http.MethodPost, "/v2/plugin/auth/state?platform=workbuddy-ai", nil, nil, map[string]any{}, 0)
	if err != nil {
		return "", "", err
	}
	var out struct {
		State   string `json:"state"`
		AuthURL string `json:"authUrl"`
	}
	if json.Unmarshal(data, &out) != nil || out.State == "" || len(out.State) > 4096 {
		return "", "", errors.New("WorkBuddy returned an invalid login state")
	}
	u, err := trustedWorkBuddyLoginURL(out.AuthURL)
	if err != nil {
		return "", "", err
	}
	return out.State, u.String(), nil
}

func finishWorkBuddyLogin(ctx context.Context, state string) (WorkBuddySession, error) {
	query := url.QueryEscape(state)
	var token workbuddyTokenPayload
	for {
		if err := ctx.Err(); err != nil {
			return WorkBuddySession{}, err
		}
		data, pending, err := workbuddyRequest(ctx, http.MethodGet, "/v2/plugin/auth/token?state="+query, nil, nil, nil, workbuddyPendingToken)
		if err != nil {
			return WorkBuddySession{}, err
		}
		if !pending {
			if json.Unmarshal(data, &token) != nil {
				return WorkBuddySession{}, errors.New("WorkBuddy returned an unexpected response envelope")
			}
			break
		}
		if err := sleepWorkBuddyPoll(ctx); err != nil {
			return WorkBuddySession{}, err
		}
	}
	if _, err := workbuddySafeHeader(token.AccessToken, "access token"); err != nil {
		return WorkBuddySession{}, err
	}
	if err := workbuddyValidDomain(token.Domain); err != nil {
		return WorkBuddySession{}, err
	}
	extra := make(http.Header)
	extra.Set("Authorization", "Bearer "+token.AccessToken)
	var account workbuddyAccountPayload
	for {
		if err := ctx.Err(); err != nil {
			return WorkBuddySession{}, err
		}
		data, pending, err := workbuddyRequest(ctx, http.MethodGet, "/v2/plugin/login/account?state="+query, nil, extra, nil, workbuddyPendingAccount)
		if err != nil {
			return WorkBuddySession{}, err
		}
		if !pending {
			if json.Unmarshal(data, &account) != nil {
				return WorkBuddySession{}, errors.New("WorkBuddy returned an unexpected response envelope")
			}
			break
		}
		if err := sleepWorkBuddyPoll(ctx); err != nil {
			return WorkBuddySession{}, err
		}
	}
	sess, err := workbuddyCredential(token, &account, nil, workbuddyNow())
	if err != nil {
		return WorkBuddySession{}, err
	}
	if err := withWorkBuddyStoreLock(ctx, func() error { return saveWorkBuddySession(sess) }); err != nil {
		return WorkBuddySession{}, err
	}
	clearWorkBuddyAuthCache()
	return sess, nil
}

func sleepWorkBuddyPoll(ctx context.Context) error {
	t := time.NewTimer(workbuddyPollIntervalDur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// WorkBuddyLogin runs a blocking browser-poll login for the CLI.
// onURL is called with the login URL; the URL is never written to logs.
func WorkBuddyLogin(ctx context.Context, openBrowser func(string) error, onURL func(string)) (WorkBuddySession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	loginCtx, cancel := context.WithTimeout(ctx, workbuddyLoginTimeoutDur)
	defer cancel()
	reqCtx, reqCancel := context.WithTimeout(loginCtx, workbuddyRequestTimeout)
	state, authURL, err := startWorkBuddyAuthState(reqCtx)
	reqCancel()
	if err != nil {
		return WorkBuddySession{}, err
	}
	if onURL != nil {
		onURL(authURL)
	}
	if openBrowser == nil {
		openBrowser = OpenExternalURL
	}
	if err := openBrowser(authURL); err != nil && onURL == nil {
		return WorkBuddySession{}, fmt.Errorf("open the WorkBuddy login URL in a browser: %w", err)
	}
	return finishWorkBuddyLogin(loginCtx, state)
}

// SetWorkBuddyLoginTimingForTest shortens login timeout and poll interval.
func SetWorkBuddyLoginTimingForTest(timeout, poll time.Duration) {
	if timeout > 0 {
		workbuddyLoginTimeoutDur = timeout
	} else {
		workbuddyLoginTimeoutDur = workbuddyLoginTimeout
	}
	if poll > 0 {
		workbuddyPollIntervalDur = poll
	} else {
		workbuddyPollIntervalDur = workbuddyPollInterval
	}
}
