package auth

// WorkBuddy unofficial/experimental subscription credentials.
//
// Login is the plugin browser-poll flow: start a state, open a trusted login
// URL, poll for a token and account, then persist the session locally.
// Desktop WorkBuddy cookies, databases, and stored credentials are never read.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"agy-byom/internal/filelock"
	"agy-byom/internal/version"
)

const (
	WorkBuddyOrigin           = "https://www.workbuddy.ai"
	WorkBuddyProtocolVersion  = "5.8.4"
	workbuddyTokenFile        = "workbuddy-auth-token.json"
	workbuddyPendingToken     = 11217
	workbuddyPendingAccount   = 12151
	workbuddyJSONLimit        = 2 << 20
	workbuddyRefreshSkew      = 2 * time.Minute
	workbuddyRequestTimeout   = 15 * time.Second
	workbuddyLoginTimeout     = 5 * time.Minute
	workbuddyPollInterval     = time.Second
	workbuddyStoreLockTimeout = 8 * time.Second
)

var (
	workbuddyBrowserOrigins = map[string]bool{
		"https://www.workbuddy.ai": true,
		"https://workbuddy.ai":     true,
		"https://www.codebuddy.ai": true,
	}
	workbuddyAccountDomains = map[string]bool{
		"www.workbuddy.ai": true,
		"workbuddy.ai":     true,
		"www.codebuddy.ai": true,
	}
)

// WorkBuddySession is the persisted WorkBuddy login.
type WorkBuddySession struct {
	Type         string `json:"type"`
	Origin       string `json:"origin"`
	Access       string `json:"access"`
	Refresh      string `json:"refresh"`
	Expires      int64  `json:"expires"` // unix milliseconds
	Domain       string `json:"domain"`
	UserID       string `json:"userId"`
	EnterpriseID string `json:"enterpriseId,omitempty"`
}

func (s WorkBuddySession) expiry() time.Time {
	if s.Expires <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(s.Expires)
}

func (s WorkBuddySession) fresh() bool {
	return !s.expiry().IsZero() && time.Until(s.expiry()) > workbuddyRefreshSkew
}

// WorkBuddyUserAgent is the compatibility User-Agent WorkBuddy requires.
func WorkBuddyUserAgent() string {
	return "CLI/unknown WorkBuddy/" + WorkBuddyProtocolVersion + " agy-byom/" + version.Version
}

var (
	workbuddyOriginMu sync.RWMutex
	workbuddyOrigin   = WorkBuddyOrigin

	workbuddyHTTPMu sync.RWMutex
	workbuddyHTTP   = newWorkBuddyHTTPClient(nil)

	workbuddyAccountPath = defaultWorkBuddyAccountPath()

	workbuddyNow = time.Now

	workbuddyLoginTimeoutDur = workbuddyLoginTimeout
	workbuddyPollIntervalDur = workbuddyPollInterval

	workbuddyAuthCache struct {
		sync.Mutex
		sess WorkBuddySession
		ok   bool
	}
)

func currentWorkBuddyOrigin() string {
	workbuddyOriginMu.RLock()
	defer workbuddyOriginMu.RUnlock()
	return workbuddyOrigin
}

// WorkBuddyChatURL is the locked chat endpoint for the current origin.
func WorkBuddyChatURL() string {
	return currentWorkBuddyOrigin() + "/v2/chat/completions"
}

// AssertWorkBuddyChatURL rejects any chat destination other than the locked origin path.
func AssertWorkBuddyChatURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Path != "/v2/chat/completions" {
		return errors.New("untrusted WorkBuddy endpoint")
	}
	if !strings.EqualFold(u.Scheme+"://"+u.Host, currentWorkBuddyOrigin()) {
		return errors.New("untrusted WorkBuddy endpoint")
	}
	return nil
}

// SetWorkBuddyOriginForTest retargets WorkBuddy HTTP to a synthetic origin.
func SetWorkBuddyOriginForTest(origin string) {
	workbuddyOriginMu.Lock()
	if strings.TrimSpace(origin) == "" {
		workbuddyOrigin = WorkBuddyOrigin
	} else {
		workbuddyOrigin = strings.TrimRight(origin, "/")
	}
	workbuddyOriginMu.Unlock()
}

func newWorkBuddyHTTPClient(rt http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:   0,
		Transport: rt,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("WorkBuddy redirects are disabled")
		},
	}
}

// SetWorkBuddyTransport routes WorkBuddy login, refresh, catalog and chat
// through rt so server.proxyUrl applies. nil restores the default transport.
func SetWorkBuddyTransport(rt http.RoundTripper) {
	workbuddyHTTPMu.Lock()
	workbuddyHTTP = newWorkBuddyHTTPClient(rt)
	workbuddyHTTPMu.Unlock()
}

// WorkBuddyHTTPClient is the outbound client used for WorkBuddy requests.
// Redirects are rejected.
func WorkBuddyHTTPClient() *http.Client {
	workbuddyHTTPMu.RLock()
	defer workbuddyHTTPMu.RUnlock()
	return workbuddyHTTP
}

func defaultWorkBuddyAccountPath() string {
	base := strings.TrimSpace(os.Getenv("AGY_BYOM_CONFIG_DIR"))
	if base == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			home, _ := os.UserHomeDir()
			dir = filepath.Join(home, ".config")
		}
		base = filepath.Join(dir, "agy-byom")
	}
	return filepath.Join(base, "workbuddy", workbuddyTokenFile)
}

// SetWorkBuddyAccountPath points the WorkBuddy sign-in at the gateway data directory.
func SetWorkBuddyAccountPath(path string) {
	if strings.TrimSpace(path) != "" {
		workbuddyAccountPath = path
	}
}

// WorkBuddyAccountPath is the current token file path.
func WorkBuddyAccountPath() string { return workbuddyAccountPath }

func workbuddySafeHeader(value, name string) (string, error) {
	limit := 2048
	if strings.Contains(name, "token") {
		limit = 16384
	}
	if value == "" || utf8.RuneCountInString(value) > limit || strings.ContainsAny(value, "\r\n\x00") {
		return "", fmt.Errorf("invalid WorkBuddy %s", name)
	}
	return value, nil
}

func workbuddyValidDomain(domain string) error {
	if domain == "" {
		return nil
	}
	if !workbuddyAccountDomains[domain] {
		return errors.New("WorkBuddy returned an unsupported account domain")
	}
	return nil
}

// WorkBuddyAccountHeaders builds the account headers for catalog and chat.
func WorkBuddyAccountHeaders(sess WorkBuddySession) (http.Header, error) {
	if sess.Type != "oauth" {
		return nil, errors.New("WorkBuddy isn't signed in")
	}
	origin := currentWorkBuddyOrigin()
	if sess.Origin != "" && sess.Origin != WorkBuddyOrigin && sess.Origin != origin {
		return nil, errors.New("WorkBuddy credentials belong to a different endpoint")
	}
	if err := workbuddyValidDomain(sess.Domain); err != nil {
		return nil, err
	}
	access, err := workbuddySafeHeader(sess.Access, "access token")
	if err != nil {
		return nil, err
	}
	userID, err := workbuddySafeHeader(sess.UserID, "user ID")
	if err != nil {
		return nil, err
	}
	domain := sess.Domain
	if domain == "" {
		domain = "www.workbuddy.ai"
	}
	h := make(http.Header)
	h.Set("Authorization", "Bearer "+access)
	h.Set("X-User-Id", userID)
	h.Set("X-Domain", domain)
	h.Set("X-Product", "SaaS")
	h.Set("X-Requested-With", "XMLHttpRequest")
	h.Set("User-Agent", WorkBuddyUserAgent())
	if sess.EnterpriseID != "" {
		ent, err := workbuddySafeHeader(sess.EnterpriseID, "enterprise ID")
		if err != nil {
			return nil, err
		}
		h.Set("X-Enterprise-Id", ent)
		h.Set("X-Tenant-Id", ent)
	}
	return h, nil
}

func workbuddyTrustedURL(raw, wantPath string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("untrusted WorkBuddy endpoint")
	}
	origin := currentWorkBuddyOrigin()
	got := u.Scheme + "://" + u.Host
	if !strings.EqualFold(got, origin) || u.User != nil || u.RawQuery != "" && wantPath == "/v2/chat/completions" {
		return nil, errors.New("untrusted WorkBuddy endpoint")
	}
	if wantPath != "" && u.Path != wantPath {
		return nil, errors.New("untrusted WorkBuddy endpoint")
	}
	return u, nil
}

func trustedWorkBuddyLoginURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("WorkBuddy returned an untrusted login URL")
	}
	if u.User != nil {
		return nil, errors.New("WorkBuddy returned an untrusted login URL")
	}
	origin := u.Scheme + "://" + u.Host
	if workbuddyBrowserOrigins[origin] {
		return u, nil
	}
	// Synthetic tests retarget the API origin; allow that origin for login too.
	if strings.EqualFold(origin, currentWorkBuddyOrigin()) {
		return u, nil
	}
	return nil, errors.New("WorkBuddy returned an untrusted login URL")
}

type workbuddyEnvelope struct {
	Code *int            `json:"code"`
	Data json.RawMessage `json:"data"`
}

func workbuddyBusinessCode(raw json.RawMessage) (int, bool) {
	if len(bytes.TrimSpace(raw)) == 0 || string(raw) == "null" {
		return 0, false
	}
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return n, true
	}
	return 0, false
}

func workbuddyRequest(ctx context.Context, method, path string, sess *WorkBuddySession, extra http.Header, body any, pendingCode int) (json.RawMessage, bool, error) {
	origin := currentWorkBuddyOrigin()
	u, err := url.Parse(origin)
	if err != nil {
		return nil, false, errors.New("untrusted WorkBuddy endpoint")
	}
	rel, err := url.Parse(path)
	if err != nil {
		return nil, false, errors.New("untrusted WorkBuddy endpoint")
	}
	target := u.ResolveReference(rel)
	if target.User != nil || !strings.EqualFold(target.Scheme+"://"+target.Host, origin) {
		return nil, false, errors.New("untrusted WorkBuddy endpoint")
	}

	var rdr io.Reader
	if method == http.MethodPost {
		payload := body
		if payload == nil {
			payload = map[string]any{}
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, false, err
		}
		rdr = bytes.NewReader(b)
	}
	reqCtx, cancel := context.WithTimeout(ctx, workbuddyRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, target.String(), rdr)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Domain", "www.workbuddy.ai")
	req.Header.Set("X-Product", "SaaS")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("User-Agent", WorkBuddyUserAgent())
	req.Header.Set("Accept", "application/json")
	if sess != nil {
		h, err := WorkBuddyAccountHeaders(*sess)
		if err != nil {
			return nil, false, err
		}
		for k, vs := range h {
			for _, v := range vs {
				req.Header.Set(k, v)
			}
		}
	}
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}

	res, err := WorkBuddyHTTPClient().Do(req)
	if err != nil {
		if ctx.Err() != nil || reqCtx.Err() != nil {
			return nil, false, errors.New("WorkBuddy operation cancelled or timed out")
		}
		return nil, false, errors.New("cannot reach WorkBuddy")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, workbuddyJSONLimit+1))
	if err != nil {
		return nil, false, errors.New("WorkBuddy response could not be read")
	}
	if len(raw) > workbuddyJSONLimit {
		return nil, false, errors.New("WorkBuddy response exceeds the size limit")
	}

	var env struct {
		Code json.RawMessage `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	parseErr := json.Unmarshal(raw, &env)
	code, hasCode := workbuddyBusinessCode(env.Code)
	if pendingCode != 0 && hasCode && code == pendingCode {
		return nil, true, nil
	}
	if parseErr != nil {
		if res.StatusCode/100 != 2 {
			return nil, false, fmt.Errorf("WorkBuddy request failed (HTTP %d)", res.StatusCode)
		}
		return nil, false, errors.New("WorkBuddy returned invalid JSON")
	}
	if res.StatusCode/100 != 2 || (hasCode && code != 0) {
		if hasCode {
			return nil, false, fmt.Errorf("WorkBuddy request failed (HTTP %d; code %d)", res.StatusCode, code)
		}
		return nil, false, fmt.Errorf("WorkBuddy request failed (HTTP %d)", res.StatusCode)
	}
	if len(bytes.TrimSpace(env.Data)) == 0 || string(env.Data) == "null" {
		return nil, false, errors.New("WorkBuddy returned an unexpected response envelope")
	}
	return env.Data, false, nil
}

type workbuddyTokenPayload struct {
	AccessToken  string          `json:"accessToken"`
	RefreshToken *string         `json:"refreshToken"`
	ExpiresAt    json.RawMessage `json:"expiresAt"`
	ExpiresIn    json.RawMessage `json:"expiresIn"`
	Domain       string          `json:"domain"`
}

type workbuddyAccountPayload struct {
	UID          any `json:"uid"`
	EnterpriseID any `json:"enterpriseId"`
}

func parseWorkBuddyExpiry(token workbuddyTokenPayload, now time.Time) (int64, error) {
	if ms, ok := workbuddyExpiryMillis(token.ExpiresAt); ok {
		if ms <= now.UnixMilli() {
			return 0, errors.New("WorkBuddy returned missing or expired token expiry")
		}
		return ms, nil
	}
	if sec, ok := workbuddyPositiveNumber(token.ExpiresIn); ok {
		return now.Add(time.Duration(sec) * time.Second).UnixMilli(), nil
	}
	return 0, errors.New("WorkBuddy returned missing or expired token expiry")
}

func workbuddyExpiryMillis(raw json.RawMessage) (int64, bool) {
	n, ok := workbuddyPositiveNumber(raw)
	if !ok {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
				return t.UnixMilli(), true
			}
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				return t.UnixMilli(), true
			}
		}
		return 0, false
	}
	// Values larger than year-2001 in seconds are treated as milliseconds.
	if n >= 1_000_000_000_000 {
		return n, true
	}
	return n * 1000, true
}

func workbuddyPositiveNumber(raw json.RawMessage) (int64, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	var n json.Number
	if json.Unmarshal(raw, &n) != nil {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil {
		f, ferr := n.Float64()
		if ferr != nil || f <= 0 || f != float64(int64(f)) {
			return 0, false
		}
		i = int64(f)
	}
	if i <= 0 {
		return 0, false
	}
	return i, true
}

func workbuddyStringish(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%.0f", t)
		}
		return fmt.Sprint(t)
	case json.Number:
		return t.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}

func workbuddyCredential(token workbuddyTokenPayload, account *workbuddyAccountPayload, previous *WorkBuddySession, now time.Time) (WorkBuddySession, error) {
	if err := workbuddyValidDomain(token.Domain); err != nil {
		return WorkBuddySession{}, err
	}
	access, err := workbuddySafeHeader(token.AccessToken, "access token")
	if err != nil {
		return WorkBuddySession{}, err
	}
	refresh := ""
	if previous != nil {
		refresh = previous.Refresh
	}
	if token.RefreshToken != nil {
		refresh = *token.RefreshToken
	}
	if refresh != "" {
		if _, err := workbuddySafeHeader(refresh, "refresh token"); err != nil {
			return WorkBuddySession{}, err
		}
	}
	expires, err := parseWorkBuddyExpiry(token, now)
	if err != nil {
		return WorkBuddySession{}, err
	}
	domain := token.Domain
	if domain == "" && previous != nil {
		domain = previous.Domain
	}
	if domain == "" {
		domain = "www.workbuddy.ai"
	}
	userID := ""
	if account != nil {
		userID = workbuddyStringish(account.UID)
	}
	if userID == "" && previous != nil {
		userID = previous.UserID
	}
	userID, err = workbuddySafeHeader(userID, "user ID")
	if err != nil {
		return WorkBuddySession{}, err
	}
	ent := ""
	if account != nil {
		ent = workbuddyStringish(account.EnterpriseID)
	}
	if ent == "" && previous != nil {
		ent = previous.EnterpriseID
	}
	if ent != "" {
		if _, err := workbuddySafeHeader(ent, "enterprise ID"); err != nil {
			return WorkBuddySession{}, err
		}
	}
	return WorkBuddySession{
		Type: "oauth", Origin: WorkBuddyOrigin, Access: access, Refresh: refresh,
		Expires: expires, Domain: domain, UserID: userID, EnterpriseID: ent,
	}, nil
}

func readWorkBuddySession() (WorkBuddySession, error) {
	path := workbuddyAccountPath
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return WorkBuddySession{}, errors.New("WorkBuddy isn't signed in")
		}
		return WorkBuddySession{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return WorkBuddySession{}, fmt.Errorf("refusing symlink WorkBuddy token file: %s", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return WorkBuddySession{}, err
	}
	var sess WorkBuddySession
	if json.Unmarshal(b, &sess) != nil || sess.Access == "" || sess.UserID == "" {
		return WorkBuddySession{}, errors.New("WorkBuddy isn't signed in")
	}
	if sess.Type == "" {
		sess.Type = "oauth"
	}
	if sess.Origin == "" {
		sess.Origin = WorkBuddyOrigin
	}
	return sess, nil
}

func saveWorkBuddySession(sess WorkBuddySession) error {
	path := workbuddyAccountPath
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dir, 0o700)
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink WorkBuddy token file: %s", path)
	}
	b, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}
	return writeWorkBuddyFileAtomic(path, append(b, '\n'), 0o600)
}

func writeWorkBuddyFileAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".workbuddy-auth-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func withWorkBuddyStoreLock(ctx context.Context, fn func() error) error {
	release, err := filelock.Acquire(ctx, workbuddyAccountPath+".lock", workbuddyStoreLockTimeout)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

func clearWorkBuddyAuthCache() {
	workbuddyAuthCache.Lock()
	workbuddyAuthCache.ok = false
	workbuddyAuthCache.sess = WorkBuddySession{}
	workbuddyAuthCache.Unlock()
}

// WorkBuddySignedIn reports whether a local WorkBuddy session file exists.
func WorkBuddySignedIn() bool {
	_, err := os.Lstat(workbuddyAccountPath)
	return err == nil
}

// SignOutWorkBuddy forgets the local WorkBuddy session.
func SignOutWorkBuddy() error {
	clearWorkBuddyAuthCache()
	resetWorkBuddyCatalog()
	resetWorkBuddyCredits()
	ctx, cancel := context.WithTimeout(context.Background(), workbuddyStoreLockTimeout)
	defer cancel()
	return withWorkBuddyStoreLock(ctx, func() error {
		if err := os.Remove(workbuddyAccountPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	})
}

func refreshWorkBuddy(ctx context.Context, sess WorkBuddySession) (WorkBuddySession, error) {
	if _, err := WorkBuddyAccountHeaders(sess); err != nil {
		return sess, err
	}
	if sess.Refresh == "" {
		return sess, errors.New("WorkBuddy did not issue a refresh token; sign in again")
	}
	refresh, err := workbuddySafeHeader(sess.Refresh, "refresh token")
	if err != nil {
		return sess, err
	}
	extra := make(http.Header)
	extra.Set("X-Refresh-Token", refresh)
	extra.Set("X-Auth-Refresh-Source", "plugin")
	data, _, err := workbuddyRequest(ctx, http.MethodPost, "/v2/plugin/auth/token/refresh", &sess, extra, map[string]any{}, 0)
	if err != nil {
		return sess, err
	}
	var token workbuddyTokenPayload
	if json.Unmarshal(data, &token) != nil {
		return sess, errors.New("WorkBuddy returned an unexpected response envelope")
	}
	return workbuddyCredential(token, nil, &sess, workbuddyNow())
}

// WorkBuddyAuthFor returns a usable WorkBuddy session, refreshing when the
// token is near expiry or when stale is set after a 401/403.
func WorkBuddyAuthFor(ctx context.Context, stale bool) (WorkBuddySession, error) {
	workbuddyAuthCache.Lock()
	defer workbuddyAuthCache.Unlock()

	var sess WorkBuddySession
	err := withWorkBuddyStoreLock(ctx, func() error {
		read, rerr := readWorkBuddySession()
		if rerr != nil {
			return rerr
		}
		sess = read
		return nil
	})
	if err != nil {
		clearWorkBuddyAuthCacheLocked()
		return WorkBuddySession{}, err
	}
	if workbuddyAuthCache.ok && workbuddyAuthCache.sess.Access != sess.Access {
		stale = stale && sess.fresh()
		if sess.fresh() {
			stale = false
		}
	}
	if sess.fresh() && !stale {
		workbuddyAuthCache.sess, workbuddyAuthCache.ok = sess, true
		return sess, nil
	}
	refreshed, rerr := refreshWorkBuddy(ctx, sess)
	if rerr != nil {
		return WorkBuddySession{}, rerr
	}
	saveErr := withWorkBuddyStoreLock(ctx, func() error { return saveWorkBuddySession(refreshed) })
	if saveErr != nil {
		// Token is valid for this request; persistence failure is reported by callers via status if needed.
		_ = saveErr
	}
	workbuddyAuthCache.sess, workbuddyAuthCache.ok = refreshed, true
	return refreshed, nil
}

func clearWorkBuddyAuthCacheLocked() {
	workbuddyAuthCache.ok = false
	workbuddyAuthCache.sess = WorkBuddySession{}
}

// WorkBuddyLoginStatus is a redacted snapshot of the local session.
type WorkBuddyLoginStatus struct {
	SignedIn bool   `json:"signedIn"`
	UserID   string `json:"userId,omitempty"`
	Domain   string `json:"domain,omitempty"`
}

// WorkBuddyStatus reports whether a local session exists, without tokens.
func WorkBuddyStatus() WorkBuddyLoginStatus {
	sess, err := readWorkBuddySession()
	if err != nil {
		return WorkBuddyLoginStatus{}
	}
	return WorkBuddyLoginStatus{SignedIn: true, UserID: sess.UserID, Domain: sess.Domain}
}
