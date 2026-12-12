package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"agy-byom/internal/filelock"
)

const (
	geminiWebBaseOrigin      = "https://gemini.google.com"
	geminiWebAccountsOrigin  = "https://accounts.google.com"
	geminiWebDefaultLang     = "en"
	geminiWebDefaultPushID   = "feeds/mcudyrk2a4khkz"
	geminiWebModelHeaderKey  = "x-goog-ext-525001261-jspb"
	geminiWebRotateInterval  = 10 * time.Minute
	geminiWebModelsTTL       = 6 * time.Hour
	geminiWebAffinityTTL     = 30 * time.Minute
	geminiWebDefaultUserUA   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
	geminiWebGetUserStatusID = "otAQ7b"
	geminiWebGetUsageInfoID  = "jSf9Qc"
	geminiWebRotateURL       = "https://accounts.google.com/RotateCookies"
)

var (
	reSNlM0e = regexp.MustCompile(`"SNlM0e":\s*"(.*?)"`)
	reCfb2h  = regexp.MustCompile(`"cfb2h":\s*"(.*?)"`)
	reFdrFJe = regexp.MustCompile(`"FdrFJe":\s*"(.*?)"`)
	reTuX5cc = regexp.MustCompile(`"TuX5cc":\s*"(.*?)"`)
	reQKIAYe = regexp.MustCompile(`"qKIAYe":\s*"(.*?)"`)
)

// GeminiWebCookie holds one browser cookie entry imported from Firefox/Chrome/Cookie-Editor.
type GeminiWebCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Secure   bool    `json:"secure,omitempty"`
	HTTPOnly bool    `json:"httpOnly,omitempty"`
	Expires  float64 `json:"expirationDate,omitempty"`
}

// GeminiWebModel describes a model discovered for a Gemini Web account via otAQ7b.
type GeminiWebModel struct {
	ModelID       string   `json:"modelId"`
	Name          string   `json:"name"`
	DisplayName   string   `json:"displayName"`
	Description   string   `json:"description,omitempty"`
	Capacity      int      `json:"capacity"`
	CapacityField int      `json:"capacityField"`
	ModelNumber   int      `json:"modelNumber"`
	Aliases       []string `json:"aliases,omitempty"`
}

// HeaderValue formats x-goog-ext-525001261-jspb for StreamGenerate.
func (m GeminiWebModel) HeaderValue(extendedThinking bool, headerSessionID string) string {
	tail := strconv.Itoa(m.Capacity)
	if m.CapacityField == 13 {
		tail = "null," + tail
	}
	thinkFlag := 1
	if extendedThinking {
		thinkFlag = 2
	}
	b, _ := json.Marshal([]any{
		1, nil, nil, nil, m.ModelID, nil, nil, 0, []int{4, 5, 6, 8}, nil, nil,
	})
	// Build exact JSPB prefix matching gemini_webapi.constants.build_model_header
	prefix := strings.TrimSuffix(string(b), "]")
	sessJSON, _ := json.Marshal(headerSessionID)
	return fmt.Sprintf(`%s,%s, null,null,%d,%d,%s]`, prefix, tail, m.ModelNumber, thinkFlag, string(sessJSON))
}

// GeminiWebUsageWindow describes one compute-usage window returned by jSf9Qc (5h / weekly).
type GeminiWebUsageWindow struct {
	RemainingCredits *float64 `json:"remainingCredits,omitempty"`
	UsageLevel       float64  `json:"usageLevel"`
	UsagePct         int      `json:"usagePct"`
	RemainingPct     int      `json:"remainingPct"`
	ResetAt          int64    `json:"resetAt,omitempty"` // unix ms
}

// GeminiWebAccount is the stored credential + metadata record on disk (0600).
type GeminiWebAccount struct {
	ID             string                `json:"id"`
	Label          string                `json:"label"`
	AuthUser       int                   `json:"authUser"`
	EmailMasked    string                `json:"emailMasked,omitempty"`
	Tier           string                `json:"tier,omitempty"`   // ULTRA, PRO, PLUS, FREE
	Status         string                `json:"status"`           // ready, tos_pending, expired, blocked, checking
	TosURL         string                `json:"tosUrl,omitempty"` // Non-empty when Status == "tos_pending"
	Detail         string                `json:"detail,omitempty"`
	Source         string                `json:"source"` // firefox | json
	Disabled       bool                  `json:"disabled,omitempty"`
	Priority       int                   `json:"priority,omitempty"`
	Cookies        []GeminiWebCookie     `json:"cookies"`
	Models         []GeminiWebModel      `json:"models,omitempty"`
	Usage5h        *GeminiWebUsageWindow `json:"usage5h,omitempty"`
	UsageWeekly    *GeminiWebUsageWindow `json:"usageWeekly,omitempty"`
	UsageUpdatedAt int64                 `json:"usageUpdatedAt,omitempty"`
	AddedAt        int64                 `json:"addedAt,omitempty"`
	UpdatedAt      time.Time             `json:"updatedAt,omitempty"`
}

// GeminiWebAccountSummary is the secret-free public view returned by API/CLI/Studio UI.
type GeminiWebAccountSummary struct {
	ID             string                `json:"id"`
	Label          string                `json:"label"`
	AuthUser       int                   `json:"authUser"`
	EmailMasked    string                `json:"emailMasked,omitempty"`
	Tier           string                `json:"tier,omitempty"`
	Status         string                `json:"status"`
	TosURL         string                `json:"tosUrl,omitempty"`
	Detail         string                `json:"detail,omitempty"`
	Source         string                `json:"source"`
	Disabled       bool                  `json:"disabled"`
	Priority       int                   `json:"priority"`
	Models         []GeminiWebModel      `json:"models,omitempty"`
	Usage5h        *GeminiWebUsageWindow `json:"usage5h,omitempty"`
	UsageWeekly    *GeminiWebUsageWindow `json:"usageWeekly,omitempty"`
	UsageUpdatedAt int64                 `json:"usageUpdatedAt,omitempty"`
	CooldownUntil  int64                 `json:"cooldownUntil,omitempty"`
	BackoffLevel   int                   `json:"backoffLevel,omitempty"`
	LastError      string                `json:"lastError,omitempty"`
	RequestCount   int64                 `json:"requestCount"`
	ErrorCount     int64                 `json:"errorCount"`
}

// GeminiWebSession is an initialized runtime session ready to execute RPCs for one account.
type GeminiWebSession struct {
	AccountID       string
	AuthUser        int
	AccessToken     string // SNlM0e
	BuildLabel      string // cfb2h
	SessionID       string // FdrFJe
	Language        string // TuX5cc
	PushID          string // qKIAYe
	HeaderSessionID string // UUID appended to JSPB header
	Client          *http.Client
	Models          []GeminiWebModel
	Tier            string
	LastRotateAt    time.Time
	ModelsFetchedAt time.Time

	mu    sync.Mutex
	reqID int
}

// NextReqID returns a monotonically increasing Google _reqid value.
func (s *GeminiWebSession) NextReqID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reqID <= 0 {
		s.reqID = 10000 + rand.Intn(89999)
	}
	id := s.reqID
	s.reqID += 100000
	return id
}

// BaseURL returns "https://gemini.google.com" or "https://gemini.google.com/u/{N}".
func (s *GeminiWebSession) BaseURL() string {
	return GeminiWebBaseURL(s.AuthUser)
}

// ResolveModel resolves requested alias/name/ID against this session's discovered models,
// falling back by capability family (flash/lite vs pro/thinking) before default slot 0.
func (s *GeminiWebSession) ResolveModel(name string) GeminiWebModel {
	s.mu.Lock()
	models := append([]GeminiWebModel(nil), s.Models...)
	s.mu.Unlock()
	if len(models) == 0 {
		return fallbackGeminiWebModel(name)
	}
	cand := canonicalGeminiWebSlug(name)
	// Pass 1: exact ModelID, primary Name, or DisplayName match always wins before aliases.
	for _, m := range models {
		if strings.EqualFold(m.ModelID, name) || strings.EqualFold(m.Name, name) || strings.EqualFold(m.DisplayName, name) || canonicalGeminiWebSlug(m.Name) == cand {
			return m
		}
	}
	// Pass 2: alias match.
	for _, m := range models {
		for _, a := range m.Aliases {
			if strings.EqualFold(a, name) || canonicalGeminiWebSlug(a) == cand {
				return m
			}
		}
	}
	// Pass 3: capability-family fallback (Flash/Lite vs Pro/Thinking) when Google rotates IDs.
	wantPro := strings.Contains(cand, "pro") || strings.Contains(cand, "neon") || strings.Contains(cand, "deep") || strings.Contains(cand, "think") || strings.Contains(cand, "ultra")
	wantFlash := strings.Contains(cand, "flash") || strings.Contains(cand, "hydrogen") || strings.Contains(cand, "lite") || strings.Contains(cand, "fast")
	for _, m := range models {
		if wantFlash && (m.ModelNumber == 1 || strings.Contains(strings.Join(m.Aliases, " "), "flash")) {
			return m
		}
		if wantPro && (m.ModelNumber == 3 || strings.Contains(strings.Join(m.Aliases, " "), "pro")) {
			return m
		}
	}
	return models[0]
}

// GeminiWebBaseURL formats the origin path for slot u.
func GeminiWebBaseURL(authUser int) string {
	if authUser > 0 {
		return fmt.Sprintf("%s/u/%d", geminiWebBaseOrigin, authUser)
	}
	return geminiWebBaseOrigin
}

type geminiWebStoreFile struct {
	Pool     PoolConfig         `json:"pool"`
	Accounts []GeminiWebAccount `json:"accounts"`
}

type gwAffinityEntry struct {
	accountID string
	expiresAt time.Time
}

// GeminiWebManager manages persisted Gemini Web accounts, HTTP sessions, and multi-account pooling.
type GeminiWebManager struct {
	path               string
	mu                 sync.Mutex
	sessionsMu         sync.Mutex
	sessions           map[string]*GeminiWebSession
	poolMu             sync.Mutex
	poolState          map[string]*accountPoolState
	convAffinity       map[string]gwAffinityEntry
	useSeq             atomic.Uint64
	storeLockMu        sync.Mutex
	lockDepth          int
	lockRelease        func()
	lastFFAutoReloadAt time.Time

	now       func() time.Time
	transport http.RoundTripper // test seam
}

// NewGeminiWebManager creates a manager backed by path (defaults to ~/.config/agy-byom/gemini_web_accounts.json).
func NewGeminiWebManager(path string) *GeminiWebManager {
	if strings.TrimSpace(path) == "" {
		dir, err := os.UserConfigDir()
		if err != nil || dir == "" {
			dir = "."
		}
		path = filepath.Join(dir, "agy-byom", "gemini_web_accounts.json")
	}
	return &GeminiWebManager{
		path:         path,
		sessions:     make(map[string]*GeminiWebSession),
		poolState:    make(map[string]*accountPoolState),
		convAffinity: make(map[string]gwAffinityEntry),
		now:          time.Now,
	}
}

// Path returns the store file path on disk.
func (m *GeminiWebManager) Path() string {
	return m.path
}

// SetTransport overrides HTTP transport (tests).
func (m *GeminiWebManager) SetTransport(rt http.RoundTripper) {
	m.sessionsMu.Lock()
	defer m.sessionsMu.Unlock()
	m.transport = rt
	m.sessions = make(map[string]*GeminiWebSession)
}

func (m *GeminiWebManager) lockStore(ctx context.Context) error {
	m.storeLockMu.Lock()
	if m.lockDepth > 0 {
		m.lockDepth++
		m.storeLockMu.Unlock()
		return nil
	}
	m.storeLockMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	rel, err := filelock.Acquire(ctx, m.path+".lock", storeLockTimeout)
	if err != nil {
		return err
	}

	m.storeLockMu.Lock()
	m.lockDepth = 1
	m.lockRelease = rel
	m.storeLockMu.Unlock()
	return nil
}

func (m *GeminiWebManager) unlockStore() {
	m.storeLockMu.Lock()
	defer m.storeLockMu.Unlock()
	if m.lockDepth <= 0 {
		return
	}
	m.lockDepth--
	if m.lockDepth == 0 && m.lockRelease != nil {
		m.lockRelease()
		m.lockRelease = nil
	}
}

func (m *GeminiWebManager) loadLocked() (geminiWebStoreFile, error) {
	var data geminiWebStoreFile
	data.Pool = PoolConfig{Strategy: PoolStrategyRoundRobin, StickyLimit: 1}
	info, err := os.Lstat(m.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return data, nil
		}
		return data, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return data, fmt.Errorf("refusing symlinked cookie store %s", m.path)
	}
	raw, err := os.ReadFile(m.path)
	if err != nil {
		return data, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return data, nil
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return data, err
	}
	data.Pool = NormalizePoolConfig(data.Pool)
	return data, nil
}

func (m *GeminiWebManager) saveLocked(data geminiWebStoreFile) error {
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(m.path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked cookie store %s", m.path)
	}
	data.Pool = NormalizePoolConfig(data.Pool)
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".gw-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	_ = tmp.Chmod(0o600)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, m.path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// ParseGeminiWebCookies parses browser cookie JSON (array, {cookies: [...]}, or name->value map).
func ParseGeminiWebCookies(raw []byte) ([]GeminiWebCookie, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, errors.New("empty cookie payload")
	}
	var list []GeminiWebCookie
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, fmt.Errorf("invalid cookie JSON array: %w", err)
		}
	} else {
		var wrapper struct {
			Cookies []GeminiWebCookie `json:"cookies"`
		}
		if err := json.Unmarshal([]byte(trimmed), &wrapper); err == nil && len(wrapper.Cookies) > 0 {
			list = wrapper.Cookies
		} else {
			var kv map[string]string
			if err := json.Unmarshal([]byte(trimmed), &kv); err != nil || len(kv) == 0 {
				return nil, errors.New("cookie JSON must be an array of cookies, {\"cookies\": [...]}, or a {name: value} object")
			}
			for k, v := range kv {
				if strings.TrimSpace(k) != "" && v != "" {
					list = append(list, GeminiWebCookie{
						Name:   k,
						Value:  v,
						Domain: ".google.com",
						Path:   "/",
						Secure: true,
					})
				}
			}
		}
	}

	now := float64(time.Now().Unix())
	out := make([]GeminiWebCookie, 0, len(list))
	hasAuth := false
	for _, c := range list {
		c.Name = strings.TrimSpace(c.Name)
		if c.Name == "" || c.Value == "" {
			continue
		}
		if c.Expires > 0 && c.Expires < now {
			continue
		}
		dom := strings.ToLower(strings.TrimSpace(c.Domain))
		if dom == "" {
			dom = ".google.com"
		}
		if !strings.HasSuffix(dom, "google.com") {
			continue
		}
		c.Domain = dom
		if c.Path == "" {
			c.Path = "/"
		}
		if c.Name == "__Secure-1PSID" || c.Name == "__Secure-3PSID" || c.Name == "SID" {
			hasAuth = true
		}
		out = append(out, c)
	}
	if !hasAuth {
		return nil, errors.New("no valid Google session cookies found (__Secure-1PSID / __Secure-3PSID / SID)")
	}
	return out, nil
}

// ImportCookies imports a cookie payload, expands multi-account /u/{N}/ slots via ListAccounts
// when autoExpand is true, initializes each slot's Gemini session (status, tier, models), and persists.
func (m *GeminiWebManager) ImportCookies(ctx context.Context, raw []byte, source, label string, autoExpand bool) ([]GeminiWebAccountSummary, error) {
	cookies, err := ParseGeminiWebCookies(raw)
	if err != nil {
		return nil, err
	}
	type discoveredSlot struct {
		AuthUser    int
		EmailMasked string
	}
	var slots []discoveredSlot
	if autoExpand {
		for _, s := range m.discoverAuthUsers(ctx, cookies) {
			slots = append(slots, discoveredSlot{AuthUser: s.AuthUser, EmailMasked: s.EmailMasked})
		}
	}
	if len(slots) == 0 {
		slots = []discoveredSlot{{AuthUser: 0}}
	}

	if source == "" {
		source = "json"
	}
	baseHash := cookieJarIdentity(cookies)
	now := m.now()

	var imported []GeminiWebAccount
	for _, sl := range slots {
		accID := fmt.Sprintf("gw_u%d_%s", sl.AuthUser, baseHash)
		lbl := strings.TrimSpace(label)
		if lbl == "" {
			if sl.EmailMasked != "" {
				lbl = fmt.Sprintf("%s (u=%d)", sl.EmailMasked, sl.AuthUser)
			} else if source == "firefox" {
				lbl = fmt.Sprintf("Firefox u=%d", sl.AuthUser)
			} else {
				lbl = fmt.Sprintf("Gemini Web u=%d", sl.AuthUser)
			}
		} else if len(slots) > 1 {
			lbl = fmt.Sprintf("%s u=%d", lbl, sl.AuthUser)
		}
		acc := GeminiWebAccount{
			ID:          accID,
			Label:       lbl,
			AuthUser:    sl.AuthUser,
			EmailMasked: sl.EmailMasked,
			Status:      "checking",
			Source:      source,
			Cookies:     cloneCookies(cookies),
			AddedAt:     now.UnixMilli(),
			UpdatedAt:   now.UTC(),
		}
		m.probeAccount(ctx, &acc)
		imported = append(imported, acc)
	}

	if err := m.lockStore(ctx); err != nil {
		return nil, err
	}
	defer m.unlockStore()

	m.mu.Lock()
	data, err := m.loadLocked()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	byID := make(map[string]int, len(data.Accounts))
	for i := range data.Accounts {
		byID[data.Accounts[i].ID] = i
	}
	nextPrio := len(data.Accounts) + 1
	for _, acc := range imported {
		if idx, exists := byID[acc.ID]; exists {
			acc.Disabled = data.Accounts[idx].Disabled
			acc.Priority = data.Accounts[idx].Priority
			data.Accounts[idx] = acc
		} else {
			acc.Priority = nextPrio
			nextPrio++
			data.Accounts = append(data.Accounts, acc)
		}
	}
	if err := m.saveLocked(data); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.mu.Unlock()

	return m.List()
}

// RefreshAll re-probes every stored account (to detect ToS acceptance or refreshed status/tier).
func (m *GeminiWebManager) RefreshAll(ctx context.Context) ([]GeminiWebAccountSummary, error) {
	m.mu.Lock()
	data, err := m.loadLocked()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	for i := range data.Accounts {
		m.probeAccount(ctx, &data.Accounts[i])
		m.sessionsMu.Lock()
		if data.Accounts[i].Status != "ready" {
			delete(m.sessions, data.Accounts[i].ID)
		} else if sess, ok := m.sessions[data.Accounts[i].ID]; ok {
			sess.mu.Lock()
			if len(data.Accounts[i].Models) > 0 {
				sess.Models = append([]GeminiWebModel(nil), data.Accounts[i].Models...)
			}
			if data.Accounts[i].Tier != "" {
				sess.Tier = data.Accounts[i].Tier
			}
			sess.ModelsFetchedAt = m.now()
			sess.mu.Unlock()
		}
		m.sessionsMu.Unlock()
	}
	if err := m.lockStore(ctx); err != nil {
		return nil, err
	}
	defer m.unlockStore()
	m.mu.Lock()
	current, err := m.loadLocked()
	if err == nil {
		byID := make(map[string]GeminiWebAccount, len(data.Accounts))
		for _, a := range data.Accounts {
			byID[a.ID] = a
		}
		for i := range current.Accounts {
			if upd, ok := byID[current.Accounts[i].ID]; ok {
				upd.Disabled = current.Accounts[i].Disabled
				upd.Priority = current.Accounts[i].Priority
				current.Accounts[i] = upd
			}
		}
		err = m.saveLocked(current)
	}
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return m.List()
}

// List returns secret-free summaries of all configured Gemini Web accounts.
func (m *GeminiWebManager) List() ([]GeminiWebAccountSummary, error) {
	m.mu.Lock()
	data, err := m.loadLocked()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	m.poolMu.Lock()
	defer m.poolMu.Unlock()

	nowMs := m.now().UnixMilli()
	out := make([]GeminiWebAccountSummary, 0, len(data.Accounts))
	for i, a := range data.Accounts {
		prio := a.Priority
		if prio == 0 {
			prio = i + 1
		}
		sum := GeminiWebAccountSummary{
			ID:             a.ID,
			Label:          a.Label,
			AuthUser:       a.AuthUser,
			EmailMasked:    a.EmailMasked,
			Tier:           a.Tier,
			Status:         a.Status,
			TosURL:         a.TosURL,
			Detail:         a.Detail,
			Source:         a.Source,
			Disabled:       a.Disabled,
			Priority:       prio,
			Models:         a.Models,
			Usage5h:        a.Usage5h,
			UsageWeekly:    a.UsageWeekly,
			UsageUpdatedAt: a.UsageUpdatedAt,
		}
		if st := m.poolState[a.ID]; st != nil {
			sum.RequestCount = st.RequestCount
			sum.ErrorCount = st.ErrorCount
			sum.BackoffLevel = st.BackoffLevel
			sum.LastError = st.LastError
			if until := st.ModelLocks[PoolLockAll]; until > nowMs {
				sum.CooldownUntil = until
			}
		}
		out = append(out, sum)
	}
	return out, nil
}

// PoolConfig returns current pool strategy.
func (m *GeminiWebManager) PoolConfig() (PoolConfig, error) {
	m.mu.Lock()
	data, err := m.loadLocked()
	m.mu.Unlock()
	return data.Pool, err
}

// SetPoolConfig persists strategy/sticky changes.
func (m *GeminiWebManager) SetPoolConfig(cfg PoolConfig) (PoolConfig, error) {
	cfg = NormalizePoolConfig(cfg)
	if err := m.lockStore(context.Background()); err != nil {
		return cfg, err
	}
	defer m.unlockStore()
	m.mu.Lock()
	defer m.mu.Unlock()
	data, err := m.loadLocked()
	if err != nil {
		return cfg, err
	}
	data.Pool = cfg
	return cfg, m.saveLocked(data)
}

// SetAccountEnabled toggles an account on/off without removing credentials.
func (m *GeminiWebManager) SetAccountEnabled(id string, enabled bool) ([]GeminiWebAccountSummary, error) {
	if err := m.lockStore(context.Background()); err != nil {
		return nil, err
	}
	defer m.unlockStore()
	m.mu.Lock()
	data, err := m.loadLocked()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	found := false
	for i := range data.Accounts {
		if data.Accounts[i].ID == id {
			data.Accounts[i].Disabled = !enabled
			data.Accounts[i].UpdatedAt = m.now().UTC()
			found = true
			break
		}
	}
	if !found {
		m.mu.Unlock()
		return nil, fmt.Errorf("gemini-web account %q not found", id)
	}
	if err := m.saveLocked(data); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.mu.Unlock()
	return m.List()
}

// RemoveAccount deletes an account and clears its cached session.
func (m *GeminiWebManager) RemoveAccount(id string) ([]GeminiWebAccountSummary, error) {
	if err := m.lockStore(context.Background()); err != nil {
		return nil, err
	}
	defer m.unlockStore()
	m.mu.Lock()
	data, err := m.loadLocked()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	kept := make([]GeminiWebAccount, 0, len(data.Accounts))
	found := false
	for _, a := range data.Accounts {
		if a.ID == id {
			found = true
			continue
		}
		kept = append(kept, a)
	}
	if !found {
		m.mu.Unlock()
		return nil, fmt.Errorf("gemini-web account %q not found", id)
	}
	data.Accounts = kept
	if err := m.saveLocked(data); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.mu.Unlock()

	m.sessionsMu.Lock()
	delete(m.sessions, id)
	m.sessionsMu.Unlock()
	m.poolMu.Lock()
	delete(m.poolState, id)
	m.poolMu.Unlock()
	return m.List()
}

// ResetCooldowns clears runtime backoff/cooldowns on all accounts.
func (m *GeminiWebManager) ResetCooldowns() {
	m.poolMu.Lock()
	defer m.poolMu.Unlock()
	for _, st := range m.poolState {
		st.ModelLocks = make(map[string]int64)
		st.BackoffLevel = 0
		st.LastError = ""
		st.LastErrorCode = 0
	}
}

// ListDiscoveredModels returns unified deduplicated models across ready accounts (plus safe defaults).
func (m *GeminiWebManager) ListDiscoveredModels() []GeminiWebModel {
	m.mu.Lock()
	data, err := m.loadLocked()
	m.mu.Unlock()
	if err == nil {
		seen := make(map[string]bool)
		var out []GeminiWebModel
		for _, a := range data.Accounts {
			if a.Disabled || a.Status != "ready" {
				continue
			}
			for _, md := range a.Models {
				if seen[md.ModelID] {
					continue
				}
				seen[md.ModelID] = true
				out = append(out, md)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return []GeminiWebModel{
		{ModelID: "gemini-auto", Name: "gemini-auto", DisplayName: "Gemini Auto", Capacity: 2, CapacityField: 12, ModelNumber: 1, Aliases: []string{"gemini-auto", "auto"}},
		{ModelID: "gemini-flash", Name: "gemini-flash", DisplayName: "Gemini Flash", Capacity: 2, CapacityField: 12, ModelNumber: 1, Aliases: []string{"gemini-flash", "flash"}},
	}
}

// AcquireSession picks the next healthy account session according to PoolConfig,
// skipping any account IDs already attempted in `tried`, initializing lazily if needed.
func (m *GeminiWebManager) AcquireSession(ctx context.Context, tried map[string]bool) (*GeminiWebSession, error) {
	return m.AcquireSessionForKey(ctx, "", tried)
}

// AcquireSessionForKey behaves like AcquireSession, preferring the healthy account
// pinned to sessionKey (for prefix/cid & upload cache locality across multi-turn chats).
func (m *GeminiWebManager) AcquireSessionForKey(ctx context.Context, sessionKey string, tried map[string]bool) (*GeminiWebSession, error) {
	m.mu.Lock()
	data, err := m.loadLocked()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var candidates []GeminiWebAccount
	for _, a := range data.Accounts {
		if a.Disabled || tried[a.ID] {
			continue
		}
		if a.Status == "tos_pending" || a.Status == "blocked" {
			continue
		}
		candidates = append(candidates, a)
	}
	if len(candidates) == 0 {
		return nil, errors.New("no ready Gemini Web accounts configured (import Firefox or Cookie JSON in BYOM Studio)")
	}

	now := m.now()
	nowMs := now.UnixMilli()
	ordered := m.orderCandidates(candidates, data.Pool, nowMs)
	if len(ordered) == 0 {
		return nil, errors.New("all Gemini Web accounts are in temporary cooldown; try again shortly")
	}

	if sessionKey != "" {
		m.poolMu.Lock()
		aff, ok := m.convAffinity[sessionKey]
		m.poolMu.Unlock()
		if ok && now.Before(aff.expiresAt) {
			for i, c := range ordered {
				if c.ID == aff.accountID {
					if i > 0 {
						pinned := ordered[i]
						copy(ordered[1:i+1], ordered[:i])
						ordered[0] = pinned
					}
					break
				}
			}
		}
	}

	var lastErr error
	retriedFirefox := false
	for attempt := 0; attempt < 2; attempt++ {
		firefoxExpired := false
		for _, acc := range ordered {
			sess, err := m.ensureSession(ctx, acc)
			if err != nil {
				lastErr = err
				if acc.Source == "firefox" && isGeminiWebCookieExpiredErr(err) {
					firefoxExpired = true
				}
				m.MarkFailure(acc.ID, http.StatusUnauthorized, err.Error())
				continue
			}
			if sessionKey != "" {
				m.poolMu.Lock()
				if len(m.convAffinity) > 512 {
					for k, v := range m.convAffinity {
						if now.After(v.expiresAt) {
							delete(m.convAffinity, k)
						}
					}
					if len(m.convAffinity) > 512 {
						clear(m.convAffinity)
					}
				}
				m.convAffinity[sessionKey] = gwAffinityEntry{accountID: sess.AccountID, expiresAt: now.Add(geminiWebAffinityTTL)}
				m.poolMu.Unlock()
			}
			return sess, nil
		}
		if firefoxExpired && !retriedFirefox && m.tryAutoReloadFirefox(ctx) {
			retriedFirefox = true
			m.mu.Lock()
			reloaded, rerr := m.loadLocked()
			m.mu.Unlock()
			if rerr == nil {
				var refreshedCands []GeminiWebAccount
				for _, a := range reloaded.Accounts {
					if a.Disabled || tried[a.ID] || a.Status == "tos_pending" || a.Status == "blocked" {
						continue
					}
					refreshedCands = append(refreshedCands, a)
				}
				if len(refreshedCands) > 0 {
					m.ResetCooldowns()
					ordered = m.orderCandidates(refreshedCands, reloaded.Pool, m.now().UnixMilli())
					continue
				}
			}
		}
		break
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("failed to initialize any Gemini Web session")
}

// RefreshSessionModels refreshes otAQ7b model registry on an active session (e.g. after TTL
// or RPC 1050/1052 when Google adds/removes/replaces models) and persists updated models.
func (m *GeminiWebManager) RefreshSessionModels(ctx context.Context, sess *GeminiWebSession) bool {
	if sess == nil {
		return false
	}
	status, detail, models, tier, err := m.fetchUserStatus(ctx, sess)
	if err != nil || status != "ready" || len(models) == 0 {
		return false
	}
	sess.mu.Lock()
	sess.Models = models
	if tier != "" {
		sess.Tier = tier
	}
	sess.ModelsFetchedAt = m.now()
	sess.mu.Unlock()
	_ = detail

	if err := m.lockStore(ctx); err == nil {
		m.mu.Lock()
		if data, lerr := m.loadLocked(); lerr == nil {
			for i := range data.Accounts {
				if data.Accounts[i].ID == sess.AccountID {
					data.Accounts[i].Models = models
					if tier != "" {
						data.Accounts[i].Tier = tier
					}
					data.Accounts[i].UpdatedAt = m.now().UTC()
					_ = m.saveLocked(data)
					break
				}
			}
		}
		m.mu.Unlock()
		m.unlockStore()
	}
	return true
}

// PrewarmSessions lazily warms stored ready accounts so the first request skips cold SNlM0e init.
func (m *GeminiWebManager) PrewarmSessions(ctx context.Context) {
	m.mu.Lock()
	data, err := m.loadLocked()
	m.mu.Unlock()
	if err != nil || len(data.Accounts) == 0 {
		return
	}
	for _, a := range data.Accounts {
		if ctx.Err() != nil {
			return
		}
		if a.Disabled || a.Status == "tos_pending" || a.Status == "blocked" {
			continue
		}
		_, _ = m.ensureSession(ctx, a)
	}
}

// MarkSuccess records a successful generation for pool accounting.
func (m *GeminiWebManager) MarkSuccess(accountID string) {
	m.poolMu.Lock()
	defer m.poolMu.Unlock()
	st := m.gwPoolStateLocked(accountID)
	st.RequestCount++
	st.BackoffLevel = 0
	st.LastError = ""
	st.LastErrorCode = 0
	st.ConsecutiveUseCount++
	st.LastUsedAt = m.now().UnixMilli()
	st.LastUsedOrder = m.useSeq.Add(1)
}

// MarkFailure places an account in exponential cooldown on quota/auth/network errors.
func (m *GeminiWebManager) MarkFailure(accountID string, status int, msg string) {
	m.poolMu.Lock()
	defer m.poolMu.Unlock()
	st := m.gwPoolStateLocked(accountID)
	st.ErrorCount++
	st.BackoffLevel++
	if st.BackoffLevel > BackoffMaxLevel {
		st.BackoffLevel = BackoffMaxLevel
	}
	st.LastError = msg
	st.LastErrorCode = status
	nowMs := m.now().UnixMilli()
	st.LastErrorAt = nowMs
	cooldown := TransientCooldown
	if status == http.StatusTooManyRequests {
		cooldown = 2 * time.Minute
	} else if status == http.StatusUnauthorized || status == http.StatusForbidden {
		cooldown = AuthFailureCooldown
	}
	if st.BackoffLevel > 1 {
		scaled := BackoffBase << min(st.BackoffLevel-1, 10)
		if scaled > cooldown && scaled <= MaxRateLimitCooldown {
			cooldown = scaled
		}
	}
	st.ModelLocks[PoolLockAll] = nowMs + cooldown.Milliseconds()

	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		m.sessionsMu.Lock()
		delete(m.sessions, accountID)
		m.sessionsMu.Unlock()
	}
}

func (m *GeminiWebManager) gwPoolStateLocked(id string) *accountPoolState {
	st, ok := m.poolState[id]
	if !ok {
		st = &accountPoolState{ModelLocks: make(map[string]int64)}
		m.poolState[id] = st
	}
	if st.ModelLocks == nil {
		st.ModelLocks = make(map[string]int64)
	}
	return st
}

func (m *GeminiWebManager) orderCandidates(accounts []GeminiWebAccount, pool PoolConfig, nowMs int64) []GeminiWebAccount {
	m.poolMu.Lock()
	defer m.poolMu.Unlock()

	var ready []GeminiWebAccount
	for _, a := range accounts {
		st := m.gwPoolStateLocked(a.ID)
		if until := st.ModelLocks[PoolLockAll]; until > nowMs {
			continue
		}
		ready = append(ready, a)
	}
	if len(ready) == 0 {
		return nil
	}

	// Prefer higher tier (ULTRA > PRO > PLUS > FREE), then non-exhausted 5h quota,
	// then higher remaining 5h percentage, then fill-first vs round-robin.
	sort.SliceStable(ready, func(i, j int) bool {
		ti, tj := tierRank(ready[i].Tier), tierRank(ready[j].Tier)
		if ti != tj {
			return ti > tj
		}
		if ready[i].Usage5h != nil && ready[j].Usage5h != nil {
			ei := ready[i].Usage5h.RemainingPct <= 0
			ej := ready[j].Usage5h.RemainingPct <= 0
			if ei != ej {
				return !ei
			}
			if pool.Strategy == PoolStrategyFillFirst && ready[i].Usage5h.RemainingPct != ready[j].Usage5h.RemainingPct {
				return ready[i].Usage5h.RemainingPct > ready[j].Usage5h.RemainingPct
			}
		}
		si, sj := m.gwPoolStateLocked(ready[i].ID), m.gwPoolStateLocked(ready[j].ID)
		if pool.Strategy == PoolStrategyRoundRobin {
			return si.LastUsedOrder < sj.LastUsedOrder
		}
		pi, pj := ready[i].Priority, ready[j].Priority
		if pi != pj {
			return pi < pj
		}
		return si.LastUsedOrder < sj.LastUsedOrder
	})
	return ready
}

func tierRank(tier string) int {
	switch strings.ToUpper(tier) {
	case "ULTRA":
		return 4
	case "PRO":
		return 3
	case "PLUS":
		return 2
	case "FREE":
		return 1
	default:
		return 0
	}
}

func (m *GeminiWebManager) ensureSession(ctx context.Context, acc GeminiWebAccount) (*GeminiWebSession, error) {
	m.sessionsMu.Lock()
	sess := m.sessions[acc.ID]
	m.sessionsMu.Unlock()
	if sess != nil && sess.AccessToken != "" {
		sess.mu.Lock()
		dueRotate := sess.LastRotateAt.IsZero() || m.now().Sub(sess.LastRotateAt) >= geminiWebRotateInterval
		dueModels := sess.ModelsFetchedAt.IsZero() || m.now().Sub(sess.ModelsFetchedAt) >= geminiWebModelsTTL
		sess.mu.Unlock()
		if dueRotate {
			_ = m.RotateSessionCookies(ctx, sess, false)
		}
		if dueModels {
			m.RefreshSessionModels(ctx, sess)
		}
		return sess, nil
	}
	fresh, status, detail, models, tier, err := m.initSession(ctx, acc)
	if err != nil {
		return nil, fmt.Errorf("%s (%s): %w", acc.Label, status, err)
	}
	if status != "ready" {
		return nil, fmt.Errorf("%s is %s (%s)", acc.Label, status, detail)
	}
	if len(models) > 0 {
		fresh.Models = models
	} else {
		fresh.Models = acc.Models
	}
	fresh.Tier = tier
	fresh.LastRotateAt = m.now()
	fresh.ModelsFetchedAt = m.now()
	m.sessionsMu.Lock()
	m.sessions[acc.ID] = fresh
	m.sessionsMu.Unlock()
	return fresh, nil
}

// RotateSessionCookies calls accounts.google.com/RotateCookies to refresh __Secure-1PSIDTS
// and persists any updated cookies back to disk so sessions stay valid when the browser is closed.
func (m *GeminiWebManager) RotateSessionCookies(ctx context.Context, sess *GeminiWebSession, force bool) error {
	if sess == nil || sess.Client == nil {
		return errors.New("session not initialized")
	}
	sess.mu.Lock()
	if !force && !sess.LastRotateAt.IsZero() && m.now().Sub(sess.LastRotateAt) < time.Minute {
		sess.mu.Unlock()
		return nil
	}
	sess.LastRotateAt = m.now()
	sess.mu.Unlock()

	rCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rCtx, http.MethodPost, geminiWebRotateURL, strings.NewReader(`[000,"-0000000000000000000"]`))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", geminiWebDefaultUserUA)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", geminiWebAccountsOrigin)

	resp, err := sess.Client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		m.sessionsMu.Lock()
		delete(m.sessions, sess.AccountID)
		m.sessionsMu.Unlock()
		return fmt.Errorf("cookie rotation unauthorized (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("cookie rotation returned HTTP %d", resp.StatusCode)
	}

	m.persistJarCookies(ctx, sess.AccountID, sess.Client)
	return nil
}

func (m *GeminiWebManager) persistJarCookies(ctx context.Context, accountID string, client *http.Client) {
	if client == nil || client.Jar == nil {
		return
	}
	updates := make(map[string]string)
	for _, rawU := range []string{"https://google.com/", "https://accounts.google.com/", "https://gemini.google.com/"} {
		u, err := url.Parse(rawU)
		if err != nil {
			continue
		}
		for _, c := range client.Jar.Cookies(u) {
			if c.Name != "" && c.Value != "" {
				updates[c.Name] = c.Value
			}
		}
	}
	if len(updates) == 0 {
		return
	}
	if err := m.lockStore(ctx); err != nil {
		return
	}
	defer m.unlockStore()
	m.mu.Lock()
	defer m.mu.Unlock()
	data, err := m.loadLocked()
	if err != nil {
		return
	}
	var targetPSID string
	for _, a := range data.Accounts {
		if a.ID == accountID {
			for _, c := range a.Cookies {
				if c.Name == "__Secure-1PSID" && c.Value != "" {
					targetPSID = c.Value
					break
				}
			}
			break
		}
	}

	changed := false
	var touchedSiblingIDs []string
	for i := range data.Accounts {
		isTarget := data.Accounts[i].ID == accountID
		isSibling := false
		if !isTarget && targetPSID != "" {
			for _, c := range data.Accounts[i].Cookies {
				if c.Name == "__Secure-1PSID" && c.Value == targetPSID {
					isSibling = true
					break
				}
			}
		}
		if !isTarget && !isSibling {
			continue
		}
		acctChanged := false
		for j := range data.Accounts[i].Cookies {
			c := &data.Accounts[i].Cookies[j]
			if isSibling && c.Name != "__Secure-1PSIDTS" && c.Name != "__Secure-3PSIDTS" && c.Name != "__Secure-1PSIDCC" && c.Name != "__Secure-3PSIDCC" && c.Name != "SIDCC" {
				continue
			}
			if nv, ok := updates[c.Name]; ok && nv != "" && nv != c.Value {
				c.Value = nv
				acctChanged = true
				changed = true
			}
		}
		if acctChanged {
			data.Accounts[i].UpdatedAt = m.now().UTC()
			if isSibling {
				touchedSiblingIDs = append(touchedSiblingIDs, data.Accounts[i].ID)
			}
		}
	}
	if changed {
		_ = m.saveLocked(data)
		if len(touchedSiblingIDs) > 0 {
			m.sessionsMu.Lock()
			for _, sid := range touchedSiblingIDs {
				delete(m.sessions, sid)
			}
			m.sessionsMu.Unlock()
		}
	}
}

func isGeminiWebCookieExpiredErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "snlm0e") || strings.Contains(low, "servicelogin") || strings.Contains(low, "expired") || strings.Contains(low, "unauthorized")
}

func (m *GeminiWebManager) tryAutoReloadFirefox(ctx context.Context) bool {
	now := m.now()
	m.poolMu.Lock()
	if !m.lastFFAutoReloadAt.IsZero() && now.Sub(m.lastFFAutoReloadAt) < 20*time.Second {
		m.poolMu.Unlock()
		return false
	}
	m.lastFFAutoReloadAt = now
	m.poolMu.Unlock()

	if _, err := m.ImportFirefoxCookies(ctx, ""); err != nil {
		return false
	}
	return true
}

func (m *GeminiWebManager) probeAccount(ctx context.Context, acc *GeminiWebAccount) {
	sess, status, detail, models, tier, err := m.initSession(ctx, *acc)
	acc.UpdatedAt = m.now().UTC()
	if err != nil {
		if status == "" {
			status = "expired"
		}
		acc.Status = status
		acc.Detail = err.Error()
		if status == "tos_pending" {
			acc.TosURL = GeminiWebBaseURL(acc.AuthUser) + "/app"
		} else {
			acc.TosURL = ""
		}
		return
	}
	acc.Status = status
	acc.Detail = detail
	if tier != "" {
		acc.Tier = tier
	}
	if len(models) > 0 {
		acc.Models = models
	}
	if status == "tos_pending" {
		acc.TosURL = GeminiWebBaseURL(acc.AuthUser) + "/app"
	} else {
		acc.TosURL = ""
	}
	if sess != nil && status == "ready" {
		if u5, uw, uTier, uerr := m.fetchUsageInfo(ctx, sess); uerr == nil {
			if u5 != nil {
				acc.Usage5h = u5
			}
			if uw != nil {
				acc.UsageWeekly = uw
			}
			if uTier != "" {
				acc.Tier = uTier
				sess.Tier = uTier
			}
			acc.UsageUpdatedAt = m.now().UnixMilli()
		}
		sess.LastRotateAt = m.now()
		sess.ModelsFetchedAt = m.now()
		m.sessionsMu.Lock()
		m.sessions[acc.ID] = sess
		m.sessionsMu.Unlock()
	}
}

// FetchAllUsage refreshes jSf9Qc 5h/weekly quota metrics for ready Gemini Web accounts.
func (m *GeminiWebManager) FetchAllUsage(ctx context.Context, force bool) ([]GeminiWebAccountSummary, error) {
	m.mu.Lock()
	data, err := m.loadLocked()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	nowMs := m.now().UnixMilli()
	updated := make(map[string]GeminiWebAccount)
	for _, a := range data.Accounts {
		if a.Disabled || a.Status != "ready" {
			continue
		}
		if !force && a.UsageUpdatedAt > 0 && nowMs-a.UsageUpdatedAt < 60*1000 {
			continue
		}
		sess, err := m.ensureSession(ctx, a)
		if err != nil {
			continue
		}
		u5, uw, uTier, uerr := m.fetchUsageInfo(ctx, sess)
		if uerr != nil {
			continue
		}
		if u5 != nil {
			a.Usage5h = u5
		}
		if uw != nil {
			a.UsageWeekly = uw
		}
		if uTier != "" {
			a.Tier = uTier
		}
		a.UsageUpdatedAt = nowMs
		updated[a.ID] = a
	}
	if len(updated) > 0 {
		if err := m.lockStore(ctx); err == nil {
			m.mu.Lock()
			if cur, lerr := m.loadLocked(); lerr == nil {
				for i := range cur.Accounts {
					if u, ok := updated[cur.Accounts[i].ID]; ok {
						cur.Accounts[i].Usage5h = u.Usage5h
						cur.Accounts[i].UsageWeekly = u.UsageWeekly
						cur.Accounts[i].UsageUpdatedAt = u.UsageUpdatedAt
						if u.Tier != "" {
							cur.Accounts[i].Tier = u.Tier
						}
					}
				}
				_ = m.saveLocked(cur)
			}
			m.mu.Unlock()
			m.unlockStore()
		}
	}
	return m.List()
}

func (m *GeminiWebManager) newHTTPClient(cookies []GeminiWebCookie, authUser int) (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	byDomain := make(map[string][]*http.Cookie)
	for _, c := range cookies {
		if authUser > 0 && (c.Name == "OSID" || c.Name == "__Secure-OSID") {
			continue
		}
		dom := strings.TrimPrefix(c.Domain, ".")
		if dom == "" {
			dom = "google.com"
		}
		uStr := "https://" + dom + "/"
		byDomain[uStr] = append(byDomain[uStr], &http.Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Path:     c.Path,
			Domain:   c.Domain,
			Secure:   c.Secure,
			HttpOnly: c.HTTPOnly,
		})
	}
	for uStr, list := range byDomain {
		u, err := url.Parse(uStr)
		if err == nil {
			jar.SetCookies(u, list)
		}
	}
	tr := m.transport
	if tr == nil {
		tr = http.DefaultTransport
	}
	return &http.Client{
		Jar:       jar,
		Transport: tr,
		Timeout:   180 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			host := strings.ToLower(req.URL.Hostname())
			if req.URL.Scheme != "https" || (!strings.HasSuffix(host, ".google.com") && !strings.HasSuffix(host, ".googleapis.com") && host != "google.com") {
				return fmt.Errorf("blocked redirect outside Google domains: %s", req.URL.Host)
			}
			return nil
		},
	}, nil
}

type authUserSlot struct {
	AuthUser    int
	EmailMasked string
}

func (m *GeminiWebManager) discoverAuthUsers(ctx context.Context, cookies []GeminiWebCookie) []authUserSlot {
	client, err := m.newHTTPClient(cookies, 0)
	if err != nil {
		return nil
	}
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodPost, geminiWebAccountsOrigin+"/ListAccounts?gpsia=1&source=ChromiumBrowser&json=standard", strings.NewReader(" "))
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", geminiWebDefaultUserUA)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", geminiWebBaseOrigin)
	req.Header.Set("Referer", geminiWebBaseOrigin+"/")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(text, ")]}'") {
		if nl := strings.IndexByte(text, '\n'); nl >= 0 {
			text = text[nl+1:]
		}
	}
	var parsed []any
	if json.Unmarshal([]byte(text), &parsed) != nil || len(parsed) < 2 {
		return nil
	}
	accs, ok := parsed[1].([]any)
	if !ok {
		return nil
	}
	var slots []authUserSlot
	for idx, entry := range accs {
		arr, ok := entry.([]any)
		if !ok {
			continue
		}
		if len(arr) > 9 {
			if active, has := arr[9].(float64); has && active != 1 {
				continue
			}
		}
		email, _ := arr[3].(string)
		slots = append(slots, authUserSlot{
			AuthUser:    idx,
			EmailMasked: maskEmail(email),
		})
	}
	return slots
}

func (m *GeminiWebManager) initSession(ctx context.Context, acc GeminiWebAccount) (*GeminiWebSession, string, string, []GeminiWebModel, string, error) {
	client, err := m.newHTTPClient(acc.Cookies, acc.AuthUser)
	if err != nil {
		return nil, "expired", "", nil, "", err
	}
	initCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	appURL := GeminiWebBaseURL(acc.AuthUser) + "/app"
	req, err := http.NewRequestWithContext(initCtx, http.MethodGet, appURL, nil)
	if err != nil {
		return nil, "expired", "", nil, "", err
	}
	req.Header.Set("User-Agent", geminiWebDefaultUserUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	resp, err := client.Do(req)
	if err != nil {
		return nil, "expired", "", nil, "", err
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()

	if resp.Request != nil && resp.Request.URL != nil && strings.Contains(resp.Request.URL.Host, "accounts.google.com") {
		return nil, "expired", "redirected to Google Sign-In", nil, "", errors.New("session expired (redirected to ServiceLogin)")
	}
	if resp.StatusCode >= 400 {
		return nil, "expired", "", nil, "", fmt.Errorf("gemini.google.com returned HTTP %d", resp.StatusCode)
	}

	html := string(bodyBytes)
	snl := extractFirstGroup(reSNlM0e, html)
	if snl == "" {
		return nil, "expired", "missing SNlM0e token", nil, "", errors.New("missing SNlM0e token; cookies may be expired")
	}

	lang := extractFirstGroup(reTuX5cc, html)
	if lang == "" {
		lang = geminiWebDefaultLang
	}
	pushID := extractFirstGroup(reQKIAYe, html)
	if pushID == "" {
		pushID = geminiWebDefaultPushID
	}

	sess := &GeminiWebSession{
		AccountID:       acc.ID,
		AuthUser:        acc.AuthUser,
		AccessToken:     snl,
		BuildLabel:      extractFirstGroup(reCfb2h, html),
		SessionID:       extractFirstGroup(reFdrFJe, html),
		Language:        lang,
		PushID:          pushID,
		HeaderSessionID: newUUIDUpper(),
		Client:          client,
		reqID:           10000 + rand.Intn(89999),
	}

	status, detail, models, tier, rpcErr := m.fetchUserStatus(initCtx, sess)
	if rpcErr != nil {
		return sess, "expired", detail, nil, "", rpcErr
	}
	sess.Models = models
	sess.Tier = tier
	return sess, status, detail, models, tier, nil
}

func (m *GeminiWebManager) executeBatchRPC(ctx context.Context, sess *GeminiWebSession, rpcID, payload, sourcePath string) ([]any, error) {
	u, _ := url.Parse(sess.BaseURL() + "/_/BardChatUi/data/batchexecute")
	q := u.Query()
	q.Set("rpcids", rpcID)
	hl := sess.Language
	if rpcID == geminiWebGetUserStatusID {
		// Keep discovered model catalog names in English regardless of browser UI locale.
		hl = "en"
	}
	q.Set("hl", hl)
	q.Set("_reqid", strconv.Itoa(sess.NextReqID()))
	q.Set("rt", "c")
	q.Set("source-path", sourcePath)
	if sess.BuildLabel != "" {
		q.Set("bl", sess.BuildLabel)
	}
	if sess.SessionID != "" {
		q.Set("f.sid", sess.SessionID)
	}
	u.RawQuery = q.Encode()

	fReq, _ := json.Marshal([][][]any{{{rpcID, payload, nil, "generic"}}})
	form := url.Values{}
	form.Set("at", sess.AccessToken)
	form.Set("f.req", string(fReq))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", geminiWebDefaultUserUA)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=utf-8")
	req.Header.Set("Origin", geminiWebBaseOrigin)
	req.Header.Set("Referer", geminiWebBaseOrigin+"/")
	req.Header.Set("X-Same-Domain", "1")
	sessJSON, _ := json.Marshal(sess.HeaderSessionID)
	req.Header.Set(geminiWebModelHeaderKey, fmt.Sprintf(`[1,null,null,null,null,null,null,null,[4,5,6,8],null,null,null,null,null,null,null,%s]`, string(sessJSON)))
	req.Header.Set("x-goog-ext-73010989-jspb", "[0]")

	resp, err := sess.Client.Do(req)
	if err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned HTTP %d", rpcID, resp.StatusCode)
	}

	frames := ExtractGeminiRPCFrames(string(raw))
	for _, fr := range frames {
		arr, ok := fr.([]any)
		if !ok || len(arr) < 3 {
			continue
		}
		if id, _ := arr[1].(string); id != rpcID {
			continue
		}
		bodyStr, _ := arr[2].(string)
		if bodyStr == "" {
			continue
		}
		var partBody []any
		if json.Unmarshal([]byte(bodyStr), &partBody) == nil {
			return partBody, nil
		}
	}
	return nil, fmt.Errorf("%s payload missing", rpcID)
}

func (m *GeminiWebManager) fetchUserStatus(ctx context.Context, sess *GeminiWebSession) (string, string, []GeminiWebModel, string, error) {
	partBody, err := m.executeBatchRPC(ctx, sess, geminiWebGetUserStatusID, "[]", "/app")
	if err != nil {
		return "expired", err.Error(), nil, "", err
	}
	code, hasCode := JSPBInt(partBody, 14)
	status, detail := mapAccountStatusCode(code, hasCode)

	tierFlags, _ := JSPBNested(partBody, 16).([]any)
	capFlags, _ := JSPBNested(partBody, 17).([]any)
	capacity, capacityField, tier := computeCapacityAndTier(tierFlags, capFlags)

	models := parseModelsFromOT(partBody, capacity, capacityField)
	return status, detail, models, tier, nil
}

func (m *GeminiWebManager) fetchUsageInfo(ctx context.Context, sess *GeminiWebSession) (*GeminiWebUsageWindow, *GeminiWebUsageWindow, string, error) {
	partBody, err := m.executeBatchRPC(ctx, sess, geminiWebGetUsageInfoID, "[]", "/usage")
	if err != nil {
		return nil, nil, "", err
	}
	var tierLabel string
	if tid, ok := JSPBInt(partBody, 0); ok {
		switch tid {
		case 1:
			tierLabel = "FREE"
		case 2:
			tierLabel = "PRO"
		case 3, 6:
			tierLabel = "ULTRA"
		case 4:
			tierLabel = "PLUS"
		}
	}
	items, _ := JSPBNested(partBody, 1).([]any)
	var w5h, wWeek *GeminiWebUsageWindow
	for _, it := range items {
		metricType, ok := JSPBInt(it, 2)
		if !ok || metricType == 3 {
			continue
		}
		usageLvl := 0.0
		if ul, ok := JSPBNested(it, 1).(float64); ok {
			usageLvl = ul
		}
		pctUsed := int(usageLvl*100 + 0.5)
		if pctUsed < 0 {
			pctUsed = 0
		} else if pctUsed > 100 {
			pctUsed = 100
		}
		win := &GeminiWebUsageWindow{
			UsageLevel:   usageLvl,
			UsagePct:     pctUsed,
			RemainingPct: 100 - pctUsed,
		}
		if rem, ok := JSPBNested(it, 0).(float64); ok {
			r := rem
			win.RemainingCredits = &r
		}
		if rts, ok := JSPBInt(it, 3, 0, 0); ok && rts > 0 {
			win.ResetAt = int64(rts) * 1000
		}
		switch metricType {
		case 1:
			w5h = win
		case 2:
			wWeek = win
		}
	}
	return w5h, wWeek, tierLabel, nil
}

func mapAccountStatusCode(code int, present bool) (string, string) {
	if !present || code == 1000 {
		return "ready", "Account is authorized"
	}
	switch code {
	case 1040, 1042:
		return "tos_pending", "Open Gemini in browser and accept the latest Terms of Service"
	case 1016:
		return "expired", "Cookies expired or unauthenticated"
	case 1060:
		return "blocked", "Gemini is unavailable in this region"
	case 1014, 1021, 1054, 1057:
		return "blocked", fmt.Sprintf("Account access blocked (code %d)", code)
	default:
		return "blocked", fmt.Sprintf("Account unavailable (code %d)", code)
	}
}

func computeCapacityAndTier(tierFlags, capFlags []any) (int, int, string) {
	has := func(list []any, target int) bool {
		for _, item := range list {
			if n, ok := item.(float64); ok && int(n) == target {
				return true
			}
		}
		return false
	}
	if has(tierFlags, 21) {
		return 1, 13, "PRO"
	}
	if has(tierFlags, 22) {
		return 2, 13, "PRO"
	}
	if has(capFlags, 115) {
		return 4, 12, "PLUS"
	}
	if has(tierFlags, 16) || has(capFlags, 106) || has(tierFlags, 8) || has(capFlags, 19) {
		cap := 2
		if has(tierFlags, 16) || has(capFlags, 106) {
			cap = 3
		}
		return cap, 12, "PRO"
	}
	return 1, 12, "FREE"
}

func parseModelsFromOT(partBody []any, capacity, capacityField int) []GeminiWebModel {
	modelsRaw, ok := JSPBNested(partBody, 15).([]any)
	if !ok {
		return nil
	}
	var out []GeminiWebModel
	for _, entry := range modelsRaw {
		arr, ok := entry.([]any)
		if !ok || len(arr) == 0 {
			continue
		}
		mid := JSPBString(arr, 0)
		if mid == "" {
			continue
		}
		cat := JSPBString(arr, 1)
		if cat == "" {
			cat = JSPBString(arr, 10)
		}
		disp := JSPBString(arr, 11)
		if disp == "" {
			disp = JSPBString(arr, 19)
		}
		if disp == "" {
			disp = cat
		}
		desc := JSPBString(arr, 12)
		if desc == "" {
			desc = JSPBString(arr, 2)
		}
		modelNum := 1
		if n, ok := JSPBInt(arr, 17); ok {
			modelNum = n
		} else if n2, ok := JSPBInt(arr, 9); ok {
			modelNum = n2
		}

		primary, aliases := deriveGeminiWebNames(mid, cat, disp)
		out = append(out, GeminiWebModel{
			ModelID:       mid,
			Name:          primary,
			DisplayName:   firstNonEmpty(disp, cat, mid),
			Description:   desc,
			Capacity:      capacity,
			CapacityField: capacityField,
			ModelNumber:   modelNum,
			Aliases:       aliases,
		})
	}
	return out
}

func deriveGeminiWebNames(modelID, cat, disp string) (string, []string) {
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			seen[s] = true
		}
	}
	add(modelID)
	slug := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.ReplaceAll(s, " ", "-")
		return s
	}
	if cat != "" {
		cSlug := slug(cat)
		add(cat)
		add(cSlug)
		add("gemini-" + cSlug)
	}
	if disp != "" {
		dSlug := slug(disp)
		add(disp)
		add(dSlug)
		add("gemini-" + dSlug)
	}
	var primary string
	switch {
	case cat != "":
		primary = "gemini-" + slug(cat)
	case disp != "":
		primary = "gemini-" + slug(disp)
	default:
		primary = "gemini-" + modelID
	}
	// Map Vietnamese / localized slugs cleanly onto English friendly aliases too.
	lowerPrimary := canonicalGeminiWebSlug(primary)
	switch {
	case strings.Contains(lowerPrimary, "tu-dong") || strings.Contains(lowerPrimary, "auto"):
		add("gemini-auto")
		primary = "gemini-auto"
	case strings.Contains(lowerPrimary, "hydrogen"):
		add("gemini-4-hydrogen")
		add("gemini-flash")
		primary = "gemini-4-hydrogen"
	case strings.Contains(lowerPrimary, "flash") || strings.Contains(lowerPrimary, "nhanh"):
		add("gemini-flash")
		primary = "gemini-flash"
	case strings.Contains(lowerPrimary, "neon"):
		add("gemini-neon")
		add("gemini-pro")
		primary = "gemini-neon"
	case strings.Contains(lowerPrimary, "pro") || strings.Contains(lowerPrimary, "tu-duy"):
		add("gemini-pro")
		primary = "gemini-pro"
	}
	add(primary)
	aliases := make([]string, 0, len(seen))
	for k := range seen {
		aliases = append(aliases, k)
	}
	sort.Strings(aliases)
	return primary, aliases
}

func canonicalGeminiWebSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	repl := strings.NewReplacer(
		"ự", "u", "ứ", "u", "ừ", "u", "ử", "u", "ữ", "u", "ư", "u",
		"đ", "d",
		"ộ", "o", "ố", "o", "ồ", "o", "ổ", "o", "ỗ", "o", "ô", "o", "ơ", "o", "ớ", "o", "ờ", "o", "ở", "o", "ỡ", "o", "ợ", "o",
		"ấ", "a", "ầ", "a", "ẩ", "a", "ẫ", "a", "ậ", "a", "â", "a", "ă", "a", "ắ", "a", "ằ", "a", "ẳ", "a", "ẵ", "a", "ặ", "a",
		"ế", "e", "ề", "e", "ể", "e", "ễ", "e", "ệ", "e", "ê", "e",
		"í", "i", "ì", "i", "ỉ", "i", "ĩ", "i", "ị", "i",
		"_", "-", " ", "-",
	)
	return repl.Replace(s)
}

func fallbackGeminiWebModel(name string) GeminiWebModel {
	low := canonicalGeminiWebSlug(name)
	switch {
	case strings.Contains(low, "flash") || strings.Contains(low, "hydrogen"):
		return GeminiWebModel{ModelID: "", Name: "gemini-flash", DisplayName: "Gemini Flash", Capacity: 2, CapacityField: 12, ModelNumber: 1}
	case strings.Contains(low, "neon") || strings.Contains(low, "pro"):
		return GeminiWebModel{ModelID: "", Name: "gemini-pro", DisplayName: "Gemini Pro", Capacity: 2, CapacityField: 12, ModelNumber: 3}
	default:
		return GeminiWebModel{ModelID: "", Name: "gemini-auto", DisplayName: "Gemini Auto", Capacity: 2, CapacityField: 12, ModelNumber: 1}
	}
}

func cloneCookies(in []GeminiWebCookie) []GeminiWebCookie {
	out := make([]GeminiWebCookie, len(in))
	copy(out, in)
	return out
}

func cookieJarIdentity(cookies []GeminiWebCookie) string {
	var parts []string
	for _, c := range cookies {
		if c.Name == "__Secure-1PSID" || c.Name == "SID" {
			parts = append(parts, c.Name+"="+c.Value)
		}
	}
	sort.Strings(parts)
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:6])
}

func maskEmail(email string) string {
	email = strings.TrimSpace(email)
	at := strings.IndexByte(email, '@')
	if at <= 0 {
		return ""
	}
	local, dom := email[:at], email[at+1:]
	if len(local) <= 2 {
		return local[:1] + "***@" + dom
	}
	return local[:2] + "***@" + dom
}

func extractFirstGroup(re *regexp.Regexp, text string) string {
	m := re.FindStringSubmatch(text)
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

func newUUIDUpper() string {
	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X",
		rand.Uint32(),
		uint16(rand.Uint32()),
		uint16((rand.Uint32()&0x0fff)|0x4000),
		uint16((rand.Uint32()&0x3fff)|0x8000),
		uint64(rand.Int63n(1<<48)),
	)
}
