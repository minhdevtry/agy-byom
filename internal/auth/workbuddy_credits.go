package auth

// Read-only WorkBuddy credit summary and per-grant package details, ported
// from pi-workbuddy's native-credits.js and native-credit-packages.js.
// Personal accounts only. Missing numbers stay unknown; nothing here claims
// rewards, buys credits, or writes the credential store.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	workbuddyCreditTTL        = time.Minute
	workbuddyMaxCreditPkgs    = 2000
	workbuddyCreditPageSize   = 200
	workbuddyCreditMaxPages   = 10
	workbuddyCreditDetailWait = 15 * time.Second
)

var workbuddyCreditNumber = regexp.MustCompile(`^\d+(?:\.\d+)?$`)
var workbuddyPackageCode = regexp.MustCompile(`^[\w-]{1,128}$`)
var workbuddyISOExpiry = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:\d\d)$`)
var workbuddyWallClock = regexp.MustCompile(`^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d$`)

// Reviewed public product codes from WorkBuddy 5.8.4. Unknown codes are
// queried on both paid and free package routes.
var workbuddyCreditProducts = map[string][2]string{
	"TCACA_code_001_PqouKr6QWV": {"free", "daily"},
	"TCACA_code_002_AkiJS3ZHF5": {"paid", "base"},
	"TCACA_code_005_maRGyrHhw1": {"paid", "base"},
	"TCACA_code_003_FAnt7lcmRT": {"paid", "base"},
	"TCACA_code_006_DbXS0lrypC": {"free", "bonus"},
	"TCACA_code_007_nzdH5h4Nl0": {"free", "bonus"},
	"TCACA_code_008_cfWoLwvjU4": {"free", "base"},
	"TCACA_code_009_0XmEQc2xOf": {"paid", "topup"},
	"TCACA_code_023_4xbGhMrE6q": {"paid", "base"},
	"TCACA_code_026_BaESVICNoi": {"paid", "base"},
	"TCACA_code_027_0FCGVA6vSa": {"paid", "base"},
	"TCACA_code_028_NtpWi0jzXs": {"free", "bonus"},
	"TCACA_code_029_6wCGEWquYy": {"free", "bonus"},
	"TCACA_code_030_BjSt89qTvr": {"free", "bonus"},
	"TCACA_code_035_ArVxJcGDsm": {"free", "base"},
	"TCACA_code_036_lupO5WgNdG": {"paid", "topup"},
	"TCACA_code_037_WxOD3MpI2o": {"free", "bonus"},
	"TCACA_code_038_OhvqZtiPKr": {"paid", "topup"},
	"TCACA_code_039_KRcQj7wUat": {"free", "base"},
	"TCACA_code_040_mi9rCYg46x": {"free", "base"},
}

// WorkBuddyCreditGrant is one credit package after display sanitizing.
type WorkBuddyCreditGrant struct {
	Kind        string   `json:"kind"`
	Total       *float64 `json:"total"`
	Remaining   *float64 `json:"remaining"`
	Used        *float64 `json:"used"`
	ExpiresAt   *int64   `json:"expiresAt"`
	ExpiresText string   `json:"expiresText,omitempty"`
}

// WorkBuddyCreditPackages is the per-grant breakdown. State is complete,
// partial, or unavailable.
type WorkBuddyCreditPackages struct {
	State string                 `json:"state"`
	Count int                    `json:"count"`
	Items []WorkBuddyCreditGrant `json:"items"`
}

// WorkBuddyCredits is the personal-account credit snapshot shown in Studio.
type WorkBuddyCredits struct {
	CreditsTotal     *float64                `json:"creditsTotal"`
	CreditsRemaining *float64                `json:"creditsRemaining"`
	CreditsUsed      *float64                `json:"creditsUsed"`
	PackageCount     int                     `json:"packageCount"`
	FetchedAt        int64                   `json:"fetchedAt"`
	PlanCode         string                  `json:"planCode,omitempty"`
	PlanName         string                  `json:"planName,omitempty"`
	IsPaidUser       *bool                   `json:"isPaidUser,omitempty"`
	PackageDetails   WorkBuddyCreditPackages `json:"packageDetails"`
	Source           string                  `json:"source,omitempty"`
	Stale            bool                    `json:"stale,omitempty"`
	Error            string                  `json:"error,omitempty"`
}

type workbuddyCreditCache struct {
	mu   sync.Mutex
	key  string
	snap WorkBuddyCredits
	ok   bool
}

var workbuddyCredits workbuddyCreditCache

// ResetWorkBuddyCreditsForTest drops the in-memory credit cache.
func ResetWorkBuddyCreditsForTest() {
	workbuddyCredits.mu.Lock()
	workbuddyCredits.key = ""
	workbuddyCredits.snap = WorkBuddyCredits{}
	workbuddyCredits.ok = false
	workbuddyCredits.mu.Unlock()
}

func resetWorkBuddyCredits() { ResetWorkBuddyCreditsForTest() }

// WorkBuddyUsage reads personal-account credits. GET-style callers pass
// force=false and may receive a snapshot younger than one minute. POST
// refresh passes force=true. Transient failures may return the last good
// snapshot marked stale.
func WorkBuddyUsage(ctx context.Context, force bool) (WorkBuddyCredits, error) {
	sess, err := WorkBuddyAuthFor(ctx, false)
	if err != nil {
		return WorkBuddyCredits{}, err
	}
	if strings.TrimSpace(sess.EnterpriseID) != "" {
		return WorkBuddyCredits{}, errors.New("WorkBuddy credits are available for personal accounts only")
	}
	key := sess.UserID + "\x00" + sess.Domain + "\x00" + sess.EnterpriseID
	now := workbuddyNow()

	workbuddyCredits.mu.Lock()
	cached, have := workbuddyCredits.snap, workbuddyCredits.ok && workbuddyCredits.key == key
	workbuddyCredits.mu.Unlock()
	if have && !force && now.Sub(time.UnixMilli(cached.FetchedAt)) < workbuddyCreditTTL && now.UnixMilli() >= cached.FetchedAt {
		cached.Source = "cache"
		cached.Stale = false
		cached.Error = ""
		return cached, nil
	}

	snap, err := fetchWorkBuddyCredits(ctx, sess, now)
	if err != nil {
		if have && workbuddyCreditsPermitStale(err) {
			cached.Source = "cache"
			cached.Stale = true
			cached.Error = "WorkBuddy credits could not be refreshed."
			return cached, nil
		}
		resetWorkBuddyCredits()
		return WorkBuddyCredits{}, err
	}
	workbuddyCredits.mu.Lock()
	workbuddyCredits.key = key
	workbuddyCredits.snap = snap
	workbuddyCredits.ok = true
	workbuddyCredits.mu.Unlock()
	snap.Source = "remote"
	return snap, nil
}

func workbuddyCreditsPermitStale(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if strings.Contains(msg, "personal accounts only") || strings.Contains(msg, "not signed in") ||
		strings.Contains(msg, "sign in") || strings.Contains(msg, "cancelled") || strings.Contains(msg, "untrusted") {
		return false
	}
	if i := strings.Index(msg, "HTTP "); i >= 0 {
		var status int
		if _, scanErr := fmt.Sscanf(msg[i:], "HTTP %d", &status); scanErr == nil {
			return status == 408 || status == 429 || (status >= 500 && status <= 599)
		}
	}
	return true
}

func fetchWorkBuddyCredits(ctx context.Context, sess WorkBuddySession, now time.Time) (WorkBuddyCredits, error) {
	data, _, err := workbuddyRequest(ctx, http.MethodPost, "/billing/meter/get-user-resource-summary", &sess, nil, map[string]any{}, 0)
	if err != nil {
		return WorkBuddyCredits{}, err
	}
	var summary map[string]any
	if json.Unmarshal(data, &summary) != nil {
		return WorkBuddyCredits{}, errors.New("unsupported WorkBuddy credit summary")
	}
	snap, err := normalizeWorkBuddyCredits(summary, now.UnixMilli())
	if err != nil {
		return WorkBuddyCredits{}, err
	}
	detailCtx, cancel := context.WithTimeout(ctx, workbuddyCreditDetailWait)
	defer cancel()
	details := readWorkBuddyCreditPackages(detailCtx, sess, summary, now)
	snap.PackageDetails = normalizeWorkBuddyCreditPackages(details, summary)
	return snap, nil
}

func normalizeWorkBuddyCredits(data map[string]any, fetchedAt int64) (WorkBuddyCredits, error) {
	raw, ok := data["Packages"].([]any)
	if !ok || len(raw) > workbuddyMaxCreditPkgs {
		return WorkBuddyCredits{}, errors.New("unsupported WorkBuddy credit summary")
	}
	pkgs := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		pkg, ok := item.(map[string]any)
		if !ok {
			return WorkBuddyCredits{}, errors.New("unsupported WorkBuddy credit summary")
		}
		pkgs = append(pkgs, pkg)
	}
	out := WorkBuddyCredits{
		CreditsTotal:     sumWorkBuddyCapacity(pkgs, "CycleTotalCapacity"),
		CreditsRemaining: sumWorkBuddyCapacity(pkgs, "CycleRemainCapacity"),
		CreditsUsed:      sumWorkBuddyCapacity(pkgs, "CycleUsedCapacity"),
		PackageCount:     len(pkgs),
		FetchedAt:        fetchedAt,
		PlanCode:         workbuddyCreditText(data["SubscriptionPackageCode"]),
		PlanName:         workbuddyCreditText(data["SubscriptionPackageName"]),
	}
	if paid, ok := data["IsPaidUser"].(bool); ok {
		out.IsPaidUser = &paid
	}
	return out, nil
}

func sumWorkBuddyCapacity(pkgs []map[string]any, field string) *float64 {
	var sum float64
	for _, pkg := range pkgs {
		n := workbuddyCapacity(pkg[field])
		if n == nil || sum+*n > 9007199254740991 {
			return nil
		}
		sum += *n
	}
	return &sum
}

func workbuddyCapacity(value any) *float64 {
	switch v := value.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 9007199254740991 {
			return nil
		}
		return &v
	case float32:
		return workbuddyCapacity(float64(v))
	case int:
		return workbuddyCapacity(float64(v))
	case int64:
		return workbuddyCapacity(float64(v))
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return nil
		}
		return workbuddyCapacity(f)
	case string:
		s := strings.TrimSpace(v)
		if !workbuddyCreditNumber.MatchString(s) {
			return nil
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil
		}
		return workbuddyCapacity(f)
	default:
		return nil
	}
}

func workbuddyCreditText(value any) string {
	s, ok := value.(string)
	if !ok {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r < 32 || r == 127 || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(out) > 128 {
		runes := []rune(out)
		out = string(runes[:128])
	}
	return out
}

type workbuddyPackageRead struct {
	accounts []map[string]any
	state    string
}

func readWorkBuddyCreditPackages(ctx context.Context, sess WorkBuddySession, summary map[string]any, now time.Time) workbuddyPackageRead {
	raw, _ := summary["Packages"].([]any)
	if len(raw) > workbuddyMaxCreditPkgs {
		return workbuddyPackageRead{state: "unavailable"}
	}
	codes := make([]string, 0)
	seenCode := map[string]bool{}
	missingCode := false
	for _, item := range raw {
		pkg, _ := item.(map[string]any)
		code, _ := pkg["PackageCode"].(string)
		if !workbuddyPackageCode.MatchString(code) {
			missingCode = true
			continue
		}
		if !seenCode[code] {
			seenCode[code] = true
			codes = append(codes, code)
		}
	}
	if len(codes) == 0 {
		if len(raw) == 0 {
			return workbuddyPackageRead{state: "complete"}
		}
		return workbuddyPackageRead{state: "unavailable"}
	}

	day := now.Format("2006-01-02")
	type groupResult struct {
		accounts []map[string]any
		complete bool
	}
	results := make([]groupResult, 2)
	var wg sync.WaitGroup
	for i, group := range []string{"paid", "free"} {
		wg.Add(1)
		go func(i int, group string) {
			defer wg.Done()
			selected := make([]string, 0, len(codes))
			for _, code := range codes {
				prod, known := workbuddyCreditProducts[code]
				if !known || prod[0] == group {
					selected = append(selected, code)
				}
			}
			if len(selected) == 0 {
				results[i] = groupResult{complete: true}
				return
			}
			accounts := make([]map[string]any, 0)
			for page := 1; page <= workbuddyCreditMaxPages; page++ {
				if ctx.Err() != nil {
					results[i] = groupResult{accounts: accounts, complete: false}
					return
				}
				body := map[string]any{
					"PageNumber": page, "PageSize": workbuddyCreditPageSize, "PackageCodes": selected,
					"Status": []int{0, 3}, "OnlyValidPeriod": true, "IsDisplayTotalInfo": true,
				}
				if group == "paid" {
					body["NeedRenewInfo"] = true
				} else {
					body["SlicePeriodStartTime"] = day + " 00:00:00"
					body["SlicePeriodEndTime"] = day + " 23:59:59"
				}
				extra := make(http.Header)
				extra.Set("Accept-Language", "en")
				data, _, err := workbuddyRequest(ctx, http.MethodPost, "/billing/meter/get-user-resource-"+group+"-packages", &sess, extra, body, 0)
				if err != nil {
					results[i] = groupResult{accounts: accounts, complete: false}
					return
				}
				var pageData struct {
					Accounts   []map[string]any `json:"Accounts"`
					TotalCount *int             `json:"TotalCount"`
				}
				if json.Unmarshal(data, &pageData) != nil || pageData.TotalCount == nil || *pageData.TotalCount < 0 || pageData.Accounts == nil || len(pageData.Accounts) > workbuddyCreditPageSize {
					results[i] = groupResult{accounts: accounts, complete: false}
					return
				}
				for _, item := range pageData.Accounts {
					if item == nil {
						results[i] = groupResult{accounts: accounts, complete: false}
						return
					}
				}
				matching := make([]map[string]any, 0, len(pageData.Accounts))
				for _, item := range pageData.Accounts {
					code, _ := item["PackageCode"].(string)
					if containsString(selected, code) {
						matching = append(matching, item)
					}
				}
				accounts = append(accounts, matching...)
				if len(matching) != len(pageData.Accounts) {
					results[i] = groupResult{accounts: accounts, complete: false}
					return
				}
				if len(accounts) >= *pageData.TotalCount {
					results[i] = groupResult{accounts: accounts, complete: len(accounts) == *pageData.TotalCount}
					return
				}
				if len(pageData.Accounts) == 0 {
					results[i] = groupResult{accounts: accounts, complete: false}
					return
				}
			}
			results[i] = groupResult{accounts: accounts, complete: false}
		}(i, group)
	}
	wg.Wait()

	accounts := make([]map[string]any, 0)
	seenID := map[string]bool{}
	complete := !missingCode
	for _, result := range results {
		complete = complete && result.complete
		for _, item := range result.accounts {
			id := workbuddyResourceID(item["ResourceId"])
			if id != "" && seenID[id] {
				continue
			}
			if id != "" {
				seenID[id] = true
			}
			if len(accounts) < workbuddyMaxCreditPkgs {
				accounts = append(accounts, item)
			} else {
				complete = false
			}
		}
	}
	returned := map[string]bool{}
	for _, item := range accounts {
		if code, _ := item["PackageCode"].(string); code != "" {
			returned[code] = true
		}
	}
	for _, code := range codes {
		if !returned[code] {
			complete = false
		}
	}
	state := "unavailable"
	if complete {
		state = "complete"
	} else if len(accounts) > 0 {
		state = "partial"
	}
	return workbuddyPackageRead{accounts: accounts, state: state}
}

func workbuddyResourceID(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case float64:
		if v == math.Trunc(v) && v >= 0 && v <= 9007199254740991 {
			return strconv.FormatInt(int64(v), 10)
		}
	}
	return ""
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func normalizeWorkBuddyCreditPackages(details workbuddyPackageRead, summary map[string]any) WorkBuddyCreditPackages {
	if details.state != "complete" && details.state != "partial" {
		return WorkBuddyCreditPackages{State: "unavailable", Items: []WorkBuddyCreditGrant{}}
	}
	planCode, _ := summary["SubscriptionPackageCode"].(string)
	items := make([]WorkBuddyCreditGrant, 0, len(details.accounts))
	for _, item := range details.accounts {
		code, _ := item["PackageCode"].(string)
		kind := "other"
		if code != "" && code == planCode {
			kind = "base"
		} else if prod, ok := workbuddyCreditProducts[code]; ok {
			kind = prod[1]
		}
		var slice map[string]any
		if workbuddyCapacityType4(item["CapacityType"]) {
			if arr, ok := item["SlicePeriodUsageDetails"].([]any); ok && len(arr) > 0 {
				slice, _ = arr[0].(map[string]any)
			}
		}
		var total, remaining *float64
		if slice != nil {
			total = workbuddyCapacity(slice["SlicePeriodCapacitySizePrecise"])
			remaining = workbuddyCapacity(slice["SlicePeriodCapacityRemainPrecise"])
		} else {
			total = workbuddyCapacity(item["CycleCapacitySizePrecise"])
			remaining = workbuddyCapacity(item["CycleCapacityRemainPrecise"])
		}
		var used *float64
		if total != nil && remaining != nil && *total >= *remaining {
			u := *total - *remaining
			used = &u
		}
		candidates := []any{item["DeductionEndTime"], item["ExpiredTime"]}
		if kind == "daily" {
			candidates = []any{item["CycleEndTime"]}
		}
		grant := WorkBuddyCreditGrant{Kind: kind, Total: total, Remaining: remaining, Used: used}
		for _, candidate := range candidates {
			if ms := workbuddyCreditExpiryMillis(candidate); ms != nil {
				grant.ExpiresAt = ms
				break
			}
		}
		if grant.ExpiresAt == nil {
			for _, candidate := range candidates {
				if text := workbuddyExpiryWallClock(candidate); text != "" {
					grant.ExpiresText = text
					break
				}
			}
		}
		items = append(items, grant)
	}
	return WorkBuddyCreditPackages{State: details.state, Count: len(items), Items: items}
}

func workbuddyCapacityType4(value any) bool {
	switch v := value.(type) {
	case float64:
		return v == 4
	case int:
		return v == 4
	case int64:
		return v == 4
	case json.Number:
		f, err := v.Float64()
		return err == nil && f == 4
	case string:
		return strings.TrimSpace(v) == "4"
	default:
		return false
	}
}

func workbuddyCreditExpiryMillis(value any) *int64 {
	switch v := value.(type) {
	case float64:
		ms := int64(v)
		if float64(ms) == v && ms >= time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli() && ms <= 8640000000000000 {
			return &ms
		}
	case int:
		return workbuddyCreditExpiryMillis(float64(v))
	case int64:
		return workbuddyCreditExpiryMillis(float64(v))
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return nil
		}
		return workbuddyCreditExpiryMillis(f)
	case string:
		s := strings.TrimSpace(v)
		if s != "" && workbuddyCreditNumber.MatchString(s) && !strings.Contains(s, ".") {
			n, err := strconv.ParseInt(s, 10, 64)
			if err == nil {
				return workbuddyCreditExpiryMillis(float64(n))
			}
		}
		if workbuddyISOExpiry.MatchString(s) && workbuddyExpiryWallClock(s[:19]) != "" {
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
				ms := t.UnixMilli()
				return &ms
			}
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				ms := t.UnixMilli()
				return &ms
			}
		}
	}
	return nil
}

func workbuddyExpiryWallClock(value any) string {
	s, ok := value.(string)
	if !ok || !workbuddyWallClock.MatchString(s) {
		return ""
	}
	normalized := strings.Replace(s, " ", "T", 1)
	stamp, err := time.Parse("2006-01-02T15:04:05", normalized)
	if err != nil || stamp.Format("2006-01-02T15:04:05") != normalized {
		return ""
	}
	return strings.Replace(normalized, "T", " ", 1)
}
