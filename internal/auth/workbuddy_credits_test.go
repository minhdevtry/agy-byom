package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func creditSummary(pkgs ...map[string]any) map[string]any {
	items := make([]any, len(pkgs))
	for i, pkg := range pkgs {
		items[i] = pkg
	}
	return map[string]any{
		"Packages": items, "SubscriptionPackageCode": "test-plan",
		"SubscriptionPackageName": "Synthetic plan", "IsPaidUser": false,
	}
}

func creditPkg(total, remaining, used any) map[string]any {
	return map[string]any{"CycleTotalCapacity": total, "CycleRemainCapacity": remaining, "CycleUsedCapacity": used}
}

func TestNormalizeWorkBuddyCreditsSumsAndKeepsUnknown(t *testing.T) {
	got, err := normalizeWorkBuddyCredits(creditSummary(creditPkg(100, 80, 20), creditPkg("25", "10", "15")), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if got.CreditsTotal == nil || *got.CreditsTotal != 125 || got.CreditsRemaining == nil || *got.CreditsRemaining != 90 || got.CreditsUsed == nil || *got.CreditsUsed != 35 {
		t.Fatalf("sums = %+v", got)
	}
	if got.PackageCount != 2 || got.PlanName != "Synthetic plan" || got.IsPaidUser == nil || *got.IsPaidUser {
		t.Fatalf("meta = %+v", got)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "PRIVATE") {
		t.Fatalf("normalized credits leaked extra fields: %s", raw)
	}

	unknown, err := normalizeWorkBuddyCredits(creditSummary(creditPkg("PRIVATE", 10, 2), creditPkg(100, 80, 20)), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if unknown.CreditsTotal != nil {
		t.Fatalf("invalid total became %v", *unknown.CreditsTotal)
	}
	if unknown.CreditsRemaining == nil || *unknown.CreditsRemaining != 90 {
		t.Fatalf("remaining = %v", unknown.CreditsRemaining)
	}

	empty, err := normalizeWorkBuddyCredits(map[string]any{"Packages": []any{}}, 1000)
	if err != nil || empty.CreditsTotal == nil || *empty.CreditsTotal != 0 {
		t.Fatalf("empty packages = %+v err=%v", empty, err)
	}
	if _, err := normalizeWorkBuddyCredits(map[string]any{"Packages": []any{nil}}, 1000); err == nil {
		t.Fatal("expected invalid envelope")
	}
}

func TestNormalizeWorkBuddyCreditPackagesWhitelistAndExpiry(t *testing.T) {
	expiry := time.Date(2030, 5, 12, 8, 30, 0, 0, time.UTC).UnixMilli()
	base, bonus := "TCACA_code_035_ArVxJcGDsm", "TCACA_code_037_WxOD3MpI2o"
	account := map[string]any{
		"PackageCode": bonus, "ResourceId": "SYNTHETIC_RESOURCE",
		"CycleCapacitySizePrecise": "80", "CycleCapacityRemainPrecise": "60",
		"DeductionEndTime": float64(expiry), "AccountId": "PRIVATE", "DealName": "PRIVATE",
	}
	got := normalizeWorkBuddyCreditPackages(workbuddyPackageRead{state: "complete", accounts: []map[string]any{account}}, creditSummary())
	if got.Count != 1 || got.Items[0].Kind != "bonus" || got.Items[0].Remaining == nil || *got.Items[0].Remaining != 60 {
		t.Fatalf("grant = %+v", got)
	}
	if got.Items[0].ExpiresAt == nil || *got.Items[0].ExpiresAt != expiry {
		t.Fatalf("expiry = %+v", got.Items[0])
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), "SYNTHETIC_RESOURCE") || strings.Contains(string(raw), bonus) {
		t.Fatalf("package projection leaked identifiers: %s", raw)
	}

	wall := normalizeWorkBuddyCreditPackages(workbuddyPackageRead{state: "complete", accounts: []map[string]any{{
		"PackageCode": bonus, "CycleCapacitySizePrecise": 10, "CycleCapacityRemainPrecise": 4,
		"DeductionEndTime": "2030-05-12 08:30:00",
	}}}, creditSummary()).Items[0]
	if wall.ExpiresAt != nil || wall.ExpiresText != "2030-05-12 08:30:00" {
		t.Fatalf("wall clock = %+v", wall)
	}

	daily := normalizeWorkBuddyCreditPackages(workbuddyPackageRead{state: "complete", accounts: []map[string]any{{
		"PackageCode": "TCACA_code_001_PqouKr6QWV", "DeductionEndTime": 0, "CycleEndTime": "2030-05-12 08:30:00",
		"CycleCapacitySizePrecise": 5, "CycleCapacityRemainPrecise": 5,
	}}}, map[string]any{"SubscriptionPackageCode": base}).Items[0]
	if daily.Kind != "daily" || daily.ExpiresText != "2030-05-12 08:30:00" {
		t.Fatalf("daily = %+v", daily)
	}

	slice := normalizeWorkBuddyCreditPackages(workbuddyPackageRead{state: "complete", accounts: []map[string]any{{
		"PackageCode": bonus, "CapacityType": 4,
		"SlicePeriodUsageDetails": []any{map[string]any{"SlicePeriodCapacitySizePrecise": "12.5", "SlicePeriodCapacityRemainPrecise": "4.5"}},
	}}}, creditSummary()).Items[0]
	if slice.Total == nil || *slice.Total != 12.5 || slice.Remaining == nil || *slice.Remaining != 4.5 || slice.Used == nil || *slice.Used != 8 {
		t.Fatalf("slice = %+v", slice)
	}
}

func TestWorkBuddyUsageCachesPersonalCreditsAndRefusesEnterprise(t *testing.T) {
	var summaries, packages atomic.Int32
	base, bonus, topup := "TCACA_code_035_ArVxJcGDsm", "TCACA_code_037_WxOD3MpI2o", "TCACA_code_036_lupO5WgNdG"
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/billing/meter/get-user-resource-summary":
			summaries.Add(1)
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer ACCESS" {
				t.Errorf("summary request = %s auth=%q", r.Method, r.Header.Get("Authorization"))
			}
			body, _ := io.ReadAll(r.Body)
			if strings.TrimSpace(string(body)) != "{}" {
				t.Errorf("summary body = %s", body)
			}
			_, _ = w.Write(workbuddyJSON(map[string]any{
				"Packages": []any{
					map[string]any{"PackageCode": base, "CycleTotalCapacity": 100, "CycleRemainCapacity": 80, "CycleUsedCapacity": 20},
					map[string]any{"PackageCode": bonus, "CycleTotalCapacity": 25, "CycleRemainCapacity": 10, "CycleUsedCapacity": 15},
					map[string]any{"PackageCode": topup, "CycleTotalCapacity": 50, "CycleRemainCapacity": 25, "CycleUsedCapacity": 25},
				},
				"SubscriptionPackageCode": base, "SubscriptionPackageName": "Synthetic plan", "IsPaidUser": true,
			}, 0, 200))
		case "/billing/meter/get-user-resource-paid-packages", "/billing/meter/get-user-resource-free-packages":
			packages.Add(1)
			if r.Header.Get("Accept-Language") != "en" {
				t.Errorf("package Accept-Language = %q", r.Header.Get("Accept-Language"))
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["OnlyValidPeriod"] != true || body["IsDisplayTotalInfo"] != true {
				t.Errorf("package body = %v", body)
			}
			codes, _ := body["PackageCodes"].([]any)
			accounts := make([]map[string]any, 0, len(codes))
			for _, code := range codes {
				accounts = append(accounts, map[string]any{
					"PackageCode": code, "ResourceId": "RID-" + code.(string),
					"CycleCapacitySizePrecise": 10, "CycleCapacityRemainPrecise": 4,
					"DeductionEndTime": float64(time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC).UnixMilli()),
					"AccountId":        "PRIVATE",
				})
			}
			_, _ = w.Write(workbuddyJSON(map[string]any{"Accounts": accounts, "TotalCount": len(accounts)}, 0, 200))
		default:
			http.NotFound(w, r)
		}
	})
	writeWorkBuddySession(t, liveSession())

	first, err := WorkBuddyUsage(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if first.Source != "remote" || first.CreditsRemaining == nil || *first.CreditsRemaining != 115 || first.PackageDetails.Count != 3 {
		t.Fatalf("first snapshot = %+v", first)
	}
	raw, _ := json.Marshal(first)
	if strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), "RID-") || strings.Contains(string(raw), "ACCESS") {
		t.Fatalf("usage leaked private fields: %s", raw)
	}
	second, err := WorkBuddyUsage(context.Background(), false)
	if err != nil || second.Source != "cache" || summaries.Load() != 1 {
		t.Fatalf("cache = %+v err=%v summaries=%d", second, err, summaries.Load())
	}
	if _, err := WorkBuddyUsage(context.Background(), true); err != nil || summaries.Load() != 2 {
		t.Fatalf("force refresh summaries=%d err=%v", summaries.Load(), err)
	}

	sess := liveSession()
	sess.EnterpriseID = "tenant"
	writeWorkBuddySession(t, sess)
	ResetWorkBuddyCreditsForTest()
	before := summaries.Load()
	if _, err := WorkBuddyUsage(context.Background(), true); err == nil || !strings.Contains(err.Error(), "personal accounts only") {
		t.Fatalf("enterprise credits error = %v", err)
	}
	if summaries.Load() != before {
		t.Fatal("enterprise credits reached the network")
	}
}

func TestWorkBuddyUsageServesStaleCacheOnTransientFailure(t *testing.T) {
	var fail atomic.Bool
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/billing/meter/get-user-resource-summary" {
			if fail.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"code":1}`))
				return
			}
			_, _ = w.Write(workbuddyJSON(creditSummary(creditPkg(100, 80, 20)), 0, 200))
			return
		}
		_, _ = w.Write(workbuddyJSON(map[string]any{"Accounts": []any{}, "TotalCount": 0}, 0, 200))
	})
	writeWorkBuddySession(t, liveSession())
	if _, err := WorkBuddyUsage(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	got, err := WorkBuddyUsage(context.Background(), true)
	if err != nil || !got.Stale || got.Source != "cache" || got.CreditsRemaining == nil || *got.CreditsRemaining != 80 {
		t.Fatalf("stale snapshot = %+v err=%v", got, err)
	}
}
