package auth

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestGeminiFrameParserUTF16(t *testing.T) {
	inner := `[["wrb.fr","otAQ7b","[\"🚀xin chào\"]"]]`
	units := len(utf16.Encode([]rune("\n" + inner)))
	raw := ")]}'\n\n" + itoa(units) + "\n" + inner

	var p GeminiFrameParser
	var frames []any
	// Feed byte-by-byte across UTF-8 rune boundaries in chunks to verify incremental framing.
	for i := 0; i < len(raw); i += 5 {
		end := min(i+5, len(raw))
		frames = append(frames, p.Feed(raw[i:end])...)
	}
	frames = append(frames, p.Flush()...)
	if len(frames) != 1 {
		t.Fatalf("expected 1 frame, got %d (%#v)", len(frames), frames)
	}
	if got := JSPBString(frames[0], 1); got != "otAQ7b" {
		t.Fatalf("unexpected rpc id %q", got)
	}
}

func TestParseGeminiWebCookiesVariants(t *testing.T) {
	// Array format
	cookies, err := ParseGeminiWebCookies([]byte(`[{"name":"__Secure-1PSID","value":"v1","domain":".google.com"},{"name":"other","value":"x","domain":".example.com"}]`))
	if err != nil || len(cookies) != 1 {
		t.Fatalf("expected 1 google cookie, got %d err=%v", len(cookies), err)
	}
	// Map format
	cookies, err = ParseGeminiWebCookies([]byte(`{"SID":"s1","__Secure-1PSID":"p1"}`))
	if err != nil || len(cookies) != 2 {
		t.Fatalf("expected 2 cookies from map, got %d err=%v", len(cookies), err)
	}
	// Missing auth cookie error
	if _, err := ParseGeminiWebCookies([]byte(`[{"name":"NID","value":"x","domain":".google.com"}]`)); err == nil {
		t.Fatal("expected error when no session cookie is present")
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGeminiWebMultiAccountExpansionTOSAndPool(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "gemini_web_accounts.json")
	mgr := NewGeminiWebManager(storePath)

	sawOSIDOnU1 := false
	mgr.SetTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Host, "accounts.google.com") && strings.Contains(r.URL.Path, "ListAccounts"):
			body := `)]}'` + "\n" + `["gaia.l.a.r",[["gaia.l.a",1,"User Zero","zero@gmail.com","",0,0,0,null,1],["gaia.l.a",1,"User One","one@gmail.com","",0,0,0,null,1],["gaia.l.a",1,"User Two","two@gmail.com","",0,0,0,null,1]]]`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}, nil

		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.HasSuffix(r.URL.Path, "/app"):
			if strings.HasPrefix(r.URL.Path, "/u/1/") {
				for _, c := range r.Cookies() {
					if c.Name == "OSID" || c.Name == "__Secure-OSID" {
						sawOSIDOnU1 = true
					}
				}
			}
			html := `<script>"SNlM0e":"AT_TOKEN_XYZ","cfb2h":"boq_test","FdrFJe":"12345","TuX5cc":"en","qKIAYe":"feeds/test"</script>`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(html)), Header: make(http.Header), Request: r}, nil

		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.Contains(r.URL.Path, "batchexecute"):
			var statusVal any = 1000
			if strings.HasPrefix(r.URL.Path, "/u/2/") {
				statusVal = 1040 // TOS_PENDING
			}
			partBody, _ := json.Marshal(map[string]any{
				"15": statusVal, // test nested sparse/array below — build proper array
			})
			_ = partBody
			arr := make([]any, 18)
			arr[14] = statusVal
			arr[15] = []any{
				[]any{"56fdd199312815e2", "Nhanh", "Nhanh desc", nil, nil, nil, nil, nil, nil, 1, "Nhanh", "3 Flash", "Desc"},
				[]any{"e6fa609c3fa255c0", "Tư duy", "Tư duy desc", nil, nil, nil, nil, nil, nil, 3, "Tư duy", "3.1 Pro", "Desc"},
			}
			arr[16] = []any{8} // PRO
			arr[17] = []any{19}
			innerBytes, _ := json.Marshal(arr)
			outerBytes, _ := json.Marshal([]any{[]any{"wrb.fr", "otAQ7b", string(innerBytes)}})
			payload := ")]}'\n" + itoa(len(utf16.Encode([]rune("\n"+string(outerBytes))))) + "\n" + string(outerBytes)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil
		}
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("not found")), Header: make(http.Header), Request: r}, nil
	}))

	input := `[
		{"name":"__Secure-1PSID","value":"SECRET_PSID_VALUE","domain":".google.com"},
		{"name":"OSID","value":"SECRET_OSID_VALUE","domain":"gemini.google.com"}
	]`
	sums, err := mgr.ImportCookies(context.Background(), []byte(input), "firefox", "", true)
	if err != nil {
		t.Fatalf("ImportCookies failed: %v", err)
	}
	if len(sums) != 3 {
		t.Fatalf("expected 3 accounts expanded, got %d", len(sums))
	}
	if sawOSIDOnU1 {
		t.Fatal("OSID must be stripped on authuser > 0")
	}
	if sums[0].Status != "ready" || sums[0].Tier != "PRO" {
		t.Fatalf("u=0 status/tier unexpected: %+v", sums[0])
	}
	if sums[2].Status != "tos_pending" || sums[2].TosURL != "https://gemini.google.com/u/2/app" {
		t.Fatalf("u=2 tos_pending unexpected: %+v", sums[2])
	}

	// Verify serialized summaries contain zero secret cookie values.
	b, _ := json.Marshal(sums)
	if strings.Contains(string(b), "SECRET_PSID_VALUE") || strings.Contains(string(b), "SECRET_OSID_VALUE") {
		t.Fatal("summary JSON leaked secret cookies")
	}

	// Verify pool skips tos_pending (u=2) and rotates between u=0 and u=1.
	s1, err := mgr.AcquireSession(context.Background(), nil)
	if err != nil {
		t.Fatalf("AcquireSession 1: %v", err)
	}
	mgr.MarkSuccess(s1.AccountID)
	s2, err := mgr.AcquireSession(context.Background(), nil)
	if err != nil {
		t.Fatalf("AcquireSession 2: %v", err)
	}
	if s1.AuthUser == s2.AuthUser {
		t.Fatalf("expected round-robin to alternate accounts, both picked u=%d", s1.AuthUser)
	}
	if s1.AuthUser == 2 || s2.AuthUser == 2 {
		t.Fatal("tos_pending account u=2 must never be selected")
	}
}

func TestGeminiWebRotateCookiesAndUsage(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "gemini_web_accounts.json")
	mgr := NewGeminiWebManager(storePath)

	mgr.SetTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Host, "accounts.google.com") && strings.Contains(r.URL.Path, "ListAccounts"):
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(")]}'\n" + `["gaia.l.a.r",[["gaia.l.a",1,"U0","u0@gmail.com","",0,0,0,null,1]]]`)), Header: make(http.Header), Request: r}, nil
		case strings.Contains(r.URL.Host, "accounts.google.com") && strings.Contains(r.URL.Path, "RotateCookies"):
			hdr := make(http.Header)
			hdr.Add("Set-Cookie", "__Secure-1PSIDTS=ROTATED_NEW_TS; Domain=.google.com; Path=/; Secure; HttpOnly")
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`["1","ROTATED_NEW_TS"]`)), Header: hdr, Request: r}, nil
		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.HasSuffix(r.URL.Path, "/app"):
			html := `<script>"SNlM0e":"AT_ROT","cfb2h":"boq","FdrFJe":"111","TuX5cc":"en","qKIAYe":"feeds/x"</script>`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(html)), Header: make(http.Header), Request: r}, nil
		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.Contains(r.URL.Path, "batchexecute"):
			rpc := r.URL.Query().Get("rpcids")
			var inner []any
			if rpc == "jSf9Qc" {
				// [tierId=2(PRO), [[remaining=2300, usageLevel=0.12, type=1(5h), [[1800000000]]], [remaining=45000, usageLevel=0.05, type=2(weekly), [[1800500000]]]]]
				inner = []any{2, []any{
					[]any{2300, 0.12, 1, []any{[]any{1800000000}}},
					[]any{45000, 0.05, 2, []any{[]any{1800500000}}},
				}}
			} else {
				arr := make([]any, 18)
				arr[14] = 1000
				arr[15] = []any{[]any{"56fdd199312815e2", "Auto", "Desc", nil, nil, nil, nil, nil, nil, 1}}
				arr[16] = []any{8}
				arr[17] = []any{19}
				inner = arr
			}
			innerBytes, _ := json.Marshal(inner)
			outerBytes, _ := json.Marshal([]any{[]any{"wrb.fr", rpc, string(innerBytes)}})
			payload := ")]}'\n" + itoa(len(utf16.Encode([]rune("\n"+string(outerBytes))))) + "\n" + string(outerBytes)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil
		}
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header), Request: r}, nil
	}))

	sums, err := mgr.ImportCookies(context.Background(), []byte(`[
		{"name":"__Secure-1PSID","value":"S1","domain":".google.com"},
		{"name":"__Secure-1PSIDTS","value":"OLD_TS","domain":".google.com"}
	]`), "json", "Test", true)
	if err != nil || len(sums) != 1 {
		t.Fatalf("ImportCookies: err=%v len=%d", err, len(sums))
	}
	if sums[0].Usage5h == nil || sums[0].Usage5h.RemainingPct != 88 {
		t.Fatalf("expected Usage5h remainingPct=88, got %+v", sums[0].Usage5h)
	}
	sess, err := mgr.AcquireSession(context.Background(), nil)
	if err != nil {
		t.Fatalf("AcquireSession: %v", err)
	}
	if err := mgr.RotateSessionCookies(context.Background(), sess, true); err != nil {
		t.Fatalf("RotateSessionCookies: %v", err)
	}
	rawDisk, err := os.ReadFile(storePath)
	if err != nil || !strings.Contains(string(rawDisk), "ROTATED_NEW_TS") {
		t.Fatalf("expected rotated __Secure-1PSIDTS persisted to store; disk=%s err=%v", string(rawDisk), err)
	}
}

func TestPureGoSQLiteReaderWithWAL(t *testing.T) {
	// Build a minimal valid 2-page (4096B each) SQLite3 database + WAL overriding page 2.
	const ps = 4096
	db := make([]byte, ps*2)
	copy(db[:16], "SQLite format 3\x00")
	binary.BigEndian.PutUint16(db[16:18], ps)

	encodeVarint := func(v uint64) []byte {
		var tmp [9]byte
		i := 8
		tmp[i] = byte(v & 0x7f)
		v >>= 7
		for v > 0 && i > 0 {
			i--
			tmp[i] = byte((v & 0x7f) | 0x80)
			v >>= 7
		}
		return tmp[i:]
	}
	encodeRecord := func(fields ...any) []byte {
		var hdr []byte
		var body []byte
		for _, f := range fields {
			switch x := f.(type) {
			case string:
				hdr = append(hdr, encodeVarint(uint64(len(x)*2+13))...)
				body = append(body, []byte(x)...)
			case int64:
				hdr = append(hdr, 1) // 8-bit signed int
				body = append(body, byte(int8(x)))
			}
		}
		hl := len(hdr) + 1
		if hl >= 128 {
			hl++
		}
		out := append(encodeVarint(uint64(hl)), hdr...)
		return append(out, body...)
	}
	writeLeafPage := func(pg []byte, hdrOff int, rec []byte) {
		pg[hdrOff] = 0x0D
		binary.BigEndian.PutUint16(pg[hdrOff+3:hdrOff+5], 1)
		cell := append(encodeVarint(uint64(len(rec))), encodeVarint(1)...)
		cell = append(cell, rec...)
		cellOff := ps - len(cell)
		copy(pg[cellOff:], cell)
		binary.BigEndian.PutUint16(pg[hdrOff+5:hdrOff+7], uint16(cellOff))
		binary.BigEndian.PutUint16(pg[hdrOff+8:hdrOff+10], uint16(cellOff))
	}

	schemaRec := encodeRecord("table", "moz_cookies", "moz_cookies", int64(2),
		"CREATE TABLE moz_cookies (name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, isSecure INTEGER, isHttpOnly INTEGER)")
	writeLeafPage(db[:ps], 100, schemaRec)

	baseRow := encodeRecord("__Secure-1PSID", "FROM_DB", ".google.com", "/", int64(99), int64(1), int64(1))
	writeLeafPage(db[ps:2*ps], 0, baseRow)

	// Build a WAL overriding page 2 with a newer cookie value.
	walPage2 := make([]byte, ps)
	walRow := encodeRecord("__Secure-1PSID", "FROM_WAL", ".google.com", "/", int64(99), int64(1), int64(1))
	writeLeafPage(walPage2, 0, walRow)

	wal := make([]byte, 32+24+ps)
	binary.BigEndian.PutUint32(wal[0:4], 0x377f0682)
	binary.BigEndian.PutUint32(wal[8:12], ps)
	binary.BigEndian.PutUint32(wal[16:20], 111)
	binary.BigEndian.PutUint32(wal[20:24], 222)
	binary.BigEndian.PutUint32(wal[32:36], 2)   // pgNo=2
	binary.BigEndian.PutUint32(wal[36:40], 2)   // commit=2
	binary.BigEndian.PutUint32(wal[40:44], 111) // salt1
	binary.BigEndian.PutUint32(wal[44:48], 222) // salt2
	copy(wal[56:], walPage2)

	dir := t.TempDir()
	dbFile := filepath.Join(dir, "cookies.sqlite")
	walFile := filepath.Join(dir, "cookies.sqlite-wal")
	if err := os.WriteFile(dbFile, db, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(walFile, wal, 0o600); err != nil {
		t.Fatal(err)
	}

	cookies, err := readFirefoxGoogleCookiesPureGo(dbFile, walFile)
	if err != nil {
		t.Fatalf("readFirefoxGoogleCookiesPureGo failed: %v", err)
	}
	if len(cookies) != 1 || cookies[0].Value != "FROM_WAL" {
		t.Fatalf("expected WAL value FROM_WAL, got %+v", cookies)
	}
}

func TestPureGoRealFirefoxDBIfPresent(t *testing.T) {
	dbPath, _, err := findFirefoxCookieDB("")
	if err != nil {
		t.Skip("no local Firefox profile present")
	}
	tmpDir := t.TempDir()
	for _, sfx := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(dbPath + sfx); err == nil {
			if err := copyFilePrivate(dbPath+sfx, filepath.Join(tmpDir, "cookies.sqlite"+sfx)); err != nil && sfx == "" {
				t.Fatalf("copy db: %v", err)
			}
		}
	}
	cookies, err := readFirefoxGoogleCookiesPureGo(filepath.Join(tmpDir, "cookies.sqlite"), filepath.Join(tmpDir, "cookies.sqlite-wal"))
	if err != nil {
		t.Fatalf("pure-Go Firefox reader failed on real Firefox DB: %v", err)
	}
	if len(cookies) == 0 {
		t.Fatal("expected non-zero Google cookies from real Firefox DB")
	}
	t.Logf("pure-Go SQLite+WAL reader extracted %d Google cookies from real Firefox DB", len(cookies))
}

func TestGeminiWebResolveCapabilityFamilyAndStickyAffinity(t *testing.T) {
	sess := &GeminiWebSession{
		AccountID: "acc-0",
		Models: []GeminiWebModel{
			{ModelID: "new_pro_hex", Name: "gemini-3.5-pro", DisplayName: "Gemini 3.5 Pro", ModelNumber: 3},
			{ModelID: "new_flash_hex", Name: "gemini-3.5-flash", DisplayName: "Gemini 3.5 Flash", ModelNumber: 1},
		},
	}
	// Exact alias retired -> falls back to matching capability family rather than hardcoded dead hex IDs!
	if got := sess.ResolveModel("gemini-3.0-pro"); got.ModelID != "new_pro_hex" {
		t.Fatalf("expected gemini-3.0-pro to fall back to pro family new_pro_hex, got %+v", got)
	}
	if got := sess.ResolveModel("gemini-3.0-flash"); got.ModelID != "new_flash_hex" {
		t.Fatalf("expected gemini-3.0-flash to fall back to flash family new_flash_hex, got %+v", got)
	}
	// Unrecognized name still falls back dynamically to first discovered model instead of stale dead hex.
	if got := sess.ResolveModel("gemini-future"); got.ModelID != "new_pro_hex" {
		t.Fatalf("expected dynamic first discovered fallback new_pro_hex, got %+v", got)
	}

	storePath := filepath.Join(t.TempDir(), "gemini_web_accounts.json")
	mgr := NewGeminiWebManager(storePath)
	mgr.SetTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(r.URL.Host, "accounts.google.com"):
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(")]}'\n" + `["gaia.l.a.r",[["gaia.l.a",1,"U0","u0@gmail.com","",0,0,0,null,1],["gaia.l.a",1,"U1","u1@gmail.com","",0,0,0,null,1]]]`)), Header: make(http.Header), Request: r}, nil
		case strings.Contains(r.URL.Host, "gemini.google.com") && strings.HasSuffix(r.URL.Path, "/app"):
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`<script>"SNlM0e":"AT_AFF","cfb2h":"b","FdrFJe":"1","TuX5cc":"en","qKIAYe":"feeds/x"</script>`)), Header: make(http.Header), Request: r}, nil
		default:
			arr := make([]any, 18)
			arr[15] = []any{[]any{"hex1", "Pro", "Pro", nil, nil, nil, nil, nil, nil, 3, "Pro", "Gemini Pro", "Desc"}}
			innerBytes, _ := json.Marshal(arr)
			outerBytes, _ := json.Marshal([]any{[]any{"wrb.fr", "otAQ7b", string(innerBytes)}})
			payload := ")]}'\n" + itoa(len(utf16.Encode([]rune("\n"+string(outerBytes))))) + "\n" + string(outerBytes)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil
		}
	}))
	if _, err := mgr.ImportCookies(context.Background(), []byte(`[{"name":"__Secure-1PSID","value":"S1","domain":".google.com"}]`), "json", "A", true); err != nil {
		t.Fatal(err)
	}
	sA, err := mgr.AcquireSessionForKey(context.Background(), "conv-hash-123", nil)
	if err != nil {
		t.Fatal(err)
	}
	sB, err := mgr.AcquireSessionForKey(context.Background(), "conv-hash-123", nil)
	if err != nil {
		t.Fatal(err)
	}
	if sA.AccountID != sB.AccountID {
		t.Fatalf("expected sticky affinity to return %s for same sessionKey, got %s", sA.AccountID, sB.AccountID)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
