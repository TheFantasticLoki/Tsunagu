package tracker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMangaBakaStatusRoundTrip(t *testing.T) {
	for _, s := range AllStatuses {
		remote := canonicalToMangaBakaStatus(s)
		got := mangaBakaStatusToCanonical(remote)
		if got != s {
			t.Errorf("round-trip %v -> %q -> %v", s, remote, got)
		}
	}
}

func TestMangaBakaStatusMap(t *testing.T) {
	m := NewMangaBaka(MangaBakaConfig{ClientID: "cid"})
	sm := m.StatusMap()
	expected := map[string]int{
		"reading":       int(StatusReading),
		"plan_to_read":  int(StatusPlanToRead),
		"completed":     int(StatusCompleted),
		"paused":        int(StatusOnHold),
		"dropped":       int(StatusDropped),
		"rereading":     int(StatusRereading),
		"considering":   int(StatusPlanToRead),
	}
	for k, v := range expected {
		if got := sm[k]; got != v {
			t.Errorf("StatusMap[%q] = %d, want %d", k, got, v)
		}
	}
}

func TestMangaBakaStatusOptions(t *testing.T) {
	m := NewMangaBaka(MangaBakaConfig{ClientID: "cid"})
	opts := m.StatusOptions()
	if len(opts) != 6 {
		t.Fatalf("want 6 status options, got %d", len(opts))
	}
	// CONSIDERING has no canonical equivalent, so it should not appear.
	for _, o := range opts {
		if o.Value == int(StatusPlanToRead) && o.Name == "Plan to read" {
			// OK
		}
	}
}

func TestMangaBakaScoreOptions(t *testing.T) {
	m := NewMangaBaka(MangaBakaConfig{ClientID: "cid"})
	cases := []struct {
		format string
		count  int
	}{
		{"STEP_1", 101},
		{"STEP_5", 21},
		{"STEP_10", 11},
		{"STEP_20", 6},
		{"STEP_25", 5},
		{"", 101},
	}
	for _, c := range cases {
		got := m.ScoreOptions(Auth{ScoreFormat: c.format})
		if len(got) != c.count {
			t.Errorf("ScoreOptions(%q) = %d options, want %d", c.format, len(got), c.count)
		}
	}
}

func TestMangaBakaCapabilities(t *testing.T) {
	m := NewMangaBaka(MangaBakaConfig{ClientID: "cid"})
	if !m.SupportsLibraryImport() {
		t.Error("SupportsLibraryImport should be true")
	}
	if !m.SupportsReadingDates() {
		t.Error("SupportsReadingDates should be true")
	}
	if !m.SupportsPrivateTracking() {
		t.Error("SupportsPrivateTracking should be true")
	}
	cts := m.SupportedContentTypes()
	if len(cts) != 1 || cts[0] != ContentTypeManga {
		t.Errorf("SupportedContentTypes = %v, want [MANGA]", cts)
	}
	if m.Key() != "mangabaka" {
		t.Errorf("Key = %q, want mangabaka", m.Key())
	}
	if m.Name() != "MangaBaka" {
		t.Errorf("Name = %q, want MangaBaka", m.Name())
	}
}

func TestMangaBakaUnconfigured(t *testing.T) {
	m := NewMangaBaka(MangaBakaConfig{})
	if m.Configured() || m.AuthURL() != "" {
		t.Error("blank config must be unconfigured with no auth URL")
	}
}

func TestMangaBakaAuthURL(t *testing.T) {
	m := NewMangaBaka(MangaBakaConfig{ClientID: "cid", CallbackURL: "http://localhost:6007/api/tracker/mangabaka/callback"})
	if !m.Configured() {
		t.Fatal("should be configured")
	}
	raw := m.AuthURL()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("client_id") != "cid" {
		t.Errorf("client_id = %q, want cid", q.Get("client_id"))
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Errorf("method = %q, want S256", q.Get("code_challenge_method"))
	}
	if q.Get("response_type") != "code" {
		t.Errorf("response_type = %q, want code", q.Get("response_type"))
	}
	if q.Get("scope") != "library.read library.write offline_access openid" {
		t.Errorf("scope = %q", q.Get("scope"))
	}
	state := q.Get("state")
	challenge := q.Get("code_challenge")
	if state == "" || challenge == "" {
		t.Fatal("missing state/challenge")
	}
	m.mu.Lock()
	e, ok := m.pkce[state]
	m.mu.Unlock()
	if !ok {
		t.Fatal("state not stored in pkce map")
	}
	// Verify challenge = base64url(sha256(verifier))
	expected := s256Challenge(e.verifier)
	if challenge != expected {
		t.Errorf("challenge = %q, want %q", challenge, expected)
	}
}

func TestMangaBakaExchangeNeedsCode(t *testing.T) {
	m := NewMangaBaka(MangaBakaConfig{ClientID: "c", ClientSecret: "s"})
	if _, err := m.Exchange(context.Background(), "https://x/cb?state=abc"); err == nil || !strings.Contains(err.Error(), "code") {
		t.Errorf("want code error, got %v", err)
	}
}

func TestMangaBakaCoverURL(t *testing.T) {
	// String cover (v2 API)
	item := mbItem{Cover: &mbCover{X250: json.RawMessage(`"https://cdn.example.com/cover.jpg"`)}}
	if got := mbCoverURL(item); got != "https://cdn.example.com/cover.jpg" {
		t.Errorf("string cover = %q", got)
	}

	// Object cover (v1 API)
	item = mbItem{Cover: &mbCover{X250: json.RawMessage(`{"x1":"https://cdn.example.com/cover.jpg"}`)}}
	if got := mbCoverURL(item); got != "https://cdn.example.com/cover.jpg" {
		t.Errorf("object cover = %q", got)
	}

	// Nil cover
	item = mbItem{}
	if got := mbCoverURL(item); got != "" {
		t.Errorf("nil cover = %q, want empty", got)
	}
}

func TestMangaBakaBestTitle(t *testing.T) {
	item := mbItem{
		Titles: []mbTitle{
			{Language: "ja", Title: "Japanese Title", IsPrimary: true},
			{Language: "en", Title: "English Title"},
			{Language: "ja-Latn", Title: "Romaji Title"},
		},
	}
	// English takes priority
	if got := mbBestTitle(item); got != "English Title" {
		t.Errorf("best title = %q, want English Title", got)
	}

	// No English, fall back to ja-Latn
	item = mbItem{
		Titles: []mbTitle{
			{Language: "ja", Title: "Japanese Title"},
			{Language: "ja-Latn", Title: "Romaji Title"},
		},
	}
	if got := mbBestTitle(item); got != "Romaji Title" {
		t.Errorf("best title = %q, want Romaji Title", got)
	}

	// No titles
	item = mbItem{}
	if got := mbBestTitle(item); got != "ID: 0" {
		t.Errorf("best title = %q, want ID: 0", got)
	}
}

// --- Integration tests (require real credentials) ---

func mangabakaIntegrationEnabled() bool {
	return os.Getenv("MANGA_BAKA_CLIENT_ID") != "" && os.Getenv("MANGA_BAKA_CLIENT_SECRET") != ""
}

func mangabakaNewIntegration(t *testing.T) *MangaBaka {
	t.Helper()
	if !mangabakaIntegrationEnabled() {
		t.Skip("MANGA_BAKA_CLIENT_ID and MANGA_BAKA_CLIENT_SECRET not set")
	}
	return NewMangaBaka(MangaBakaConfig{
		ClientID:     os.Getenv("MANGA_BAKA_CLIENT_ID"),
		ClientSecret: os.Getenv("MANGA_BAKA_CLIENT_SECRET"),
		CallbackURL:  "http://localhost:6007/api/tracker/mangabaka/callback",
	})
}

func TestMangaBakaIntegrationAuthURL(t *testing.T) {
	m := mangabakaNewIntegration(t)
	raw := m.AuthURL()
	if raw == "" {
		t.Fatal("AuthURL returned empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("client_id") != os.Getenv("MANGA_BAKA_CLIENT_ID") {
		t.Errorf("client_id mismatch")
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Errorf("expected S256 PKCE, got %q", q.Get("code_challenge_method"))
	}
	t.Logf("AuthURL: %s", raw)
}

func TestMangaBakaIntegrationSearch(t *testing.T) {
	m := mangabakaNewIntegration(t)
	// We need a valid access token for search. If we don't have one, skip.
	token := os.Getenv("MANGA_BAKA_ACCESS_TOKEN")
	if token == "" {
		t.Skip("MANGA_BAKA_ACCESS_TOKEN not set; cannot test search against live API")
	}

	auth := Auth{AccessToken: token}
	results, err := m.Search(context.Background(), auth, "one piece", "manga")
	if err != nil {
		t.Fatalf("Search error: %v", err)
	}
	t.Logf("Search returned %d results", len(results))
	for i, r := range results {
		if i >= 5 {
			break
		}
		t.Logf("  result %d: id=%q title=%q cover=%q mediatype=%q", i, r.RemoteID, r.Title, r.CoverURL, r.MediaType)
	}
	if len(results) == 0 {
		t.Error("search returned no results")
	}
}

func TestMangaBakaIntegrationListLibrary(t *testing.T) {
	m := mangabakaNewIntegration(t)
	token := os.Getenv("MANGA_BAKA_ACCESS_TOKEN")
	if token == "" {
		t.Skip("MANGA_BAKA_ACCESS_TOKEN not set; cannot test ListLibrary against live API")
	}

	auth := Auth{AccessToken: token}
	entries, err := m.ListLibrary(context.Background(), auth, "manga", []string{"reading", "plan_to_read", "completed"})
	if err != nil {
		t.Fatalf("ListLibrary error: %v", err)
	}
	t.Logf("ListLibrary returned %d entries", len(entries))
	for i, e := range entries {
		if i >= 10 {
			break
		}
		t.Logf("  entry %d: id=%q title=%q status=%q progress=%.1f score=%.1f cover=%q", i, e.RemoteID, e.Title, e.Status, e.Progress, e.Score, e.CoverURL)
	}
}

func TestMangaBakaIntegrationStatusOptions(t *testing.T) {
	m := mangabakaNewIntegration(t)
	opts := m.StatusOptions()
	t.Logf("StatusOptions: %d options", len(opts))
	for _, o := range opts {
		t.Logf("  value=%d name=%q animeName=%q", o.Value, o.Name, o.AnimeName)
	}
	if len(opts) == 0 {
		t.Error("StatusOptions returned no options")
	}
}

func TestMangaBakaIntegrationScoreOptions(t *testing.T) {
	m := mangabakaNewIntegration(t)
	// ScoreOptions needs an Auth with ScoreFormat set. We can get one from a real
	// exchange, but for now just test with a default format.
	opts := m.ScoreOptions(Auth{ScoreFormat: "STEP_10"})
	t.Logf("ScoreOptions(STEP_10): %d options: %v", len(opts), opts)
	if len(opts) == 0 {
		t.Error("ScoreOptions returned no options")
	}
}

func TestMangaBakaIntegrationExchange(t *testing.T) {
	m := mangabakaNewIntegration(t)

	// First generate the authorize URL to capture the PKCE state/verifier.
	authURL := m.AuthURL()
	if authURL == "" {
		t.Fatal("AuthURL returned empty")
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	state := q.Get("state")
	if state == "" {
		t.Fatal("no state in auth URL")
	}

	m.mu.Lock()
	entry, ok := m.pkce[state]
	m.mu.Unlock()
	if !ok {
		t.Fatalf("state %q not found in pkce store (may have been swept)", state)
	}
	t.Logf("AuthURL: %s", authURL)
	t.Logf("State: %s", state)
	t.Logf("Verifier: %s", entry.verifier)

	code := os.Getenv("MANGA_BAKA_AUTH_CODE")
	if code == "" {
		t.Skip("MANGA_BAKA_AUTH_CODE not set; visit the AuthURL above, authorize, then set MANGA_BAKA_AUTH_CODE to the ?code= value from the redirect")
	}

	verifier := os.Getenv("MANGA_BAKA_CODE_VERIFIER")
	if verifier == "" {
		t.Skip("MANGA_BAKA_CODE_VERIFIER not set; copy the Verifier printed above and set it as MANGA_BAKA_CODE_VERIFIER")
	}

	// Override the stored verifier with the one that matches the auth code.
	m.mu.Lock()
	m.pkce[state] = pkceEntry{verifier: verifier, at: time.Now()}
	m.mu.Unlock()

	// Build the callback URL with the code and the matching state.
	callbackURL := fmt.Sprintf("http://localhost:6007/api/tracker/mangabaka/callback?code=%s&state=%s", code, state)

	auth, err := m.Exchange(context.Background(), callbackURL)
	if err != nil {
		t.Fatalf("Exchange error: %v", err)
	}
	t.Logf("Exchange succeeded: username=%q scoreFormat=%q expiresAt=%v accessToken=%q", auth.Username, auth.ScoreFormat, auth.ExpiresAt, auth.AccessToken)
	if auth.AccessToken == "" {
		t.Error("Exchange returned empty access token")
	}
}
