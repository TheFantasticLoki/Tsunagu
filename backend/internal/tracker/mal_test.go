package tracker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestMALAuthURLAndPKCE(t *testing.T) {
	m := NewMAL(MALConfig{ClientID: "cid", ClientSecret: "sec"})
	if !m.Configured() {
		t.Fatal("should be configured")
	}
	raw := m.AuthURL()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "plain" {
		t.Errorf("method = %q", q.Get("code_challenge_method"))
	}
	state, chal := q.Get("state"), q.Get("code_challenge")
	if state == "" || chal == "" {
		t.Fatal("missing state/challenge")
	}
	m.mu.Lock()
	e, ok := m.pkce[state]
	m.mu.Unlock()
	if !ok || e.verifier != chal {
		t.Fatal("verifier not stored / != challenge (plain)")
	}

	if _, err := m.CompleteAuth(t.Context(), url.Values{"code": {"x"}, "state": {"nope"}}); err == nil {
		t.Error("unknown state should fail")
	}
}

func TestMALUnconfigured(t *testing.T) {
	m := NewMAL(MALConfig{})
	if m.Configured() || m.AuthURL() != "" {
		t.Fatal("blank config must be unconfigured with no auth URL")
	}
}

func TestMALIDAndStatus(t *testing.T) {
	if k, id := malSplitID("anime:678"); k != "anime" || id != "678" {
		t.Errorf("split = %q %q", k, id)
	}
	if k, id := malSplitID("12345"); k != "manga" || id != "12345" {
		t.Errorf("bare split = %q %q", k, id)
	}
	if canonicalToMALStatus(StatusReading, "anime") != "watching" {
		t.Error("anime reading -> watching")
	}
	if canonicalToMALStatus(StatusReading, "manga") != "reading" {
		t.Error("manga reading -> reading")
	}
	if malStatusToCanonical("watching", true) != StatusRereading {
		t.Error("rereading flag")
	}
	if malStatusToCanonical("plan_to_watch", false) != StatusPlanToRead {
		t.Error("plan_to_watch -> PlanToRead")
	}
}

func TestMALExchangeNeedsCode(t *testing.T) {
	m := NewMAL(MALConfig{ClientID: "c", ClientSecret: "s"})
	if _, err := m.Exchange(t.Context(), "https://x/cb?state=abc"); err == nil || !strings.Contains(err.Error(), "code") {
		t.Errorf("want code error, got %v", err)
	}
}

func TestLoopbackAsLocalhost(t *testing.T) {
	cases := map[string]string{
		"http://127.0.0.1:6007/api/tracker/mal/callback":       "http://localhost:6007/api/tracker/mal/callback",
		"http://[::1]:6007/api/tracker/mal/callback":           "http://localhost:6007/api/tracker/mal/callback",
		"http://localhost:6007/api/tracker/mal/callback":       "http://localhost:6007/api/tracker/mal/callback",
		"https://tsunagu.example.com/api/tracker/mal/callback": "https://tsunagu.example.com/api/tracker/mal/callback",
		"http://192.168.0.10:6007/api/tracker/mal/callback":    "http://192.168.0.10:6007/api/tracker/mal/callback",
	}
	for in, want := range cases {
		if got := loopbackAsLocalhost(in); got != want {
			t.Errorf("loopbackAsLocalhost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMALListLibraryAlternativeTitles(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/users/@me/mangalist", func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"data": []map[string]any{
				{
					"node": map[string]any{
						"id":   1001,
						"title": "Chainsaw Man",
						"main_picture": map[string]any{
							"medium": "https://cdn.myanimelist.net/images/manga/1/1001.jpg",
							"large":  "https://cdn.myanimelist.net/images/manga/1/1001l.jpg",
						},
						"media_type":   "Manga",
						"num_chapters": 97,
						"alternative_titles": map[string]any{
							"english": "Chainsaw Man",
							"romaji":  "Chainsaw Man",
						},
					},
					"list_status": map[string]any{
						"status":             "reading",
						"score":              8.5,
						"num_chapters_read":  24,
					},
				},
				{
					"node": map[string]any{
						"id":   1002,
						"title": "Monogatari",
						"main_picture": map[string]any{
							"medium": "https://cdn.myanimelist.net/images/manga/2/1002.jpg",
							"large":  "https://cdn.myanimelist.net/images/manga/2/1002l.jpg",
						},
						"media_type":   "Manga",
						"num_chapters": 10,
						"alternative_titles": map[string]any{
							"english": "Bakemonogatari",
							"romaji":  "Monogatari Series",
						},
					},
					"list_status": map[string]any{
						"status":             "plan_to_read",
						"score":              0,
						"num_chapters_read":  0,
					},
				},
			},
			"paging": map[string]any{
				"next": "",
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	origAPI := malAPI
	malAPI = srv.URL
	defer func() {
		malAPI = origAPI
	}()

	m := NewMAL(MALConfig{ClientID: "cid", ClientSecret: "sec"})
	auth := Auth{AccessToken: "token", Username: "testuser"}

	entries, err := m.ListLibrary(context.Background(), auth, "manga", []string{"reading", "plan_to_read"})
	if err != nil {
		t.Fatalf("ListLibrary error: %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("want 2 entries, got %d", len(entries))
	}

	// Entry 1: Chainsaw Man - english and romaji match main title
	if entries[0].RemoteID != "manga:1001" {
		t.Errorf("entry 0 remoteID = %q, want manga:1001", entries[0].RemoteID)
	}
	if entries[0].Title != "Chainsaw Man" {
		t.Errorf("entry 0 title = %q, want Chainsaw Man", entries[0].Title)
	}
	if entries[0].TitleEnglish != "Chainsaw Man" {
		t.Errorf("entry 0 TitleEnglish = %q, want Chainsaw Man", entries[0].TitleEnglish)
	}
	if entries[0].TitleRomaji != "Chainsaw Man" {
		t.Errorf("entry 0 TitleRomaji = %q, want Chainsaw Man", entries[0].TitleRomaji)
	}
	if entries[0].Status != "reading" {
		t.Errorf("entry 0 status = %q, want reading", entries[0].Status)
	}
	if entries[0].Progress != 24 {
		t.Errorf("entry 0 progress = %v, want 24", entries[0].Progress)
	}

	// Entry 2: Monogatari - different english/romaji titles for matching
	if entries[1].RemoteID != "manga:1002" {
		t.Errorf("entry 1 remoteID = %q, want manga:1002", entries[1].RemoteID)
	}
	if entries[1].Title != "Monogatari" {
		t.Errorf("entry 1 title = %q, want Monogatari", entries[1].Title)
	}
	if entries[1].TitleEnglish != "Bakemonogatari" {
		t.Errorf("entry 1 TitleEnglish = %q, want Bakemonogatari", entries[1].TitleEnglish)
	}
	if entries[1].TitleRomaji != "Monogatari Series" {
		t.Errorf("entry 1 TitleRomaji = %q, want Monogatari Series", entries[1].TitleRomaji)
	}
	if entries[1].Status != "plan_to_read" {
		t.Errorf("entry 1 status = %q, want plan_to_read", entries[1].Status)
	}
}

func TestMALListLibraryMissingAlternativeTitles(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/users/@me/mangalist", func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"data": []map[string]any{
				{
					"node": map[string]any{
						"id":   1001,
						"title": "Chainsaw Man",
						"main_picture": map[string]any{
							"medium": "https://cdn.myanimelist.net/images/manga/1/1001.jpg",
							"large":  "https://cdn.myanimelist.net/images/manga/1/1001l.jpg",
						},
						"media_type":   "Manga",
						"num_chapters": 97,
						// No alternative_titles field at all
					},
					"list_status": map[string]any{
						"status":             "reading",
						"score":              8.5,
						"num_chapters_read":  24,
					},
				},
			},
			"paging": map[string]any{
				"next": "",
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	origAPI := malAPI
	malAPI = srv.URL
	defer func() {
		malAPI = origAPI
	}()

	m := NewMAL(MALConfig{ClientID: "cid", ClientSecret: "sec"})
	auth := Auth{AccessToken: "token", Username: "testuser"}

	entries, err := m.ListLibrary(context.Background(), auth, "manga", []string{"reading"})
	if err != nil {
		t.Fatalf("ListLibrary error: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d", len(entries))
	}

	// Without alternative titles, TitleRomaji and TitleEnglish should be empty
	if entries[0].TitleEnglish != "" {
		t.Errorf("entry 0 TitleEnglish = %q, want empty", entries[0].TitleEnglish)
	}
	if entries[0].TitleRomaji != "" {
		t.Errorf("entry 0 TitleRomaji = %q, want empty", entries[0].TitleRomaji)
	}
}
