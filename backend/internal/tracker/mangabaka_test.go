package tracker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// One library: series 1 (reading), 2 (considering) and novel 3.
type fakeMangaBaka struct {
	mu      sync.Mutex
	calls   []string
	bodies  []map[string]any
	entries map[string]map[string]any
}

func soloLeveling(id int64, typ string) map[string]any {
	return map[string]any{
		"id": id, "type": typ, "original_language": "ko", "total_chapters": "201",
		"cover": map[string]any{"url_template": "https://cdn.mangabaka.org/plain/w{width}/x.{format}"},
		"titles": []map[string]any{
			{"language": "ko", "traits": []string{"native"}, "title": "나 혼자만 레벨업", "is_primary": true},
			{"language": "ko", "traits": []string{}, "title": "나혼렙", "is_primary": false},
			{"language": "ru", "traits": []string{}, "title": "Поднятие уровня в одиночку", "is_primary": true},
			{"language": "en", "traits": []string{"official"}, "title": "Solo Leveling", "is_primary": true},
			{"language": "en", "traits": []string{}, "title": "Only I Level Up", "is_primary": false},
			{"language": "tr", "traits": []string{"official"}, "title": "Solo Leveling", "is_primary": true},
			{"language": "ko-Latn", "traits": []string{"native"}, "title": "Na Honjaman Level Up", "is_primary": true},
			{"language": "ja-Latn", "traits": []string{"native"}, "title": "Ore Dake Level-Up na Ken", "is_primary": true},
		},
	}
}

func (f *fakeMangaBaka) serve(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		if r.Header.Get("x-api-key") != "mb-tok" && r.Header.Get("Authorization") != "Bearer oauth-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Body != nil {
			if b, _ := io.ReadAll(r.Body); len(b) > 0 {
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				f.bodies = append(f.bodies, m)
			}
		}
		q := r.URL.Query()
		write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch {
		case r.URL.Path == "/v1/my/profile":
			write(map[string]any{"data": map[string]any{"id": "u1", "nickname": "Nick", "preferred_username": "loki", "rating_steps": 5}})
		case r.URL.Path == "/v2/my/library":
			novel := q.Get("type") == "novel"
			if !novel && q.Get("type_not") != "novel" {
				http.Error(w, "missing type filter", http.StatusBadRequest)
				return
			}
			rows := []map[string]any{}
			if novel {
				rows = append(rows, map[string]any{"entry": map[string]any{"id": 30, "series_id": 3, "state": "reading", "progress_chapter": 4}, "series": soloLeveling(3, "novel")})
			} else if q.Get("page") == "1" {
				rows = append(rows, map[string]any{"entry": map[string]any{"id": 10, "series_id": 1, "state": "reading", "progress_chapter": 12.5, "rating": 85}, "series": soloLeveling(1, "manhwa")})
			} else {
				rows = append(rows, map[string]any{"entry": map[string]any{"id": 20, "series_id": 2, "state": "considering"}, "series": soloLeveling(2, "manga")})
			}
			var next any
			if !novel && q.Get("page") == "1" {
				next = "https://api.mangabaka.org/v2/my/library?page=2"
			}
			write(map[string]any{"data": rows, "pagination": map[string]any{"next": next}})
		case strings.HasPrefix(r.URL.Path, "/v1/series/search"):
			write(map[string]any{"data": []any{soloLeveling(1, "manhwa")}})
		case r.URL.Path == "/v1/series/8":
			write(map[string]any{"data": map[string]any{"id": 8, "state": "merged", "merged_with": 1}})
		case strings.HasPrefix(r.URL.Path, "/v1/series/"):
			write(map[string]any{"data": soloLeveling(1, "manhwa")})
		case strings.HasPrefix(r.URL.Path, "/v1/my/library/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/my/library/")
			switch r.Method {
			case http.MethodGet:
				e, ok := f.entries[id]
				if !ok {
					http.Error(w, `{"status":404}`, http.StatusNotFound)
					return
				}
				write(map[string]any{"data": e})
			case http.MethodPost, http.MethodPatch:
				e := f.entries[id]
				if e == nil {
					sid, _ := strconv.Atoi(id)
					e = map[string]any{"id": 99, "series_id": sid}
				}
				for k, v := range f.bodies[len(f.bodies)-1] {
					e[k] = v
				}
				f.entries[id] = e
				write(map[string]any{"data": e})
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
		default:
			http.NotFound(w, r)
		}
	}))
}

func newTestMangaBaka(t *testing.T) (*MangaBaka, *fakeMangaBaka) {
	f := &fakeMangaBaka{entries: map[string]map[string]any{
		"1": {"id": 10, "series_id": 1, "state": "reading", "progress_chapter": 12.5, "rating": 85, "note": "keep me"},
		"2": {"id": 20, "series_id": 2, "state": "considering"},
	}}
	srv := f.serve(t)
	t.Cleanup(srv.Close)
	old := mangabakaAPI
	mangabakaAPI = srv.URL
	t.Cleanup(func() { mangabakaAPI = old })
	return NewMangaBaka(MangaBakaConfig{}), f
}

func TestMangaBakaNames(t *testing.T) {
	var s mbSeries
	b, _ := json.Marshal(soloLeveling(1, "manhwa"))
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	n := s.names()
	if n.main != "Solo Leveling" || n.english != "Solo Leveling" || n.native != "나 혼자만 레벨업" || n.romaji != "Na Honjaman Level Up" {
		t.Fatalf("names = %+v", n)
	}
	want := []string{"Only I Level Up", "Ore Dake Level-Up na Ken", "나혼렙", "Поднятие уровня в одиночку"}
	if !slices.Equal(n.synonyms, want) {
		t.Errorf("synonyms = %q, want English and romanized first, no repeats: %q", n.synonyms, want)
	}
	// MangaBaka gives some original languages in full, like zh-Hans-CN, while titles say zh.
	var zh mbSeries
	_ = json.Unmarshal([]byte(`{"id":9,"original_language":"zh-Hans-CN","titles":[
		{"language":"en","traits":[],"is_primary":true,"title":"After Opening My Eyes"},
		{"language":"zh-Latn","traits":["native"],"is_primary":true,"title":"Zheng Yan Hou"},
		{"language":"zh","traits":["native"],"is_primary":true,"title":"睁眼后"}]}`), &zh)
	if zn := zh.names(); zn.native != "睁眼后" || zn.romaji != "Zheng Yan Hou" {
		t.Errorf("zh-Hans-CN names = %+v", zn)
	}
	// English originals have no native title, even with a Korean translation listed.
	var oel mbSeries
	_ = json.Unmarshal([]byte(`{"id":10,"original_language":"en","titles":[
		{"language":"ko","traits":[],"is_primary":true,"title":"끝이 아닌 시작"},
		{"language":"en","traits":["official"],"is_primary":true,"title":"The Beginning After the End"}]}`), &oel)
	if on := oel.names(); on.native != "" || on.main != "The Beginning After the End" {
		t.Errorf("English original names = %+v", on)
	}
	if s.TotalChapters != 201 || s.coverURL() != "https://cdn.mangabaka.org/plain/w480/x.jpg" {
		t.Errorf("chapters %d cover %q", s.TotalChapters, s.coverURL())
	}
}

func TestMangaBakaSignIn(t *testing.T) {
	m, f := newTestMangaBaka(t)
	if m.AuthURL() != "" || !m.Configured() {
		t.Fatal("without a client id there's no OAuth link, but a token still signs in")
	}
	a, err := m.Exchange(context.Background(), "  mb-tok ")
	if err != nil {
		t.Fatal(err)
	}
	if a.AccessToken != "mb-tok" || a.Username != "loki" || a.ScoreFormat != "STEP_5" || a.ExpiresAt != nil {
		t.Errorf("auth = %+v", a)
	}
	if got := m.ScoreOptions(a); len(got) != 21 || got[1] != "5" {
		t.Errorf("score options for step 5 = %v", got)
	}
	if _, err := m.Exchange(context.Background(), "mb-wrong"); err == nil || !strings.Contains(err.Error(), "didn't accept that token") {
		t.Errorf("a rejected token should say so: %v", err)
	}
	if _, err := m.Exchange(context.Background(), "hello"); err == nil {
		t.Error("a paste that's neither a token nor a redirect should fail")
	}
	if len(f.calls) != 2 {
		t.Errorf("calls = %v", f.calls)
	}
	withOAuth := NewMangaBaka(MangaBakaConfig{ClientID: "c", CallbackURL: "http://localhost:6007/api/tracker/mangabaka/callback"})
	if u := withOAuth.AuthURL(); !strings.Contains(u, "code_challenge_method=S256") || !strings.Contains(u, "client_id=c") {
		t.Errorf("auth url = %s", u)
	}
}

func TestMangaBakaListLibrary(t *testing.T) {
	m, f := newTestMangaBaka(t)
	a := Auth{AccessToken: "mb-tok"}
	got, err := m.ListLibrary(context.Background(), a, "manga", []Status{StatusReading, StatusPlanToRead})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].RemoteID != "1" || got[1].RemoteID != "2" {
		t.Fatalf("entries = %+v", got)
	}
	e := got[0]
	if e.Title != "Solo Leveling" || e.TitleNative != "나 혼자만 레벨업" || e.Status != StatusReading || e.Progress != 12.5 || e.Score != 85 ||
		e.TotalChapters != 201 || e.MediaType != "MANGA" || e.URL != "https://mangabaka.org/1" || e.CoverURL == "" {
		t.Errorf("entry 0 = %+v", e)
	}
	if got[1].Status != StatusPlanToRead || got[1].RemoteStatus != "considering" {
		t.Errorf("considering should read as plan to read: %+v", got[1])
	}
	first := f.calls[0]
	for _, want := range []string{"state=reading", "state=plan_to_read", "state=considering", "type_not=novel", "page=1", "limit=100"} {
		if !strings.Contains(first, want) {
			t.Errorf("list request %q is missing %s", first, want)
		}
	}
	novels, err := m.ListLibrary(context.Background(), a, "novel", nil)
	if err != nil || len(novels) != 1 || novels[0].MediaType != "NOVEL" {
		t.Fatalf("novels = %+v, %v", novels, err)
	}
	if strings.Contains(f.calls[len(f.calls)-1], "state=") {
		t.Error("no statuses should mean no state filter")
	}
	n := len(f.calls)
	if tr, err := m.Bind(context.Background(), a, "1"); err != nil || tr.LastChapterRead != 12.5 || len(f.calls) != n {
		t.Errorf("bind right after a list read should use the list: %+v %v (%d calls)", tr, err, len(f.calls)-n)
	}
}

func TestMangaBakaPushPatchesOnlyChanges(t *testing.T) {
	m, f := newTestMangaBaka(t)
	ctx := context.Background()
	a := Auth{AccessToken: "oauth-tok"}

	tr, err := m.Bind(ctx, a, "2")
	if err != nil || tr.Status != StatusPlanToRead || tr.LibraryID != "20" {
		t.Fatalf("bind = %+v %v", tr, err)
	}
	tr.LastChapterRead = 3
	if _, err := m.Push(ctx, a, tr); err != nil {
		t.Fatal(err)
	}
	if body := f.bodies[len(f.bodies)-1]; len(body) != 1 || body["progress_chapter"] != 3.0 {
		t.Errorf("progress-only push should leave considering alone: %v", body)
	}
	if f.entries["2"]["state"] != "considering" {
		t.Errorf("state = %v", f.entries["2"]["state"])
	}

	tr, _ = m.Refresh(ctx, a, Track{RemoteID: "1"})
	tr.Status = StatusCompleted
	got, err := m.Push(ctx, a, tr)
	if err != nil {
		t.Fatal(err)
	}
	if body := f.bodies[len(f.bodies)-1]; len(body) != 1 || body["state"] != "completed" {
		t.Errorf("status-only push = %v", body)
	}
	if f.entries["1"]["note"] != "keep me" || got.Status != StatusCompleted {
		t.Errorf("notes must survive a push: %v, %+v", f.entries["1"], got)
	}

	before := len(f.bodies)
	if _, err := m.Push(ctx, a, got); err != nil || len(f.bodies) != before {
		t.Errorf("an unchanged push shouldn't write: %v", err)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "PUT ") {
			t.Errorf("never PUT: %s", c)
		}
	}
}

func TestMangaBakaPushCreatesMissingEntry(t *testing.T) {
	m, f := newTestMangaBaka(t)
	ctx := context.Background()
	a := Auth{AccessToken: "mb-tok"}
	tr, err := m.Bind(ctx, a, "7")
	if err != nil || tr.LibraryID != "" || tr.Status != StatusPlanToRead || tr.Title != "Solo Leveling" {
		t.Fatalf("bind on a series not in the library = %+v %v", tr, err)
	}
	tr.Status, tr.LastChapterRead, tr.Score = StatusReading, 5, 70
	got, err := m.Push(ctx, a, tr)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "POST /v1/my/library/7") }) {
		t.Errorf("calls = %v", f.calls)
	}
	if got.LibraryID != "99" || got.Status != StatusReading || got.LastChapterRead != 5 || got.Score != 70 {
		t.Errorf("after create = %+v", got)
	}
}

func TestMangaBakaSearch(t *testing.T) {
	m, f := newTestMangaBaka(t)
	a := Auth{AccessToken: "mb-tok"}
	if res, err := m.Search(context.Background(), a, "solo", "anime"); err != nil || res != nil || len(f.calls) != 0 {
		t.Fatalf("anime search should not call MangaBaka: %v %v", res, err)
	}
	res, err := m.Search(context.Background(), a, "solo", "novel")
	if err != nil || len(res) != 1 || res[0].Title != "Solo Leveling" || res[0].TotalChapters != 201 {
		t.Fatalf("search = %+v %v", res, err)
	}
	if !strings.Contains(f.calls[0], "type=novel") {
		t.Errorf("novel search should filter by type: %s", f.calls[0])
	}
}

func TestMangaBakaFollowsMergedSeries(t *testing.T) {
	m, f := newTestMangaBaka(t)
	ctx := context.Background()
	a := Auth{AccessToken: "mb-tok"}
	got, err := m.Refresh(ctx, a, Track{RemoteID: "8", URL: mbURL(8)})
	if err != nil || got.RemoteID != "1" || got.MovedFrom != "8" || got.LibraryID != "10" || got.URL != mbURL(1) {
		t.Fatalf("refresh of a merged series = %+v %v", got, err)
	}
	if tr, err := m.Bind(ctx, a, "8"); err != nil || tr.RemoteID != "1" || tr.MovedFrom != "" {
		t.Errorf("bind to a merged series = %+v %v", tr, err)
	}
	if _, err := m.Push(ctx, a, Track{RemoteID: "8", Status: StatusReading, LastChapterRead: 13}); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "POST /v1/my/library/8") }) {
		t.Errorf("never write to a merged page: %v", f.calls)
	}
	if f.entries["1"]["progress_chapter"] != 13.0 {
		t.Errorf("survivor entry = %v", f.entries["1"])
	}
}
