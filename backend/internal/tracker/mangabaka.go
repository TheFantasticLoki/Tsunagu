package tracker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	mangabakaAuthBase = "https://mangabaka.org/auth/oauth2/authorize"
	mangabakaToken    = "https://mangabaka.org/auth/oauth2/token"
	mangabakaAPI      = "https://api.mangabaka.org"
	mangabakaScopes   = "library.read library.write offline_access openid"
)

// MangaBaka is the MangaBaka tracker service implementation.
type MangaBaka struct {
	clientID     string
	clientSecret string
	callbackURL  string
	http         *http.Client

	mu   sync.Mutex
	pkce map[string]pkceEntry
}

// NewMangaBaka creates a new MangaBaka service instance.
func NewMangaBaka(cfg MangaBakaConfig) *MangaBaka {
	return &MangaBaka{
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		callbackURL:  loopbackAsLocalhost(cfg.CallbackURL),
		http:         &http.Client{Timeout: 20 * time.Second},
		pkce:         map[string]pkceEntry{},
	}
}

func (m *MangaBaka) Key() string      { return "mangabaka" }
func (m *MangaBaka) Name() string     { return "MangaBaka" }
func (m *MangaBaka) Configured() bool { return m.clientID != "" }

func (m *MangaBaka) IconURL() string {
	return "https://mangabaka.org/images/logo.png"
}

func (m *MangaBaka) AuthURL() string {
	if !m.Configured() {
		return ""
	}
	state := randToken(16)
	verifier := randToken(64)
	challenge := s256Challenge(verifier)

	m.mu.Lock()
	m.sweep()
	m.pkce[state] = pkceEntry{verifier: verifier, at: time.Now()}
	m.mu.Unlock()

	q := url.Values{}
	q.Set("client_id", m.clientID)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("response_type", "code")
	q.Set("scope", mangabakaScopes)
	q.Set("redirect_uri", m.callbackURL)
	q.Set("state", state)
	return mangabakaAuthBase + "?" + q.Encode()
}

func (m *MangaBaka) Exchange(ctx context.Context, pasted string) (Auth, error) {
	pasted = strings.TrimSpace(pasted)
	var q url.Values
	if u, err := url.Parse(pasted); err == nil && u.Query().Get("code") != "" {
		q = u.Query()
	} else {
		q, _ = url.ParseQuery(strings.TrimPrefix(pasted, "?"))
	}
	if q.Get("code") == "" {
		return Auth{}, fmt.Errorf("paste the full redirected URL from MangaBaka (it contains ?code=…)")
	}
	return m.CompleteAuth(ctx, q)
}

func (m *MangaBaka) CompleteAuth(ctx context.Context, q url.Values) (Auth, error) {
	if !m.Configured() {
		return Auth{}, fmt.Errorf("MangaBaka is not configured on this server")
	}
	if e := q.Get("error"); e != "" {
		return Auth{}, fmt.Errorf("MangaBaka denied authorization: %s", e)
	}
	code, state := q.Get("code"), q.Get("state")
	if code == "" || state == "" {
		return Auth{}, fmt.Errorf("callback missing code/state")
	}
	m.mu.Lock()
	entry, ok := m.pkce[state]
	delete(m.pkce, state)
	m.mu.Unlock()
	if !ok {
		return Auth{}, fmt.Errorf("login expired or already used -- start again")
	}

	form := url.Values{}
	form.Set("client_id", m.clientID)
	if m.clientSecret != "" {
		form.Set("client_secret", m.clientSecret)
	}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", entry.verifier)
	form.Set("code_challenge_method", "S256")
	if m.callbackURL != "" {
		form.Set("redirect_uri", m.callbackURL)
	}
	form.Set("scope", mangabakaScopes)
	return m.tokenRequest(ctx, form)
}

func (m *MangaBaka) RefreshAuth(ctx context.Context, a Auth) (Auth, error) {
	if a.RefreshToken == "" {
		return Auth{}, ErrReauth
	}
	form := url.Values{}
	form.Set("client_id", m.clientID)
	if m.clientSecret != "" {
		form.Set("client_secret", m.clientSecret)
	}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", a.RefreshToken)
	if m.callbackURL != "" {
		form.Set("redirect_uri", m.callbackURL)
	}
	fresh, err := m.tokenRequest(ctx, form)
	if errors.Is(err, errTokenRejected) {
		return Auth{}, ErrReauth
	}
	if err != nil {
		return Auth{}, err
	}
	if fresh.Username == "" {
		fresh.Username = a.Username
	}
	if fresh.ScoreFormat == "" {
		fresh.ScoreFormat = a.ScoreFormat
	}
	return fresh, nil
}

func (m *MangaBaka) tokenRequest(ctx context.Context, form url.Values) (Auth, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mangabakaToken, strings.NewReader(form.Encode()))
	if err != nil {
		return Auth{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := m.http.Do(req)
	if err != nil {
		return Auth{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Auth{}, fmt.Errorf("%w (HTTP %d): %s", errTokenRejected, resp.StatusCode, truncate(strings.TrimSpace(string(body)), 300))
	}
	var t struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresAt    int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &t); err != nil {
		return Auth{}, err
	}
	auth := Auth{
		AccessToken:  t.AccessToken,
		RefreshToken: t.RefreshToken,
		ScoreFormat:  "POINT_100",
	}
	if t.ExpiresAt > 0 {
		exp := time.Unix(t.ExpiresAt, 0)
		auth.ExpiresAt = &exp
	}
	// Fetch user profile for username and rating steps.
	var profile struct {
		Data struct {
			ID               string `json:"id"`
			Nickname         string `json:"nickname"`
			PreferredUsername string `json:"preferred_username"`
			RatingSteps      int    `json:"rating_steps"`
		} `json:"data"`
	}
	if err := m.get(ctx, auth.AccessToken, "/v1/my/profile", &profile); err == nil {
		name := profile.Data.Nickname
		if name == "" {
			name = profile.Data.PreferredUsername
		}
		if name == "" {
			name = profile.Data.ID
		}
		auth.Username = name
		switch profile.Data.RatingSteps {
		case 1:
			auth.ScoreFormat = "STEP_1"
		case 5:
			auth.ScoreFormat = "STEP_5"
		case 10:
			auth.ScoreFormat = "STEP_10"
		case 20:
			auth.ScoreFormat = "STEP_20"
		case 25:
			auth.ScoreFormat = "STEP_25"
		}
	}
	return auth, nil
}

func (m *MangaBaka) get(ctx context.Context, token, path string, out any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, mangabakaAPI+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return m.do(req, out)
}

func (m *MangaBaka) put(ctx context.Context, token, path string, body io.Reader, out any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, mangabakaAPI+path, body)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return m.do(req, out)
}

func (m *MangaBaka) post(ctx context.Context, token, path string, body io.Reader, out any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, mangabakaAPI+path, body)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return m.do(req, out)
}

func (m *MangaBaka) do(req *http.Request, out any) error {
	resp, err := m.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 8 MiB gives headroom for the v2 library payload with schema=full while
	// still guarding against an unbounded response body.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return ErrReauth
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &statusCodeError{StatusCode: resp.StatusCode, Body: string(body)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

func (m *MangaBaka) sweep() {
	cut := time.Now().Add(-15 * time.Minute)
	for k, e := range m.pkce {
		if e.at.Before(cut) {
			delete(m.pkce, k)
		}
	}
	for len(m.pkce) > 64 {
		var oldestK string
		var oldestT time.Time
		for k, e := range m.pkce {
			if oldestK == "" || e.at.Before(oldestT) {
				oldestK, oldestT = k, e.at
			}
		}
		delete(m.pkce, oldestK)
	}
}

func s256Challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (m *MangaBaka) Search(ctx context.Context, auth Auth, q, contentType string) ([]SearchResult, error) {
	if len([]rune(q)) < 3 {
		return nil, nil
	}
	if contentType != "" && contentType != "manga" {
		return nil, nil
	}

	u, _ := url.Parse(mangabakaAPI + "/v1/series/search")
	qv := u.Query()
	qv.Set("q", q)
	qv.Set("type_not", "novel")
	u.RawQuery = qv.Encode()

	var out struct {
		Data []mbItem `json:"data"`
	}
	if err := m.get(ctx, auth.AccessToken, u.Path+"?"+u.RawQuery, &out); err != nil {
		return nil, err
	}

	var res []SearchResult
	for _, item := range out.Data {
		res = append(res, mbSearchResult(item))
	}
	return res, nil
}

type mbItem struct {
	ID          int64       `json:"id"`
	Titles      []mbTitle   `json:"titles"`
	Cover       *mbCover    `json:"cover"`
	Description string      `json:"description"`
	Status      string      `json:"status"`
	Type        string      `json:"type"`
	Published   mbPublished `json:"published"`
}

type mbTitle struct {
	Language  string   `json:"language"`
	Traits    []string `json:"traits"`
	Title     string   `json:"title"`
	IsPrimary bool     `json:"is_primary"`
}

type mbCover struct {
	X250 json.RawMessage `json:"x250"`
}

// coverURL extracts the cover URL from either a string (v2 API) or an
// object with an x1 field (v1 API).
func coverURL(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	// Try as a plain string first (v2 API).
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	// Try as an object with x1 (v1 API).
	var obj struct {
		X1 string `json:"x1"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return obj.X1
	}
	return ""
}

func mbCoverURL(item mbItem) string {
	if item.Cover != nil {
		return coverURL(item.Cover.X250)
	}
	return ""
}

type mbPublished struct {
	StartDate string `json:"start_date"`
}

func mbSearchResult(item mbItem) SearchResult {
	return SearchResult{
		RemoteID:         strconv.FormatInt(item.ID, 10),
		Title:            mbBestTitle(item),
		URL:              fmt.Sprintf("https://mangabaka.org/%d", item.ID),
		CoverURL:         mbCoverURL(item),
		Summary:          strings.TrimSpace(item.Description),
		TotalChapters:    0,
		PublishingStatus: item.Status,
		MediaType:        "MANGA",
	}
}

func mbBestTitle(item mbItem) string {
	priorities := []string{"en", "ja-Latn", "ja", "ko-Latn", "ko", "zh-Latn", "zh"}
	best := make(map[string]mbTitle)
	for _, lang := range priorities {
		for _, t := range item.Titles {
			if t.Language != lang {
				continue
			}
			if existing, ok := best[lang]; !ok || mbTitleRank(t) < mbTitleRank(existing) {
				best[lang] = t
			}
		}
	}
	for _, lang := range priorities {
		if t, ok := best[lang]; ok {
			return t.Title
		}
	}
	if len(item.Titles) > 0 {
		return item.Titles[0].Title
	}
	return fmt.Sprintf("ID: %d", item.ID)
}

// mbAliases returns all series titles except the best title, deduplicated.
// These are additional search candidates for matching against local library entries.
func mbAliases(item mbItem) []string {
	best := mbBestTitle(item)
	seen := make(map[string]bool)
	var out []string
	for _, t := range item.Titles {
		if t.Title == best || t.Title == "" || seen[t.Title] {
			continue
		}
		seen[t.Title] = true
		out = append(out, t.Title)
	}
	return out
}

func mbTitleRank(t mbTitle) int {
	if t.IsPrimary {
		return 0
	}
	for _, tr := range t.Traits {
		if tr == "official" {
			return 1
		}
		if tr == "native" {
			return 2
		}
	}
	return 3
}

func (m *MangaBaka) ListLibrary(ctx context.Context, auth Auth, contentType string, statuses []string) ([]LibraryEntry, error) {
	if strings.ToLower(contentType) != "manga" && contentType != "" {
		return nil, nil
	}

	// Use v2 which embeds series info (titles, cover, etc.) in each entry,
	// avoiding a separate request per manga. The v2 API supports the `state`
	// parameter for user library states (reading, completed, etc.) natively,
	// so we pass those through server-side and paginate using pagination.next.
	baseURL := mangabakaAPI + "/v2/my/library"

	// Build a set of requested remote status keys for server-side filtering.
	wanted := make(map[string]bool)
	for _, s := range statuses {
		wanted[strings.ToLower(strings.TrimSpace(s))] = true
	}

	var entries []LibraryEntry
	nextURL := baseURL
	page := 1
	const maxPages = 100

	for page <= maxPages && nextURL != "" {
		u, _ := url.Parse(nextURL)
		qv := u.Query()
		qv.Set("limit", "100")
		qv.Set("page", strconv.Itoa(page))
		qv.Set("schema", "full")
		if len(wanted) > 0 {
			states := make([]string, 0, len(wanted))
			for s := range wanted {
				states = append(states, s)
			}
			qv["state"] = states
		}
		u.RawQuery = qv.Encode()

		var out struct {
			Data     []mbV2LibraryEntry `json:"data"`
			Pagination struct {
				Count  int     `json:"count"`
				Page   int     `json:"page"`
				Limit  int     `json:"limit"`
				Next   *string `json:"next"`
			} `json:"pagination"`
		}
		if err := m.get(ctx, auth.AccessToken, u.Path+"?"+u.RawQuery, &out); err != nil {
			return nil, err
		}

		for _, le := range out.Data {
			mangaID := le.Entry.SeriesID
			if mangaID == 0 {
				continue
			}

			status := le.Entry.State
			progress := 0.0
			if le.Entry.ProgressChapter != nil {
				progress = *le.Entry.ProgressChapter
			}
			score := 0.0
			if le.Entry.Rating != nil {
				score = float64(*le.Entry.Rating)
			}

			entries = append(entries, LibraryEntry{
				RemoteID:      strconv.FormatInt(mangaID, 10),
				Title:         mbBestTitle(le.Series),
				TitleRomaji:   mbTitleByLang(le.Series, "ja-Latn"),
				TitleEnglish:  mbTitleByLang(le.Series, "en"),
				Aliases:       mbAliases(le.Series),
				Status:        status,
				Progress:      progress,
				Score:         score,
				CoverURL:      mbCoverURL(le.Series),
				MediaType:     "MANGA",
				URL:           fmt.Sprintf("https://mangabaka.org/%d", mangaID),
				TotalChapters: 0,
			})
		}

		if out.Pagination.Next == nil || *out.Pagination.Next == "" {
			break
		}
		nextURL = *out.Pagination.Next
		page++
	}

	return entries, nil
}

type mbV2LibraryEntry struct {
	Entry mbV2LibraryEntryData `json:"entry"`
	Series mbItem `json:"series"`
}

type mbV2LibraryEntryData struct {
	ID            int64    `json:"id"`
	State         string   `json:"state"`
	StartDate     *string  `json:"start_date"`
	FinishDate    *string  `json:"finish_date"`
	IsPrivate     bool     `json:"is_private"`
	ProgressChapter *float64 `json:"progress_chapter"`
	Rating        *int64   `json:"rating"`
	SeriesID      int64    `json:"series_id"`
}

func (m *MangaBaka) fetchManga(ctx context.Context, token string, id int64) (*mbItem, error) {
	var out struct {
		Data mbItem `json:"data"`
	}
	if err := m.get(ctx, token, fmt.Sprintf("/v1/series/%d", id), &out); err != nil {
		return nil, err
	}
	return &out.Data, nil
}

func mbTitleByLang(item mbItem, lang string) string {
	// Try exact match first, then fall back to base language code
	// (e.g. "ja" for "ja-Latn", "en" for "en-US").
	for _, t := range item.Titles {
		if t.Language == lang {
			return t.Title
		}
	}
	base := strings.Split(lang, "-")[0]
	for _, t := range item.Titles {
		if strings.EqualFold(t.Language, base) {
			return t.Title
		}
	}
	return ""
}

func (m *MangaBaka) Bind(ctx context.Context, auth Auth, remoteID string) (Track, error) {
	id, err := strconv.ParseInt(remoteID, 10, 64)
	if err != nil {
		return Track{}, fmt.Errorf("bad mangabaka manga id %q", remoteID)
	}

	// Try to find the manga in the user's library.
	var le mbV2LibraryEntry
	if err := m.get(ctx, auth.AccessToken, fmt.Sprintf("/v2/my/library/%d", id), &le); err != nil {
		var scErr *statusCodeError
		if errors.As(err, &scErr) && scErr.StatusCode == http.StatusNotFound {
			// Not in library; return a default track.
			item, err := m.fetchManga(ctx, auth.AccessToken, id)
			if err != nil {
				return Track{}, err
			}
			return Track{
				RemoteID:      remoteID,
				Title:         mbBestTitle(*item),
				URL:           fmt.Sprintf("https://mangabaka.org/%d", id),
				TotalChapters: 0,
				Status:        StatusPlanToRead,
			}, nil
		}
		return Track{}, err
	}

	t := Track{
		RemoteID:      remoteID,
		LibraryID:     strconv.FormatInt(le.Entry.ID, 10),
		Title:         mbBestTitle(le.Series),
		URL:           fmt.Sprintf("https://mangabaka.org/%d", id),
		TotalChapters: 0,
		Status:        mangaBakaStatusToCanonical(le.Entry.State),
		Score:         0.0,
		Private:       le.Entry.IsPrivate,
	}
	if le.Entry.ProgressChapter != nil {
		t.LastChapterRead = *le.Entry.ProgressChapter
	}
	if le.Entry.Rating != nil {
		t.Score = float64(*le.Entry.Rating)
	}
	if le.Entry.StartDate != nil {
		if tm, err := time.Parse("2006-01-02", *le.Entry.StartDate); err == nil {
			t.StartedAt = &tm
		}
	}
	if le.Entry.FinishDate != nil {
		if tm, err := time.Parse("2006-01-02", *le.Entry.FinishDate); err == nil {
			t.FinishedAt = &tm
		}
	}
	return t, nil
}

func (m *MangaBaka) Refresh(ctx context.Context, auth Auth, t Track) (Track, error) {
	return m.Bind(ctx, auth, t.RemoteID)
}

func (m *MangaBaka) Push(ctx context.Context, auth Auth, t Track) (Track, error) {
	id, err := strconv.ParseInt(t.RemoteID, 10, 64)
	if err != nil {
		return Track{}, fmt.Errorf("bad mangabaka manga id %q", t.RemoteID)
	}

	body := map[string]any{
		"state":        canonicalToMangaBakaStatus(t.Status),
		"is_private":   t.Private,
	}
	if t.LastChapterRead > 0 {
		body["progress_chapter"] = t.LastChapterRead
	} else {
		body["progress_chapter"] = nil
	}
	if t.Score > 0 {
		body["rating"] = int(t.Score + 0.5)
	} else {
		body["rating"] = nil
	}
	if t.StartedAt != nil {
		body["start_date"] = t.StartedAt.Format("2006-01-02")
	} else {
		body["start_date"] = nil
	}
	if t.FinishedAt != nil {
		body["finish_date"] = t.FinishedAt.Format("2006-01-02")
	} else {
		body["finish_date"] = nil
	}

	buf, _ := json.Marshal(body)
	if t.LibraryID == "" {
		if err := m.post(ctx, auth.AccessToken, fmt.Sprintf("/v1/my/library/%d", id), bytes.NewReader(buf), nil); err != nil {
			// If the series is already in the library (409), fall back to PUT using
			// the library entry ID from Bind/Refresh, or refresh to discover it.
			var scErr *statusCodeError
			if errors.As(err, &scErr) && scErr.StatusCode == http.StatusConflict {
				return m.Refresh(ctx, auth, t)
			}
			return Track{}, err
		}
	} else {
		if err := m.put(ctx, auth.AccessToken, fmt.Sprintf("/v1/my/library/%d", id), bytes.NewReader(buf), nil); err != nil {
			return Track{}, err
		}
	}

	return m.Refresh(ctx, auth, t)
}

func (m *MangaBaka) ScoreOptions(auth Auth) []string {
	switch auth.ScoreFormat {
	case "STEP_1":
		return numRange(0, 100, 1)
	case "STEP_5":
		return numRange(0, 100, 5)
	case "STEP_10":
		return numRange(0, 100, 10)
	case "STEP_20":
		return numRange(0, 100, 20)
	case "STEP_25":
		return numRange(0, 100, 25)
	default:
		return numRange(0, 100, 1)
	}
}

func (m *MangaBaka) StatusOptions() []TrackStatus {
	return []TrackStatus{
		{Value: int(StatusReading), Name: "Reading", AnimeName: "Reading"},
		{Value: int(StatusPlanToRead), Name: "Plan to read", AnimeName: "Plan to read"},
		{Value: int(StatusCompleted), Name: "Completed", AnimeName: "Completed"},
		{Value: int(StatusOnHold), Name: "On hold", AnimeName: "On hold"},
		{Value: int(StatusDropped), Name: "Dropped", AnimeName: "Dropped"},
		{Value: int(StatusRereading), Name: "Rereading", AnimeName: "Rereading"},
	}
}

func (m *MangaBaka) StatusMap() map[string]int {
	return map[string]int{
		"reading":       int(StatusReading),
		"plan_to_read":  int(StatusPlanToRead),
		"completed":     int(StatusCompleted),
		"paused":        int(StatusOnHold),
		"dropped":       int(StatusDropped),
		"rereading":     int(StatusRereading),
		"considering":   int(StatusPlanToRead),
	}
}

func (m *MangaBaka) SupportsLibraryImport() bool { return true }
func (m *MangaBaka) SupportsReadingDates() bool  { return true }
func (m *MangaBaka) SupportsPrivateTracking() bool { return true }

func (m *MangaBaka) SupportedContentTypes() []ContentType {
	return []ContentType{ContentTypeManga}
}

func mangaBakaStatusToCanonical(s string) Status {
	switch s {
	case "reading":
		return StatusReading
	case "plan_to_read":
		return StatusPlanToRead
	case "completed":
		return StatusCompleted
	case "paused":
		return StatusOnHold
	case "dropped":
		return StatusDropped
	case "rereading":
		return StatusRereading
	case "considering":
		return StatusPlanToRead
	default:
		return StatusPlanToRead
	}
}

func canonicalToMangaBakaStatus(s Status) string {
	switch s {
	case StatusReading:
		return "reading"
	case StatusPlanToRead:
		return "plan_to_read"
	case StatusCompleted:
		return "completed"
	case StatusOnHold:
		return "paused"
	case StatusDropped:
		return "dropped"
	case StatusRereading:
		return "rereading"
	default:
		return "plan_to_read"
	}
}

type statusCodeError struct {
	StatusCode int
	Body       string
}

func (e *statusCodeError) Error() string {
	return fmt.Sprintf("mangabaka: HTTP %d: %s", e.StatusCode, truncate(e.Body, 200))
}
