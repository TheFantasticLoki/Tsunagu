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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mangabakaAuthorize = "https://mangabaka.org/auth/oauth2/authorize"
	mangabakaToken     = "https://mangabaka.org/auth/oauth2/token"
	mangabakaScopes    = "library.read library.write offline_access openid"
	// Personal access tokens start with this and go in the x-api-key header.
	mangabakaPATPrefix = "mb-"
	mangabakaListPage  = 100
	mangabakaMaxPages  = 100
	mangabakaCoverSize = "480"
)

var mangabakaAPI = "https://api.mangabaka.org"

type MangaBakaConfig struct {
	ClientID     string
	ClientSecret string
	CallbackURL  string
}

// Signs in with a pasted personal access token, or with OAuth once a client id is set.
type MangaBaka struct {
	clientID     string
	clientSecret string
	callbackURL  string
	http         *http.Client

	mu   sync.Mutex
	pkce map[string]pkceEntry
	list libraryCache
}

func NewMangaBaka(cfg MangaBakaConfig) *MangaBaka {
	return &MangaBaka{
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		callbackURL:  cfg.CallbackURL,
		http:         &http.Client{Timeout: 20 * time.Second},
		pkce:         map[string]pkceEntry{},
	}
}

func (m *MangaBaka) Key() string  { return "mangabaka" }
func (m *MangaBaka) Name() string { return "MangaBaka" }

// Configured is always true: a personal access token needs no server setup.
func (m *MangaBaka) Configured() bool { return true }

func (m *MangaBaka) IconURL() string { return "https://mangabaka.org/images/logo.png" }

func (m *MangaBaka) ContentTypes() []string { return []string{"manga", "novel"} }

// Empty without a client id, which leaves pasting a personal access token.
func (m *MangaBaka) AuthURL() string {
	if m.clientID == "" {
		return ""
	}
	state := randToken(16)
	verifier := randToken(64)
	sum := sha256.Sum256([]byte(verifier))

	m.mu.Lock()
	sweepPKCE(m.pkce)
	m.pkce[state] = pkceEntry{verifier: verifier, at: time.Now()}
	m.mu.Unlock()

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", m.clientID)
	q.Set("scope", mangabakaScopes)
	q.Set("state", state)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	if m.callbackURL != "" {
		q.Set("redirect_uri", m.callbackURL)
	}
	return mangabakaAuthorize + "?" + q.Encode()
}

// Takes a personal access token or the URL MangaBaka redirected to after OAuth.
func (m *MangaBaka) Exchange(ctx context.Context, pasted string) (Auth, error) {
	pasted = strings.TrimSpace(pasted)
	if strings.HasPrefix(pasted, mangabakaPATPrefix) {
		auth := Auth{AccessToken: pasted}
		if err := m.profile(ctx, &auth); errors.Is(err, ErrReauth) {
			return Auth{}, fmt.Errorf("MangaBaka didn't accept that token; check it's a current personal access token")
		} else if err != nil {
			return Auth{}, err
		}
		return auth, nil
	}
	var q url.Values
	if u, err := url.Parse(pasted); err == nil && u.Query().Get("code") != "" {
		q = u.Query()
	} else {
		q, _ = url.ParseQuery(strings.TrimPrefix(pasted, "?"))
	}
	if q.Get("code") == "" {
		return Auth{}, fmt.Errorf("paste a MangaBaka personal access token (it starts with mb-) or the full redirected URL")
	}
	return m.CompleteAuth(ctx, q)
}

func (m *MangaBaka) CompleteAuth(ctx context.Context, q url.Values) (Auth, error) {
	if m.clientID == "" {
		return Auth{}, fmt.Errorf("MangaBaka OAuth isn't set up on this server; paste a personal access token instead")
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

	form := m.clientForm()
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", entry.verifier)
	if m.callbackURL != "" {
		form.Set("redirect_uri", m.callbackURL)
	}
	return m.tokenRequest(ctx, form)
}

func (m *MangaBaka) RefreshAuth(ctx context.Context, a Auth) (Auth, error) {
	if a.RefreshToken == "" {
		return Auth{}, ErrReauth
	}
	form := m.clientForm()
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", a.RefreshToken)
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

func (m *MangaBaka) clientForm() url.Values {
	form := url.Values{}
	form.Set("client_id", m.clientID)
	if m.clientSecret != "" {
		form.Set("client_secret", m.clientSecret)
	}
	return form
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
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &t); err != nil {
		return Auth{}, err
	}
	auth := Auth{AccessToken: t.AccessToken, RefreshToken: t.RefreshToken}
	if t.ExpiresIn > 0 {
		exp := time.Now().Add(time.Duration(t.ExpiresIn) * time.Second)
		auth.ExpiresAt = &exp
	}
	_ = m.profile(ctx, &auth)
	return auth, nil
}

// profile fills in the username and the rating step the user picked on MangaBaka.
func (m *MangaBaka) profile(ctx context.Context, a *Auth) error {
	var out struct {
		Data struct {
			ID                string `json:"id"`
			Nickname          string `json:"nickname"`
			PreferredUsername string `json:"preferred_username"`
			RatingSteps       *int   `json:"rating_steps"`
		} `json:"data"`
	}
	if err := m.request(ctx, a.AccessToken, http.MethodGet, "/v1/my/profile", nil, &out); err != nil {
		return err
	}
	a.Username = firstNonEmpty(out.Data.PreferredUsername, out.Data.Nickname, out.Data.ID)
	step := 1
	if out.Data.RatingSteps != nil && *out.Data.RatingSteps > 0 {
		step = *out.Data.RatingSteps
	}
	a.ScoreFormat = "STEP_" + strconv.Itoa(step)
	return nil
}

// Keeps the HTTP status, so a 404 can mean "not in your library".
type mbStatusError struct {
	code int
	body string
}

func (e *mbStatusError) Error() string {
	return fmt.Sprintf("mangabaka: HTTP %d: %s", e.code, truncate(strings.TrimSpace(e.body), 200))
}

func isNotFound(err error) bool {
	var se *mbStatusError
	return errors.As(err, &se) && se.code == http.StatusNotFound
}

func (m *MangaBaka) request(ctx context.Context, token, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, mangabakaAPI+path, rd)
	if err != nil {
		return err
	}
	if strings.HasPrefix(token, mangabakaPATPrefix) {
		req.Header.Set("x-api-key", token)
	} else {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := m.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return ErrReauth
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &mbStatusError{code: resp.StatusCode, body: string(data)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// mbCount reads a count sent as a number (v2) or a string (v1).
type mbCount int

func (c *mbCount) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*c = 0
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil
	}
	*c = mbCount(f)
	return nil
}

type mbTitle struct {
	Language  string   `json:"language"`
	Traits    []string `json:"traits"`
	Title     string   `json:"title"`
	IsPrimary bool     `json:"is_primary"`
}

type mbSeries struct {
	ID               int64     `json:"id"`
	State            string    `json:"state"`
	MergedWith       *int64    `json:"merged_with"`
	Type             string    `json:"type"`
	OriginalLanguage string    `json:"original_language"`
	Description      string    `json:"description"`
	Status           string    `json:"status"`
	TotalChapters    mbCount   `json:"total_chapters"`
	Titles           []mbTitle `json:"titles"`
	Cover            struct {
		URLTemplate string `json:"url_template"`
	} `json:"cover"`
}

type mbEntry struct {
	ID              int64    `json:"id"`
	SeriesID        int64    `json:"series_id"`
	State           string   `json:"state"`
	Rating          *float64 `json:"rating"`
	ProgressChapter *float64 `json:"progress_chapter"`
	IsPrivate       bool     `json:"is_private"`
	StartDate       *string  `json:"start_date"`
	FinishDate      *string  `json:"finish_date"`
}

// English, romanized and original-script titles; the rest become synonyms.
type mbNames struct {
	main, english, romaji, native string
	synonyms                      []string
}

func (s mbSeries) names() mbNames {
	orig := strings.ToLower(s.OriginalLanguage)
	pick := func(match func(mbTitle) bool) string {
		best := ""
		for _, t := range s.Titles {
			if !match(t) || t.Title == "" {
				continue
			}
			if t.IsPrimary {
				return t.Title
			}
			if best == "" {
				best = t.Title
			}
		}
		return best
	}
	lang := func(l string) func(mbTitle) bool {
		return func(t mbTitle) bool { return strings.EqualFold(t.Language, l) }
	}
	// Compare base languages: original_language can be "zh-Hans-CN" where titles say "zh".
	base := orig
	if i := strings.IndexByte(base, '-'); i > 0 {
		base = base[:i]
	}
	isNative := func(latin bool) func(mbTitle) bool {
		return func(t mbTitle) bool {
			l := strings.ToLower(t.Language)
			if strings.HasSuffix(l, "-latn") != latin || !slices.Contains(t.Traits, "native") {
				return false
			}
			return base == "" || strings.HasPrefix(l, base)
		}
	}
	n := mbNames{english: pick(lang("en"))}
	n.native = pick(isNative(false))
	n.romaji = pick(isNative(true))
	if base != "" && base != "en" {
		if n.native == "" {
			n.native = pick(lang(base))
		}
		if n.romaji == "" {
			n.romaji = pick(lang(base + "-Latn"))
		}
	}
	n.main = firstNonEmpty(n.english, n.romaji, n.native)
	if n.main == "" && len(s.Titles) > 0 {
		n.main = s.Titles[0].Title
	}
	if n.main == "" {
		n.main = fmt.Sprintf("MangaBaka %d", s.ID)
	}
	// English and romanized names first: import searches only the first few synonyms.
	var latin, rest []string
	for _, t := range s.Titles {
		if strings.EqualFold(t.Language, "en") || strings.HasSuffix(strings.ToLower(t.Language), "-latn") {
			latin = append(latin, t.Title)
		} else {
			rest = append(rest, t.Title)
		}
	}
	n.synonyms = Synonyms([]string{n.main, n.english, n.romaji, n.native}, append(latin, rest...))
	return n
}

func (s mbSeries) isNovel() bool { return strings.EqualFold(s.Type, "novel") }

func (s mbSeries) coverURL() string {
	if s.Cover.URLTemplate == "" {
		return ""
	}
	return strings.NewReplacer("{width}", mangabakaCoverSize, "{format}", "jpg").Replace(s.Cover.URLTemplate)
}

func mbURL(id int64) string { return fmt.Sprintf("https://mangabaka.org/%d", id) }

func mbSeriesID(remoteID string) (int64, error) {
	id, err := strconv.ParseInt(remoteID, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("bad MangaBaka series id %q", remoteID)
	}
	return id, nil
}

// "considering" reads as plan to read too.
func mangabakaStatusToCanonical(s string) Status {
	switch s {
	case "reading":
		return StatusReading
	case "completed":
		return StatusCompleted
	case "paused":
		return StatusOnHold
	case "dropped":
		return StatusDropped
	case "rereading":
		return StatusRereading
	default:
		return StatusPlanToRead
	}
}

func canonicalToMangaBaka(s Status) string {
	switch s {
	case StatusReading:
		return "reading"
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

func mangabakaStates(statuses []Status) []string {
	var out []string
	for _, s := range statuses {
		out = append(out, canonicalToMangaBaka(s))
		if s == StatusPlanToRead {
			out = append(out, "considering")
		}
	}
	return out
}

func mbDate(s *string) *time.Time {
	if s == nil || len(*s) < 10 {
		return nil
	}
	t, err := time.Parse("2006-01-02", (*s)[:10])
	if err != nil {
		return nil
	}
	return &t
}

func sameDay(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Format("2006-01-02") == b.Format("2006-01-02")
}

func (m *MangaBaka) Search(ctx context.Context, a Auth, q, contentType string) ([]SearchResult, error) {
	q = strings.TrimSpace(q)
	if q == "" || strings.EqualFold(contentType, "anime") {
		return nil, nil
	}
	v := url.Values{}
	v.Set("q", q)
	v.Set("limit", "20")
	if strings.EqualFold(contentType, "novel") {
		v.Set("type", "novel")
	} else {
		v.Set("type_not", "novel")
	}
	var out struct {
		Data []mbSeries `json:"data"`
	}
	if err := m.request(ctx, a.AccessToken, http.MethodGet, "/v1/series/search?"+v.Encode(), nil, &out); err != nil {
		return nil, err
	}
	res := make([]SearchResult, 0, len(out.Data))
	for _, s := range out.Data {
		media := "MANGA"
		if s.isNovel() {
			media = "NOVEL"
		}
		res = append(res, SearchResult{
			RemoteID:         strconv.FormatInt(s.ID, 10),
			Title:            s.names().main,
			URL:              mbURL(s.ID),
			CoverURL:         s.coverURL(),
			Summary:          strings.TrimSpace(s.Description),
			TotalChapters:    int(s.TotalChapters),
			PublishingStatus: s.Status,
			MediaType:        media,
		})
	}
	return res, nil
}

func (m *MangaBaka) ListLibrary(ctx context.Context, a Auth, contentType string, statuses []Status) ([]LibraryEntry, error) {
	if strings.EqualFold(contentType, "anime") {
		return nil, nil
	}
	v := url.Values{}
	v.Set("limit", strconv.Itoa(mangabakaListPage))
	if strings.EqualFold(contentType, "novel") {
		v.Set("type", "novel")
	} else {
		v.Set("type_not", "novel")
	}
	for _, s := range mangabakaStates(statuses) {
		v.Add("state", s)
	}

	var entries []LibraryEntry
	for page := 1; page <= mangabakaMaxPages; page++ {
		v.Set("page", strconv.Itoa(page))
		var out struct {
			Data []struct {
				Entry  mbEntry  `json:"entry"`
				Series mbSeries `json:"series"`
			} `json:"data"`
			Pagination struct {
				Next *string `json:"next"`
			} `json:"pagination"`
		}
		if err := m.request(ctx, a.AccessToken, http.MethodGet, "/v2/my/library?"+v.Encode(), nil, &out); err != nil {
			return nil, err
		}
		for _, d := range out.Data {
			id := d.Entry.SeriesID
			if id == 0 {
				id = d.Series.ID
			}
			if id == 0 {
				continue
			}
			n := d.Series.names()
			e := LibraryEntry{
				RemoteID:      strconv.FormatInt(id, 10),
				Title:         n.main,
				TitleRomaji:   n.romaji,
				TitleEnglish:  n.english,
				TitleNative:   n.native,
				Synonyms:      n.synonyms,
				Status:        mangabakaStatusToCanonical(d.Entry.State),
				RemoteStatus:  d.Entry.State,
				CoverURL:      d.Series.coverURL(),
				MediaType:     "MANGA",
				URL:           mbURL(id),
				TotalChapters: int(d.Series.TotalChapters),
			}
			if d.Series.isNovel() {
				e.MediaType = "NOVEL"
			}
			if d.Entry.ProgressChapter != nil {
				e.Progress = *d.Entry.ProgressChapter
			}
			if d.Entry.Rating != nil {
				e.Score = *d.Entry.Rating
			}
			entries = append(entries, e)
		}
		if out.Pagination.Next == nil || *out.Pagination.Next == "" || len(out.Data) == 0 {
			break
		}
	}
	m.list.remember(entries)
	return entries, nil
}

func (m *MangaBaka) series(ctx context.Context, token string, id int64) (mbSeries, error) {
	var out struct {
		Data mbSeries `json:"data"`
	}
	err := m.request(ctx, token, http.MethodGet, fmt.Sprintf("/v1/series/%d", id), nil, &out)
	return out.Data, err
}

// MangaBaka retires a duplicate page by pointing merged_with at the page that survives.
func (m *MangaBaka) liveSeries(ctx context.Context, token string, id int64) (s mbSeries, moved bool, err error) {
	s, err = m.series(ctx, token, id)
	for hops := 0; err == nil && s.MergedWith != nil && *s.MergedWith != id && hops < 3; hops++ {
		id, moved = *s.MergedWith, true
		s, err = m.series(ctx, token, id)
		s.ID = id
	}
	return s, moved, err
}

// t's library entry; without one, a merged page moves t to the surviving series.
func (m *MangaBaka) current(ctx context.Context, token string, t Track) (Track, *mbEntry, error) {
	id, err := mbSeriesID(t.RemoteID)
	if err != nil {
		return Track{}, nil, err
	}
	e, err := m.entry(ctx, token, id)
	if err != nil || e != nil {
		return t, e, err
	}
	s, moved, err := m.liveSeries(ctx, token, id)
	if err != nil || !moved {
		return t, nil, nil
	}
	t.MovedFrom, t.RemoteID = t.RemoteID, strconv.FormatInt(s.ID, 10)
	t.Title, t.URL, t.TotalChapters = s.names().main, mbURL(s.ID), int(s.TotalChapters)
	e, err = m.entry(ctx, token, s.ID)
	return t, e, err
}

// entry is the user's library entry for a series, or nil when it isn't in their library.
func (m *MangaBaka) entry(ctx context.Context, token string, id int64) (*mbEntry, error) {
	var out struct {
		Data mbEntry `json:"data"`
	}
	err := m.request(ctx, token, http.MethodGet, fmt.Sprintf("/v1/my/library/%d", id), nil, &out)
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &out.Data, nil
}

// Without an entry the series isn't tracked yet.
func withEntry(t Track, e *mbEntry) Track {
	if e == nil {
		t.LibraryID, t.Status, t.LastChapterRead, t.Score = "", StatusPlanToRead, 0, 0
		t.StartedAt, t.FinishedAt, t.Private = nil, nil, false
		return t
	}
	t.LibraryID = strconv.FormatInt(e.ID, 10)
	t.Status = mangabakaStatusToCanonical(e.State)
	t.LastChapterRead, t.Score = 0, 0
	if e.ProgressChapter != nil {
		t.LastChapterRead = *e.ProgressChapter
	}
	if e.Rating != nil {
		t.Score = *e.Rating
	}
	t.StartedAt, t.FinishedAt, t.Private = mbDate(e.StartDate), mbDate(e.FinishDate), e.IsPrivate
	return t
}

func (m *MangaBaka) Bind(ctx context.Context, a Auth, remoteID string) (Track, error) {
	if t, ok := m.list.track(remoteID); ok {
		return t, nil
	}
	id, err := mbSeriesID(remoteID)
	if err != nil {
		return Track{}, err
	}
	s, moved, err := m.liveSeries(ctx, a.AccessToken, id)
	if err != nil {
		return Track{}, err
	}
	if moved {
		id = s.ID
	}
	e, err := m.entry(ctx, a.AccessToken, id)
	if err != nil {
		return Track{}, err
	}
	t := Track{RemoteID: strconv.FormatInt(id, 10), Title: s.names().main, URL: mbURL(id), TotalChapters: int(s.TotalChapters)}
	return withEntry(t, e), nil
}

// Only the entry changes between syncs, so the series isn't fetched again.
func (m *MangaBaka) Refresh(ctx context.Context, a Auth, t Track) (Track, error) {
	t, e, err := m.current(ctx, a.AccessToken, t)
	if err != nil {
		return Track{}, err
	}
	return withEntry(t, e), nil
}

// PATCHes only what changed: PUT would wipe notes, and "considering" has to survive.
func (m *MangaBaka) Push(ctx context.Context, a Auth, t Track) (Track, error) {
	t, cur, err := m.current(ctx, a.AccessToken, t)
	if err != nil {
		return Track{}, err
	}
	path := "/v1/my/library/" + t.RemoteID
	rating := func() any {
		if r := int(t.Score + 0.5); r > 0 {
			return r
		}
		return nil
	}
	progress := func() any {
		if t.LastChapterRead > 0 {
			return t.LastChapterRead
		}
		return nil
	}

	if cur == nil {
		body := map[string]any{"state": canonicalToMangaBaka(t.Status), "rating": rating(), "progress_chapter": progress()}
		if t.StartedAt != nil {
			body["start_date"] = t.StartedAt.Format("2006-01-02")
		}
		if t.FinishedAt != nil {
			body["finish_date"] = t.FinishedAt.Format("2006-01-02")
		}
		if err := m.request(ctx, a.AccessToken, http.MethodPost, path, body, nil); err != nil {
			return Track{}, err
		}
		return m.Refresh(ctx, a, t)
	}

	was := withEntry(t, cur)
	body := map[string]any{}
	if t.Status != was.Status {
		body["state"] = canonicalToMangaBaka(t.Status)
	}
	if t.LastChapterRead != was.LastChapterRead {
		body["progress_chapter"] = progress()
	}
	if int(t.Score+0.5) != int(was.Score+0.5) {
		body["rating"] = rating()
	}
	if t.StartedAt != nil && !sameDay(t.StartedAt, was.StartedAt) {
		body["start_date"] = t.StartedAt.Format("2006-01-02")
	}
	if t.FinishedAt != nil && !sameDay(t.FinishedAt, was.FinishedAt) {
		body["finish_date"] = t.FinishedAt.Format("2006-01-02")
	}
	if len(body) == 0 {
		return was, nil
	}
	if err := m.request(ctx, a.AccessToken, http.MethodPatch, path, body, nil); err != nil {
		return Track{}, err
	}
	return m.Refresh(ctx, a, t)
}

// Ratings are 0–100 in the step the user picked on MangaBaka.
func (m *MangaBaka) ScoreOptions(a Auth) []string {
	step, _ := strconv.Atoi(strings.TrimPrefix(a.ScoreFormat, "STEP_"))
	if step <= 0 || step > 100 {
		step = 1
	}
	return numRange(0, 100, step)
}
