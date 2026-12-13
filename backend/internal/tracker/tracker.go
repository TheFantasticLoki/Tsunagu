package tracker

import (
	"context"
	"errors"
	"net/url"
	"time"
)

var ErrReauth = errors.New("tracker: re-authentication required")

type Status int

const (
	StatusReading Status = iota + 1
	StatusPlanToRead
	StatusCompleted
	StatusOnHold
	StatusDropped
	StatusRereading
)

func (s Status) String() string {
	switch s {
	case StatusReading:
		return "Reading"
	case StatusPlanToRead:
		return "Plan to read"
	case StatusCompleted:
		return "Completed"
	case StatusOnHold:
		return "On hold"
	case StatusDropped:
		return "Dropped"
	case StatusRereading:
		return "Rereading"
	default:
		return "Unknown"
	}
}

func (s Status) AnimeString() string {
	switch s {
	case StatusReading:
		return "Watching"
	case StatusPlanToRead:
		return "Plan to watch"
	case StatusRereading:
		return "Rewatching"
	default:
		return s.String()
	}
}

var AllStatuses = []Status{
	StatusReading, StatusPlanToRead, StatusCompleted,
	StatusOnHold, StatusDropped, StatusRereading,
}

type TrackStatus struct {
	Value     int
	Name      string
	AnimeName string
}

type Auth struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    *time.Time
	Username     string
	ScoreFormat  string
}

type Track struct {
	RemoteID        string
	LibraryID       string
	Title           string
	URL             string
	Status          Status
	LastChapterRead float64
	TotalChapters   int
	Score           float64
	StartedAt       *time.Time
	FinishedAt      *time.Time
	Private         bool
}

type SearchResult struct {
	RemoteID         string
	Title            string
	URL              string
	CoverURL         string
	Summary          string
	TotalChapters    int
	PublishingStatus string
	MediaType        string
}

type LibraryEntry struct {
	RemoteID      string
	Title         string
	TitleRomaji   string
	TitleEnglish  string
	TitleNative   string
	Aliases       []string
	Status        string
	Progress      float64
	Score         float64
	CoverURL      string
	MediaType     string
	URL           string
	TotalChapters int
}

// ImportStats summarizes how a tracker's library overlaps with the local
// library, for the first screen of the import modal. The counts are mutually
// exclusive: TotalCount = LinkedCount + UnlinkedCount + NotInLibraryCount.
// Every remote entry is counted in exactly one bucket.
type ImportStats struct {
	TotalCount       int
	InLibraryCount   int
	LinkedCount      int
	UnlinkedCount    int
	NotInLibraryCount int
}

type Service interface {
	Key() string
	Name() string
	Configured() bool
	IconURL() string

	AuthURL() string

	Exchange(ctx context.Context, pasted string) (Auth, error)

	Search(ctx context.Context, a Auth, query, contentType string) ([]SearchResult, error)

	ListLibrary(ctx context.Context, a Auth, contentType string, statuses []string) ([]LibraryEntry, error)

	Bind(ctx context.Context, a Auth, remoteID string) (Track, error)

	Push(ctx context.Context, a Auth, t Track) (Track, error)

	Refresh(ctx context.Context, a Auth, t Track) (Track, error)

	ScoreOptions(a Auth) []string

	StatusOptions() []TrackStatus

	StatusMap() map[string]int

	// SupportsLibraryImport reports whether this tracker can serve a user's
	// library list for import. Trackers that return false should not offer
	// an import entry point in the frontend.
	SupportsLibraryImport() bool

	// SupportsReadingDates reports whether this tracker supports started/finished
	// reading dates on tracks.
	SupportsReadingDates() bool

	// SupportsPrivateTracking reports whether this tracker supports private
	// (hidden) tracking on tracks.
	SupportsPrivateTracking() bool

	// SupportedContentTypes reports the content types this tracker can serve
	// for library import (e.g. MANGA, ANIME, NOVEL).
	SupportedContentTypes() []ContentType
}

type ContentType int

const (
	ContentTypeManga ContentType = iota + 1
	ContentTypeAnime
	ContentTypeNovel
)

func (c ContentType) String() string {
	switch c {
	case ContentTypeManga:
		return "MANGA"
	case ContentTypeAnime:
		return "ANIME"
	case ContentTypeNovel:
		return "NOVEL"
	default:
		return "Unknown"
	}
}

type CallbackAuther interface {
	CompleteAuth(ctx context.Context, q url.Values) (Auth, error)
}

type Refresher interface {
	RefreshAuth(ctx context.Context, a Auth) (Auth, error)
}
