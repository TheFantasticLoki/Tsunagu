package tracker

import (
	"context"
	"path/filepath"
	"testing"

	"tsunagu/backend/internal/db"
	"tsunagu/backend/internal/db/sqlcgen"
)

func TestPersistFollowsMergeUnlessTaken(t *testing.T) {
	conn, err := db.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO repositories (index_url, name) VALUES ('https://example.com/index.json', 'Example')`,
		`INSERT INTO extensions (repository_id, package_name, name, version, content_type, lang, apk_url, installed) VALUES (1, 'example.source', 'Example', '1', 'manga', 'en', 'x.apk', 1)`,
		`INSERT INTO media (id, extension_id, external_id, content_type, title, added_at) VALUES (1, 1, '/a', 'manga', 'A', CURRENT_TIMESTAMP), (2, 1, '/b', 'manga', 'B', CURRENT_TIMESTAMP), (3, 1, '/c', 'manga', 'C', CURRENT_TIMESTAMP)`,
		`INSERT INTO tracker_accounts (tracker_type, access_token) VALUES ('mangabaka', 'tok')`,
	} {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	m := NewManager(sqlcgen.New(conn), "", MALConfig{}, MangaBakaConfig{})
	for _, l := range []struct {
		media int64
		id    string
	}{{1, "8"}, {2, "9"}, {3, "1"}} {
		if _, err := m.persist(ctx, l.media, 1, Track{RemoteID: l.id, Title: "old " + l.id, URL: mbURL(0)}); err != nil {
			t.Fatal(err)
		}
	}
	moved, err := m.persist(ctx, 1, 1, Track{RemoteID: "5", MovedFrom: "8", Title: "new", URL: mbURL(5)})
	if err != nil || moved.ExternalTrackerID != "5" || moved.TrackerTitle != "new" {
		t.Errorf("free id should be followed: %+v %v", moved, err)
	}
	kept, err := m.persist(ctx, 2, 1, Track{RemoteID: "1", MovedFrom: "9", Title: "new", URL: mbURL(1)})
	if err != nil || kept.ExternalTrackerID != "9" || kept.TrackerTitle != "old 9" {
		t.Errorf("id linked by another title must not be taken: %+v %v", kept, err)
	}
}
