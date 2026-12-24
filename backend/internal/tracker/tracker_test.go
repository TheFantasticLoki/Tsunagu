package tracker

import (
	"slices"
	"testing"
)

func TestLegacyStatus(t *testing.T) {
	for _, s := range AllStatuses {
		got, ok := LegacyStatus(statusToAniList(s))
		if !ok || got != s {
			t.Errorf("LegacyStatus(%q) = %v, %v; want %v", statusToAniList(s), got, ok, s)
		}
	}
	if got, ok := LegacyStatus(" current "); !ok || got != StatusReading {
		t.Errorf("LegacyStatus should ignore case and spaces, got %v, %v", got, ok)
	}
	if _, ok := LegacyStatus("watching"); ok {
		t.Error("LegacyStatus should only read AniList words")
	}
}

type mangaOnly struct{ *MAL }

func (mangaOnly) ContentTypes() []string { return []string{"manga"} }

// noLister hides every method that isn't part of Service.
type noLister struct{ Service }

func TestCapabilities(t *testing.T) {
	mal := NewMAL(MALConfig{})
	if got := ContentTypes(mal); !slices.Equal(got, AllContentTypes) {
		t.Errorf("default content types = %v, want all", got)
	}
	if got := ContentTypes(mangaOnly{mal}); !slices.Equal(got, []string{"manga"}) {
		t.Errorf("ContentTyper content types = %v", got)
	}
	if got := ContentTypes(NewMangaBaka(MangaBakaConfig{})); !slices.Equal(got, []string{"manga", "novel"}) {
		t.Errorf("MangaBaka content types = %v", got)
	}
	for _, s := range []Service{mal, NewAniList(""), NewMangaBaka(MangaBakaConfig{})} {
		if _, ok := s.(LibraryLister); !ok {
			t.Errorf("%s should be a LibraryLister", s.Name())
		}
	}
	if _, ok := Service(noLister{mal}).(LibraryLister); ok {
		t.Error("a tracker without ListLibrary shouldn't be a LibraryLister")
	}
}

func TestManagerName(t *testing.T) {
	m := NewManager(nil, "", MALConfig{}, MangaBakaConfig{})
	for key, want := range map[string]string{"mangabaka": "MangaBaka", " MAL ": "MyAnimeList", "anilist": "AniList", "kitsu": "kitsu"} {
		if got := m.Name(key); got != want {
			t.Errorf("Name(%q) = %q, want %q", key, got, want)
		}
	}
	var none *Manager
	if none.Name("mal") != "mal" {
		t.Error("a nil manager should fall back to the key")
	}
}
