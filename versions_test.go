package main

import (
	"strings"
	"testing"
	"time"

	"github.com/rnsc/vaultr/internal/vault"
)

func TestFormatMeta(t *testing.T) {
	at := time.Date(2026, 11, 2, 9, 14, 3, 0, time.Local)
	meta := vault.SecretMeta{
		Current: 3, Created: at, Updated: at.Add(time.Hour),
		Versions:    []vault.Version{{N: 2}, {N: 3}},
		MaxVersions: 10,
		Custom:      map[string]string{"owner": "team-a", "notes": "line 1\nline 2", "a-very-long-custom-metadata-key": "x"},
	}
	got := formatMeta("secret/prod/db", meta)
	want := `secret/prod/db
  created                   2026-11-02 09:14:03
  updated                   2026-11-02 10:14:03
  versions                  2 kept (2 to 3), current 3
  max versions              10
  delete after              mount default
  check-and-set             not required

custom metadata
  a-very-long-custom-metadata-key  x
  notes                     line 1⏎line 2
  owner                     team-a
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}

	if got := formatMeta("secret/x", vault.SecretMeta{Created: at, Updated: at}); !strings.HasSuffix(got, "custom metadata\n  (none)\n") {
		t.Errorf("no custom metadata:\n%s", got)
	}
}
