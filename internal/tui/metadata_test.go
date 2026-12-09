package tui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rnsc/vaultr/internal/index"
	"github.com/rnsc/vaultr/internal/vault"
)

// metaVault serves secret/big (30 keys, custom metadata) and
// secret/hidden, whose metadata the token may not read.
func metaVault(t *testing.T, fb *fakeBackend) {
	t.Helper()
	hour := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/secret/metadata/big":
			_, _ = w.Write([]byte(`{"data":{"current_version":1,"created_time":"` + hour + `","updated_time":"` + hour + `",
				"max_versions":5,"custom_metadata":{"owner":"team-a","runbook":"https://wiki/db"},
				"versions":{"1":{"created_time":"` + hour + `","deletion_time":"","destroyed":false}}}}`))
		case "/v1/secret/data/big":
			var kv []string
			for i := range 30 {
				kv = append(kv, fmt.Sprintf(`"k%02d":"v%02d"`, i, i))
			}
			_, _ = w.Write([]byte(`{"data":{"data":{` + strings.Join(kv, ",") + `}}}`))
		case "/v1/secret/metadata/hidden":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		case "/v1/secret/data/hidden":
			_, _ = w.Write([]byte(`{"data":{"data":{"password":"x"}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	fb.client, _ = vault.New(vault.Config{Addr: srv.URL, Token: "t"})
}

var metaEntries = []index.Entry{
	{Path: "secret/big", Mount: "secret/", KV: 2, Keys: []string{"k00"}, Meta: map[string]string{"owner": "team-a"}},
	{Path: "secret/hidden", Mount: "secret/", KV: 2, Keys: []string{"password"}},
}

func TestMetadataPane(t *testing.T) {
	clip := useFakeClipboard(t)
	fb := newFakeBackend(t)
	metaVault(t, fb)
	m := newTest(t, Options{Backend: fb, Entries: metaEntries})
	view := func() string { return plain(m.View()) }

	// The list shows which metadata matched.
	m = typeText(t, m, "m:team")
	if !strings.Contains(view(), "secret/big  ⟶ k00  owner=team-a") {
		t.Fatalf("list row lacks the matched metadata:\n%s", view())
	}

	m = press(t, m, "enter")
	if strings.Contains(view(), "runbook") || !strings.Contains(view(), "m metadata") {
		t.Fatalf("metadata shown by default, or help lacks m:\n%s", view())
	}
	// 30 keys don't fit in 20 lines: the keys scroll.
	if strings.Contains(view(), "k29") {
		t.Errorf("all 30 keys drawn in 20 lines:\n%s", view())
	}

	m = press(t, m, "m")
	v := view()
	for _, want := range []string{"▸ keys  1–6 of 30", "metadata  1–5 of 8", "owner          team-a", "runbook", "created", "tab switch pane"} {
		if !strings.Contains(v, want) {
			t.Errorf("metadata pane lacks %q:\n%s", want, v)
		}
	}
	if n := strings.Count(v, "\n"); n > 19 {
		t.Errorf("view is %d lines, taller than the window", n+1)
	}

	// tab to the metadata pane, copy the second row (runbook).
	m = press(t, m, "tab", "down", "c")
	if !m.detail.metaFocus || clip.get() != "https://wiki/db" {
		t.Errorf("copied %q (focus %v)", clip.get(), m.detail.metaFocus)
	}
	if !strings.Contains(view(), "▸ metadata") {
		t.Errorf("focused pane not marked:\n%s", view())
	}
	m = press(t, m, "down", "down", "down", "down", "down", "down", "down", "down", "down", "down")
	if m.detail.metaCursor != 7 {
		t.Errorf("meta cursor %d, want the last row (7)", m.detail.metaCursor)
	}
	// The metadata pane scrolled to its end: the version settings.
	if v := view(); !strings.Contains(v, "metadata  4–8 of 8") || !strings.Contains(v, "max versions   5") ||
		!strings.Contains(v, "delete after   mount default") || !strings.Contains(v, "check-and-set  not required") {
		t.Errorf("metadata pane didn't scroll:\n%s", v)
	}

	// Back to the keys: the cursor scrolls them.
	m = press(t, m, "shift+tab")
	for range 29 {
		m = press(t, m, "down")
	}
	if m.detail.cursor != 29 || !strings.Contains(view(), "k29") || strings.Contains(view(), "k00") {
		t.Errorf("keys didn't scroll to the last one:\n%s", view())
	}
	// Moving up inside the pane moves the cursor, not the pane.
	m = press(t, m, "up")
	if v := view(); !strings.Contains(v, "k29") || !strings.Contains(v, "keys  25–30 of 30") {
		t.Errorf("up shifted the pane:\n%s", v)
	}
	m = press(t, m, "down", "c")
	if clip.get() != "v29" {
		t.Errorf("copied %q from the keys", clip.get())
	}

	// The pane stays shown for the next secret, whose metadata is denied.
	m = press(t, m, "esc", "ctrl+c")
	m = typeText(t, m, "hidden")
	m = press(t, m, "enter")
	if !strings.Contains(view(), "metadata not readable") || !strings.Contains(view(), "password") {
		t.Errorf("hidden metadata:\n%s", view())
	}
	m = press(t, m, "tab")
	if m.detail.metaFocus {
		t.Error("tab moved to an empty metadata pane")
	}

	// m hides it again.
	m = press(t, m, "m")
	if m.showMeta || strings.Contains(view(), "keys  1") {
		t.Errorf("m didn't hide the pane:\n%s", view())
	}
}

func TestShowMetadataSetting(t *testing.T) {
	fb := newFakeBackend(t)
	fb.settings.ShowMetadata = true
	metaVault(t, fb)
	m := newTest(t, Options{Backend: fb, Entries: metaEntries})
	m = typeText(t, m, "big")
	m = press(t, m, "enter")
	if !m.showMeta || !strings.Contains(plain(m.View()), "runbook") {
		t.Errorf("show_metadata = true: pane not shown:\n%s", plain(m.View()))
	}
}

func TestSplitHeights(t *testing.T) {
	for _, c := range []struct{ rows, a, b, wa, wb int }{
		{10, 3, 4, 3, 4},   // both fit
		{10, 30, 4, 6, 4},  // the keys take what metadata leaves
		{10, 3, 30, 3, 7},  // and the other way round
		{10, 30, 30, 5, 5}, // half each
	} {
		if a, b := splitHeights(c.rows, c.a, c.b); a != c.wa || b != c.wb {
			t.Errorf("splitHeights(%d, %d, %d) = %d, %d; want %d, %d", c.rows, c.a, c.b, a, b, c.wa, c.wb)
		}
	}
}

func TestScrollTop(t *testing.T) {
	for _, c := range []struct{ top, cursor, h, n, want int }{
		{0, 3, 5, 30, 0},    // visible: stays
		{0, 5, 5, 30, 1},    // one below: moves one
		{10, 12, 5, 30, 10}, // moving up inside the pane: stays
		{10, 9, 5, 30, 9},   // above: moves up to it
		{28, 29, 5, 30, 25}, // never past the end
		{3, 0, 10, 4, 0},    // all fit: from the top
	} {
		if got := scrollTop(c.top, c.cursor, c.h, c.n); got != c.want {
			t.Errorf("scrollTop(%d, %d, %d, %d) = %d, want %d", c.top, c.cursor, c.h, c.n, got, c.want)
		}
	}
}
