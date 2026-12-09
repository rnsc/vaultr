package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// The secret view's metadata pane sits below the keys: the secret's custom
// metadata first, then when it was written and its version settings. A
// secret can have more keys than fit, so each pane scrolls on its own;
// tab moves the cursor between them, and c copies the selected row of
// either. m shows or hides the pane.

type metaRow struct {
	label, value string
	custom       bool
}

// metaRows lists what the metadata pane shows, nil when there's no
// metadata to show.
func (d detailState) metaRows() []metaRow {
	if d.meta == nil {
		return nil
	}
	var rows []metaRow
	for _, k := range sortedKeys(d.meta.Custom) {
		rows = append(rows, metaRow{k, d.meta.Custom[k], true})
	}
	rows = append(rows,
		metaRow{label: "created", value: stamp(d.meta.Created)},
		metaRow{label: "updated", value: stamp(d.meta.Updated)})
	for _, s := range d.meta.Settings() {
		rows = append(rows, metaRow{label: s[0], value: s[1]})
	}
	return rows
}

// metaNote says why the metadata pane has no rows.
func (d detailState) metaNote() string {
	switch {
	case d.row.Entry.KV == 1:
		return "KV v1 keeps no metadata"
	case d.loading:
		return "loading…"
	}
	return "metadata not readable with this token"
}

// stamp formats a time to the minute, with how long ago when recent.
func stamp(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	s := t.Local().Format("2006-01-02 15:04")
	if time.Since(t) < 48*time.Hour {
		s += " · " + ago(t)
	}
	return s
}

// selectedMeta returns the metadata row under the cursor.
func (d detailState) selectedMeta() (metaRow, bool) {
	rows := d.metaRows()
	if len(rows) == 0 {
		return metaRow{}, false
	}
	return rows[min(d.metaCursor, len(rows)-1)], true
}

// toggleMeta shows or hides the metadata pane.
func (m *model) toggleMeta() {
	m.showMeta = !m.showMeta
	if !m.showMeta {
		m.detail.metaFocus = false
	}
}

// switchPane moves the cursor to the other pane, when both have rows.
func (m *model) switchPane() tea.Cmd {
	d := &m.detail
	if !m.showMeta {
		return nil
	}
	if !d.metaFocus && len(d.metaRows()) == 0 {
		return m.setFlash(d.metaNote(), false)
	}
	d.metaFocus = !d.metaFocus
	return nil
}

// moveMeta moves the metadata cursor by delta, within its rows.
func (d *detailState) moveMeta(delta int) {
	n := len(d.metaRows())
	d.metaCursor = max(0, min(d.metaCursor+delta, n-1))
}

// metaLines renders the metadata rows, labels aligned.
func (d detailState) metaLines() []string {
	rows := d.metaRows()
	w := 0
	for _, r := range rows {
		w = max(w, min(lipgloss.Width(r.label), 24)) // a long key shouldn't push every value right
	}
	lines := make([]string, len(rows))
	for i, r := range rows {
		st := sSubtle
		if r.custom {
			st = sKey
		}
		lines[i] = st.Render(pad(r.label, w)) + "  " + strings.ReplaceAll(r.value, "\n", "⏎")
	}
	return lines
}

// pane renders the rows of a pane that fit in h lines, scrolled so the
// cursor is visible, and returns the first row shown.
func pane(items []string, cursor, h, width int, focused bool) ([]string, int) {
	if h < 1 || len(items) == 0 {
		return nil, 0
	}
	cursor = min(cursor, len(items)-1)
	top := max(0, cursor-h+1)
	end := min(len(items), top+h)
	out := make([]string, 0, end-top)
	for i := top; i < end; i++ {
		line := truncate(items[i], width-2)
		if i == cursor && focused {
			line = sPointer.Render("▌") + sSel.Width(width-1).Render(line)
		} else {
			line = " " + line
		}
		out = append(out, line)
	}
	return out, top
}

// paneTitle heads a pane: its name, and how many rows it has or which
// show when not all fit (none when total < 0).
func paneTitle(name string, total, top, shown int, focused bool) string {
	count := fmt.Sprint(total)
	switch {
	case total < 0:
		count = ""
	case shown < total:
		count = fmt.Sprintf("%d–%d of %d", top+1, top+shown, total)
	}
	if focused {
		return sTitle.Render("▸ "+name) + sSubtle.Render("  "+count)
	}
	return sSubtle.Render("  " + name + "  " + count)
}

// splitHeights shares rows lines between two panes needing a and b: each
// gets what it needs if both fit, else at least half, and the rest goes
// to the other.
func splitHeights(rows, a, b int) (int, int) {
	if a+b <= rows {
		return a, b
	}
	hb := min(b, max(rows/2, rows-a))
	return min(a, rows-hb), hb
}

// detailBody renders the panes of the secret view in avail lines.
func (m model) detailBody(keyLines []string, keyMsg string, avail int) []string {
	d := m.detail
	msgLine := func(s string, err bool) []string {
		st := sSubtle
		if err {
			st = sErr
		}
		return []string{st.Render(truncate(" "+s, m.width))}
	}
	keysBlock := func(h int) []string {
		if keyMsg != "" {
			return msgLine(keyMsg, d.err != nil)
		}
		out, _ := pane(keyLines, d.cursor, h, m.width, !d.metaFocus)
		return out
	}
	if !m.showMeta {
		return keysBlock(avail)
	}
	metaLines := d.metaLines()
	nk, nm := len(keyLines), len(metaLines)
	if keyMsg != "" {
		nk = 1
	}
	if nm == 0 {
		nm = 1
	}
	hk, hm := splitHeights(avail-3, nk, nm) // two titles and a blank line
	hk, hm = max(hk, 1), max(hm, 1)

	var out []string
	if keyMsg != "" {
		out = append(out, paneTitle("keys", -1, 0, 0, false))
		out = append(out, keysBlock(hk)...)
	} else {
		ks, top := pane(keyLines, d.cursor, hk, m.width, !d.metaFocus)
		out = append(out, paneTitle("keys", len(keyLines), top, len(ks), !d.metaFocus))
		out = append(out, ks...)
	}
	out = append(out, "")
	if len(metaLines) == 0 {
		out = append(out, paneTitle("metadata", -1, 0, 0, false))
		out = append(out, msgLine(d.metaNote(), false)...)
		return out
	}
	ms, top := pane(metaLines, d.metaCursor, hm, m.width, d.metaFocus)
	out = append(out, paneTitle("metadata", len(metaLines), top, len(ms), d.metaFocus))
	return append(out, ms...)
}
