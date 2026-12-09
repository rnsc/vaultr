// Package search matches queries against indexed paths, key names and
// custom metadata.
package search

import (
	"sort"
	"strings"

	"github.com/rnsc/vaultr/internal/index"
)

// Row is one searchable item: a secret path, optionally narrowed to a key.
type Row struct {
	Entry *index.Entry
	Key   string // empty for a secret without keys (or a paths-only index)

	path, key string // lowercased
	meta      []pair // the entry's custom metadata, lowercased
}

type pair struct{ k, v, kv string }

func lowerPairs(m map[string]string) []pair {
	var ps []pair
	for k, v := range m {
		k, v = strings.ToLower(k), strings.ToLower(v)
		ps = append(ps, pair{k, v, k + "=" + v})
	}
	return ps
}

// Index holds precomputed rows.
type Index struct {
	Rows []Row
}

// New flattens entries into one row per (path, key).
func New(entries []index.Entry) *Index {
	ix := &Index{}
	for i := range entries {
		e := &entries[i]
		lp := strings.ToLower(e.Path)
		if e.Namespace != "" {
			// Searching several namespaces: the namespace counts as part of
			// the path, so "team-a db" narrows to team-a.
			lp = strings.ToLower(e.Namespace) + "/" + lp
		}
		meta := lowerPairs(e.Meta)
		if len(e.Keys) == 0 {
			ix.Rows = append(ix.Rows, Row{Entry: e, path: lp, meta: meta})
			continue
		}
		for _, k := range e.Keys {
			ix.Rows = append(ix.Rows, Row{Entry: e, Key: k, path: lp, key: strings.ToLower(k), meta: meta})
		}
	}
	return ix
}

type term struct {
	s     string
	field byte // 0 any, 'p' path only, 'k' key only, 'm' metadata only
}

func parse(q string) []term {
	var ts []term
	for _, f := range strings.Fields(strings.ToLower(q)) {
		t := term{s: f}
		switch {
		case strings.HasPrefix(f, "k:") || strings.HasPrefix(f, "key:"):
			t.field, t.s = 'k', f[strings.IndexByte(f, ':')+1:]
		case strings.HasPrefix(f, "p:") || strings.HasPrefix(f, "path:"):
			t.field, t.s = 'p', f[strings.IndexByte(f, ':')+1:]
		case strings.HasPrefix(f, "m:") || strings.HasPrefix(f, "meta:"):
			t.field, t.s = 'm', f[strings.IndexByte(f, ':')+1:]
		}
		if t.s != "" {
			ts = append(ts, t)
		}
	}
	return ts
}

// Search returns rows where every term matches the path, key name or
// custom metadata, best matches first. Terms are case-insensitive
// substrings; prefix a term with "k:", "p:" or "m:" to restrict it to key
// names, paths or metadata. limit <= 0 means all.
func (ix *Index) Search(q string, limit int) []Row {
	terms := parse(q)
	if len(terms) == 0 {
		if limit > 0 && limit < len(ix.Rows) {
			return ix.Rows[:limit]
		}
		return ix.Rows
	}
	type scored struct {
		i     int
		score int
	}
	var hits []scored
	for i := range ix.Rows {
		r := &ix.Rows[i]
		score, ok := 0, true
		for _, t := range terms {
			s := match(r, t)
			if s < 0 {
				ok = false
				break
			}
			score += s
		}
		if ok {
			hits = append(hits, scored{i, score})
		}
	}
	sort.SliceStable(hits, func(a, b int) bool {
		if hits[a].score != hits[b].score {
			return hits[a].score > hits[b].score
		}
		return len(ix.Rows[hits[a].i].path) < len(ix.Rows[hits[b].i].path)
	})
	if limit > 0 && len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]Row, len(hits))
	for i, h := range hits {
		out[i] = ix.Rows[h.i]
	}
	return out
}

// match returns a score, or -1 if the term does not match. Metadata
// scores lowest, so a term in a path or key name ranks first.
func match(r *Row, t term) int {
	best := -1
	if t.field == 0 || t.field == 'm' {
		best = matchMeta(r.meta, t.s)
		if t.field == 'm' {
			return best
		}
	}
	if t.field != 'p' {
		switch {
		case r.key == "":
		case r.key == t.s:
			best = 100
		case strings.HasPrefix(r.key, t.s):
			best = 60
		case strings.Contains(r.key, t.s):
			best = max(best, 40)
		}
	}
	if t.field != 'k' {
		if i := strings.LastIndex(r.path, t.s); i >= 0 {
			s := 10
			last := r.path[strings.LastIndexByte(r.path, '/')+1:]
			switch {
			case last == t.s:
				s = 50
			case i >= len(r.path)-len(last):
				s = 30 // in the final segment
			case i == 0 || r.path[i-1] == '/':
				s = 20 // segment prefix
			}
			if s > best {
				best = s
			}
		}
	}
	return best
}

// matchMeta scores a term against custom metadata: a key, a value, or a
// "key=value" pair.
func matchMeta(ps []pair, s string) int {
	best := -1
	for _, p := range ps {
		switch {
		case p.k == s || p.v == s || p.kv == s:
			return 8
		case strings.Contains(p.kv, s):
			best = 5
		}
	}
	return best
}

// MetaMatches returns the row's custom metadata pairs ("key=value",
// sorted) that a term of the query matches, to show why the row matched.
func MetaMatches(r Row, q string) []string {
	e := r.Entry
	if len(e.Meta) == 0 {
		return nil
	}
	// Only terms that the path or key name didn't match already: they
	// are why the row matched.
	var terms []string
	for _, t := range parse(q) {
		switch {
		case t.field == 'm':
			terms = append(terms, t.s)
		case t.field == 0 && !strings.Contains(r.path, t.s) && !strings.Contains(r.key, t.s):
			terms = append(terms, t.s)
		}
	}
	var out []string
	for _, k := range sortedKeys(e.Meta) {
		p := lowerPairs(map[string]string{k: e.Meta[k]})[0]
		for _, s := range terms {
			if strings.Contains(p.kv, s) {
				out = append(out, k+"="+e.Meta[k])
				break
			}
		}
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
