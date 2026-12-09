package search

import (
	"testing"

	"github.com/rnsc/vaultr/internal/index"
)

func entries() []index.Entry {
	return []index.Entry{
		{Path: "secret/prod/payments/stripe", Mount: "secret/", KV: 2, Keys: []string{"api_key", "webhook_secret"}},
		{Path: "secret/prod/db", Mount: "secret/", KV: 2, Keys: []string{"password", "username"}},
		{Path: "secret/dev/password-reset", Mount: "secret/", KV: 2, Keys: []string{"smtp"}},
		{Path: "kv/legacy/ldap", Mount: "kv/", KV: 1},
	}
}

func keys(rows []Row) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.Entry.Path+"#"+r.Key)
	}
	return out
}

func TestSearch(t *testing.T) {
	ix := New(entries())
	cases := []struct {
		q    string
		want []string
	}{
		{"STRIPE api", []string{"secret/prod/payments/stripe#api_key"}},
		{"k:password", []string{"secret/prod/db#password"}},
		{"password", []string{"secret/prod/db#password", "secret/dev/password-reset#smtp"}},
		{"p:password", []string{"secret/dev/password-reset#smtp"}},
		{"ldap", []string{"kv/legacy/ldap#"}},
		{"prod nomatch", nil},
	}
	for _, c := range cases {
		got := keys(ix.Search(c.q, 0))
		if len(got) != len(c.want) {
			t.Errorf("%q: got %v, want %v", c.q, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%q: got %v, want %v", c.q, got, c.want)
				break
			}
		}
	}
	if n := len(ix.Search("", 0)); n != 6 {
		t.Errorf("empty query returned %d rows, want 6", n)
	}
	if n := len(ix.Search("secret", 2)); n != 2 {
		t.Errorf("limit not applied: %d", n)
	}
}

func TestNamespaceIsPartOfThePath(t *testing.T) {
	ix := New([]index.Entry{
		{Path: "secret/app/db", Keys: []string{"password"}, Namespace: "team-a"},
		{Path: "secret/app/db", Keys: []string{"password"}, Namespace: "team-b"},
		{Path: "secret/app/db", Keys: []string{"password"}}, // the root
	})
	if got := ix.Search("team-a db", 0); len(got) != 1 || got[0].Entry.Namespace != "team-a" {
		t.Errorf("team-a db: %+v", got)
	}
	if got := ix.Search("p:team-b", 0); len(got) != 1 {
		t.Errorf("p:team-b: %+v", got)
	}
	if got := ix.Search("k:team", 0); len(got) != 0 {
		t.Errorf("k: must not match namespaces: %+v", got)
	}
	if got := ix.Search("db password", 0); len(got) != 3 {
		t.Errorf("all three namespaces: %d rows", len(got))
	}
}

func TestMetadata(t *testing.T) {
	es := []index.Entry{
		{Path: "secret/prod/db", Mount: "secret/", KV: 2, Keys: []string{"password"}, Meta: map[string]string{"owner": "Team-A", "rotation": "quarterly"}},
		{Path: "secret/team-a/app", Mount: "secret/", KV: 2, Keys: []string{"token"}},
		{Path: "secret/dev/cache", Mount: "secret/", KV: 2, Keys: []string{"url"}, Meta: map[string]string{"owner": "team-b"}},
		{Path: "kv/legacy/ldap", Mount: "kv/", KV: 1},
	}
	ix := New(es)
	cases := []struct {
		q    string
		want []string
	}{
		// A plain term matches metadata too, but ranks below a path.
		{"team-a", []string{"secret/team-a/app#token", "secret/prod/db#password"}},
		{"quarterly", []string{"secret/prod/db#password"}},
		{"m:team-a", []string{"secret/prod/db#password"}},
		{"m:owner=team-b", []string{"secret/dev/cache#url"}},
		{"meta:owner", []string{"secret/prod/db#password", "secret/dev/cache#url"}},
		{"m:owner prod", []string{"secret/prod/db#password"}},
		{"k:team", nil}, // k: and p: ignore metadata
		{"p:quarterly", nil},
		{"m:app", nil}, // m: ignores paths and keys
	}
	for _, c := range cases {
		got := keys(ix.Search(c.q, 0))
		if len(got) != len(c.want) {
			t.Errorf("%q: got %v, want %v", c.q, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%q: got %v, want %v", c.q, got, c.want)
				break
			}
		}
	}

	db, app := ix.Rows[0], ix.Rows[1] // secret/prod/db#password, secret/team-a/app#token
	if got := MetaMatches(db, "prod m:TEAM"); len(got) != 1 || got[0] != "owner=Team-A" {
		t.Errorf("MetaMatches: %v", got)
	}
	if got := MetaMatches(db, "own quart"); len(got) != 2 || got[0] != "owner=Team-A" || got[1] != "rotation=quarterly" {
		t.Errorf("MetaMatches, sorted and once per pair: %v", got)
	}
	// "a" is in the key name already: the metadata isn't why the row matched.
	if got := MetaMatches(db, "a"); got != nil {
		t.Errorf("MetaMatches for a term the key matched: %v", got)
	}
	if got := MetaMatches(db, "k:owner p:prod"); got != nil {
		t.Errorf("MetaMatches with k:/p: terms: %v", got)
	}
	if got := MetaMatches(app, "team"); got != nil {
		t.Errorf("MetaMatches without metadata: %v", got)
	}
}
