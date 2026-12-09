//go:build integration

package integration

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rnsc/vaultr/internal/index"
	"github.com/rnsc/vaultr/internal/testvault"
)

// prod/db/postgres has custom metadata (owner, rotation), max_versions 10
// and delete_version_after 720h; nothing else has metadata.
const metaSecret = "prod/db/postgres"

func TestIndexMetadata(t *testing.T) {
	t.Parallel()
	res := build(t, root, index.Options{Metadata: true})
	for _, e := range res.Entries {
		s, _ := fx.Secret(e.Path)
		if !reflect.DeepEqual(e.Meta, s.Meta) {
			t.Errorf("%s: metadata %v, want %v", e.Path, e.Meta, s.Meta)
		}
	}
	for _, e := range build(t, root, index.Options{}).Entries {
		if e.Meta != nil {
			t.Errorf("%s: metadata indexed without Metadata: %v", e.Path, e.Meta)
		}
	}
	// The reader policy can't read metadata: the secrets are indexed
	// anyway, without metadata and without counting more denials.
	c := client(t, token(t, testvault.TokenOptions{Policies: []string{fx.Reader}}))
	mounts := fixtureMounts(t, root)[:2]
	with, without := build(t, c, index.Options{Mounts: mounts, Metadata: true}), build(t, c, index.Options{Mounts: mounts})
	if with.Denied != without.Denied || len(with.Entries) != len(without.Entries) {
		t.Errorf("reader: denied %d, entries %d; without metadata %d, %d", with.Denied, len(with.Entries), without.Denied, len(without.Entries))
	}
	for _, e := range with.Entries {
		if e.Meta != nil {
			t.Errorf("reader: %s has metadata %v", e.Path, e.Meta)
		}
	}
}

func TestCLIMeta(t *testing.T) {
	t.Parallel()
	c := newCLI(t, rootChild(t, time.Hour))
	path := fx.KV2 + metaSecret

	r := c.ok("meta", path)
	for _, want := range []string{path + "\n", "max versions   10", "delete after   720h0m0s", "check-and-set  not required",
		"custom metadata\n", "owner          team-payments", "rotation       quarterly", "VERSION", "current"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("meta lacks %q:\n%s", want, r.stdout)
		}
	}
	if r := c.ok("meta", fx.KV2+"prod/db"); !strings.Contains(r.stdout, "custom metadata\n  (none)") {
		t.Errorf("no custom metadata:\n%s", r.stdout)
	}

	var j struct {
		Path        string
		Current     int               `json:"current_version"`
		MaxVersions int               `json:"max_versions"`
		DeleteAfter string            `json:"delete_version_after"`
		Custom      map[string]string `json:"custom_metadata"`
		Versions    []struct{ Version int }
	}
	if err := json.Unmarshal([]byte(c.ok("meta", "--json", path).stdout), &j); err != nil ||
		j.Path != path || j.Current != 1 || j.MaxVersions != 10 || j.DeleteAfter != "720h0m0s" ||
		j.Custom["owner"] != "team-payments" || len(j.Versions) != 1 {
		t.Errorf("meta --json: %+v %v", j, err)
	}
	if r := c.run("meta", fx.KV1+"legacy/ldap"); r.code == 0 || !strings.Contains(r.stderr, "KV v1") {
		t.Errorf("kv1: %+v", r)
	}
	if r := c.run("meta", fx.KV2+"no/such/secret"); r.code == 0 {
		t.Errorf("missing secret: %+v", r)
	}

	// Searching metadata: m: only matches metadata, plain terms match it too.
	for _, q := range []string{"m:team-payments", "m:owner=team", "quarterly"} {
		r := c.ok("find", q)
		for _, l := range lines(r.stdout) {
			if !strings.HasPrefix(l, path+"\t") {
				t.Errorf("find %q: unexpected row %q", q, l)
			}
		}
		if len(lines(r.stdout)) != 4 { // one row per key
			t.Errorf("find %q:\n%s", q, r.stdout)
		}
	}
	if r := c.run("find", "m:postgres"); r.code != 1 {
		t.Errorf("m: matched a path: %q", r.stdout)
	}
	var row struct{ Metadata map[string]string }
	if err := json.Unmarshal([]byte(lines(c.ok("find", "--json", "m:team-payments", "k:password").stdout)[0]), &row); err != nil ||
		row.Metadata["rotation"] != "quarterly" {
		t.Errorf("find --json metadata: %+v %v", row, err)
	}

	// index_metadata off: nothing to match.
	c.env["VAULTR_INDEX_METADATA"] = "0"
	if r := c.run("find", "-r", "m:team-payments"); r.code != 1 {
		t.Errorf("metadata indexed with VAULTR_INDEX_METADATA=0: %q", r.stdout)
	}
}

func TestTUIMetadata(t *testing.T) {
	t.Parallel()
	c := newCLI(t, rootChild(t, time.Hour))
	tm := startTUI(t, c, "m:team-payments", "k:password")
	tm.waitFor(0, "owner=team-payments")
	m := tm.mark()
	tm.send(keyEnter)
	tm.waitFor(m, "••••••••")
	m = tm.mark()
	tm.send("m")
	tm.waitFor(m, "720h0m0s")
	tm.waitFor(m, "team-payments")
	m = tm.mark()
	tm.send("\t")
	tm.waitFor(m, "▸ metadata")
	tm.send(keyEsc)
	tm.send(keyCtrlC)
	tm.send(keyCtrlC)
	tm.waitExit()

	// show_metadata opens the pane straight away.
	c.env["VAULTR_SHOW_METADATA"] = "1"
	tm = startTUI(t, c, "m:team-payments", "k:password")
	tm.waitFor(0, "owner=team-payments")
	m = tm.mark()
	tm.send(keyEnter)
	tm.waitFor(m, "rotation")
	tm.send(keyEsc)
	tm.send(keyCtrlC)
	tm.send(keyCtrlC)
	tm.waitExit()
}
