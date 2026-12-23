package evidence

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const product = "1111111111111111111111111111111111111111"
const tree = "2222222222222222222222222222222222222222"
const parent = "3333333333333333333333333333333333333333"
const published = "4444444444444444444444444444444444444444"
const eventCommit = "5555555555555555555555555555555555555555"
const publishedTree = "6666666666666666666666666666666666666666"

func fixture(t *testing.T, lane, id string, job uint64, n int) (Source, []Expected, Input) {
	t.Helper()
	var names []Expected
	var lines strings.Builder
	pkg := "example/" + lane
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("TestExpected%d", i)
		names = append(names, Expected{lane, pkg, "TestExpected", name})
		for _, a := range []string{"run", "pass"} {
			fmt.Fprintf(&lines, "{\"Action\":%q,\"Package\":%q,\"Test\":%q}\n", a, pkg, name)
		}
	}
	fmt.Fprintf(&lines, "{\"Action\":\"pass\",\"Package\":%q}\n", pkg)
	s := Source{ID: id, Lane: lane, Repository: "Example/Repo", Run: job, Job: job, Attempt: 1, Event: "push", PublishedCommit: product, PublishedParent: parent, PublishedTree: tree, EventCommit: product, EventTree: tree, CheckoutCommit: product, CheckoutTree: tree, ArtifactID: job, Member: "evidence.json", JobStatus: "success"}
	return pack(t, s, []byte(lines.String()), names)
}
func pack(t *testing.T, s Source, data []byte, n []Expected) (Source, []Expected, Input) {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, err := w.Create(s.Member)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	s.ZIPBytes = b.Len()
	s.ZIPHash = sha(b.Bytes())
	s.JSONBytes = len(data)
	s.JSONHash = sha(data)
	return s, n, Input{s.ID, b.Bytes()}
}
func plan(s ...Source) Plan {
	return Plan{Feature: "MD014", Writer: "R03", Gate: "synthetic", Repository: "Example/Repo", ProductCommit: product, ProductTree: tree, Sources: s}
}
func require(t *testing.T, r Result, status string, pass int) {
	t.Helper()
	if r.Status != status || r.Passed != pass || r.ProductionQualified || r.ReleaseQualified || r.AuthorizesMutation {
		t.Fatalf("result: %s passed=%d issues=%v", r.Status, r.Passed, r.Issues)
	}
}
func TestWS605Join49AndRepeat(t *testing.T) {
	a, an, ai := fixture(t, "life", "a", 1, 26)
	b, bn, bi := fixture(t, "archive", "b", 2, 23)
	b.Event = "pull_request"
	b.PublishedCommit = published
	b.PublishedParent = product
	b.PublishedTree = publishedTree
	b.EventCommit = eventCommit
	b.EventTree = publishedTree
	b.EventBase = parent
	b.EventHead = published
	names := append(an, bn...)
	p := plan(a, b)
	origA := append([]byte(nil), ai.ZIP...)
	origB := append([]byte(nil), bi.ZIP...)
	first := Join(p, names, []Input{ai, bi})
	require(t, first, "SYNTHETIC_EVIDENCE_PASS", 49)
	second := Join(plan(b, a), names, []Input{bi, ai})
	if !reflect.DeepEqual(first, second) || !bytes.Equal(ai.ZIP, origA) || !bytes.Equal(bi.ZIP, origB) {
		t.Fatal("non-deterministic or input mutation")
	}
}
func TestWS605Dedup(t *testing.T) {
	a, n, ai := fixture(t, "life", "a", 1, 26)
	b, _, bi := fixture(t, "life", "b", 2, 26)
	b.Event = "pull_request"
	b.EventCommit = eventCommit
	b.EventBase = parent
	b.EventHead = product
	b.CheckoutCommit = eventCommit
	c, cn, ci := fixture(t, "archive", "c", 3, 23)
	r := Join(plan(a, b, c), append(n, cn...), []Input{ai, ai, bi, ci})
	require(t, r, "SYNTHETIC_EVIDENCE_PASS", 49)
	if len(r.Sources) != 3 {
		t.Fatal("source dedup")
	}
	ai.ZIP = append(ai.ZIP, 1)
	require(t, Join(plan(a), n, []Input{ai, {ID: ai.ID, ZIP: []byte("different")}}), "CONTRADICTION", 0)
}
func TestWS605Provenance(t *testing.T) {
	s, n, i := fixture(t, "archive", "a", 1, 1)
	for _, c := range []struct {
		name string
		edit func(*Source)
	}{
		{"wrong-tree", func(s *Source) { s.CheckoutTree = publishedTree }},
		{"wrong-checkout", func(s *Source) { s.CheckoutCommit = published }},
		{"wrong-repository", func(s *Source) { s.Repository = "Wrong/Repo" }},
		{"wrong-event", func(s *Source) { s.EventTree = publishedTree }},
		{"wrong-publish-parent", func(s *Source) { s.PublishedCommit = published; s.EventCommit = published }},
		{"wrong-digest", func(s *Source) { s.ZIPHash = strings.Repeat("0", 64) }},
		{"wrong-member-digest", func(s *Source) { s.JSONHash = strings.Repeat("0", 64) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			copy := s
			c.edit(&copy)
			require(t, Join(plan(copy), n, []Input{i}), "CONTRADICTION", 0)
		})
	}
	require(t, Join(plan(s), n, nil), "UNKNOWN", 0)
}
func TestWS605EventControls(t *testing.T) {
	s, n, i := fixture(t, "archive", "a", 1, 1)
	data, err := readZIP(s, i.ZIP)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, status string
		edit         func(string) string
	}{
		{"missing", "UNKNOWN", func(v string) string { return strings.ReplaceAll(v, "\"TestExpected0\"", "\"Renamed\"") }},
		{"duplicate", "CONTRADICTION", func(v string) string { return v + strings.Split(v, "\n")[0] + "\n" }},
		{"skip", "CONTRADICTION", func(v string) string { return strings.Replace(v, "\"run\"", "\"skip\"", 1) }},
		{"fail", "CONTRADICTION", func(v string) string { return strings.Replace(v, "\"run\"", "\"fail\"", 1) }},
		{"duplicate-key", "CONTRADICTION", func(v string) string {
			return strings.Replace(v, "\"Action\":\"run\"", "\"Action\":\"skip\",\"Action\":\"run\"", 1)
		}},
		{"missing-package", "UNKNOWN", func(v string) string { return strings.Join(strings.Split(v, "\n")[:2], "\n") + "\n" }},
		{"unexpected-root", "CONTRADICTION", func(v string) string { return strings.Replace(v, "TestExpected0", "TestExpectedExtra", 1) }},
		{"package-early", "CONTRADICTION", func(v string) string {
			lines := strings.Split(v, "\n")
			return lines[2] + "\n" + lines[0] + "\n" + lines[1] + "\n"
		}},
		{"unexpected-child", "CONTRADICTION", func(v string) string {
			return v + "{\"Action\":\"run\",\"Package\":\"example/archive\",\"Test\":\"TestExpected0/extra\"}\n"
		}},
		{"pass-before-run", "CONTRADICTION", func(v string) string { return strings.Replace(v, "\"run\"", "\"pass\"", 1) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			ss, nn, ii := pack(t, s, []byte(c.edit(string(data))), n)
			require(t, Join(plan(ss), nn, []Input{ii}), c.status, 0)
		})
	}
}
func TestWS605StrictPlanInventory(t *testing.T) {
	if _, err := ParseInventory([]byte("archive|example/archive|Test|TestA\narchive|example/archive|Test|TestA\n")); err == nil {
		t.Fatal("duplicate expected")
	}
	if _, err := ParsePlan([]byte("{\"feature\":\"a\",\"feature\":\"b\"}")); err == nil {
		t.Fatal("duplicate plan")
	}
	s, n, _ := fixture(t, "archive", "a", 1, 1)
	raw, err := json.Marshal(plan(s))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePlan(raw)
	if err != nil || !reflect.DeepEqual(p, plan(s)) {
		t.Fatal("plan roundtrip")
	}
	require(t, Join(p, append(n, n...), nil), "CONTRADICTION", 0)
}
