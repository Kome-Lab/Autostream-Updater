// Package evidence joins independently selected CI evidence. It is an offline
// release-assessment helper, not a wire contract or release authority.
package evidence

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

const MaxZIP = 8 << 20
const MaxJSON = 16 << 20
const MaxSources = 32
const MaxNames = 4096

type Expected struct {
	Lane    string
	Package string
	Prefix  string
	Name    string
}

// Source is an externally reviewed provenance claim. A digest verifies bytes,
// not the truth of the claim. This tool never obtains or authenticates it.
type Source struct {
	ID              string `json:"id"`
	Lane            string `json:"lane"`
	Repository      string `json:"repository"`
	Run             uint64 `json:"run"`
	Job             uint64 `json:"job"`
	Attempt         uint64 `json:"attempt"`
	Event           string `json:"event"`
	PublishedCommit string `json:"published_commit"`
	PublishedParent string `json:"published_parent"`
	PublishedTree   string `json:"published_tree"`
	EventCommit     string `json:"event_commit"`
	EventTree       string `json:"event_tree"`
	EventBase       string `json:"event_base,omitempty"`
	EventHead       string `json:"event_head,omitempty"`
	CheckoutCommit  string `json:"checkout_commit"`
	CheckoutTree    string `json:"checkout_tree"`
	ArtifactID      uint64 `json:"artifact_id"`
	ZIPBytes        int    `json:"zip_bytes"`
	ZIPHash         string `json:"zip_sha256"`
	Member          string `json:"member"`
	JSONBytes       int    `json:"json_bytes"`
	JSONHash        string `json:"json_sha256"`
	JobStatus       string `json:"job_status"`
}
type Plan struct {
	Feature       string   `json:"feature"`
	Writer        string   `json:"writer"`
	Gate          string   `json:"gate"`
	Repository    string   `json:"repository"`
	ProductCommit string   `json:"product_commit"`
	ProductTree   string   `json:"product_tree"`
	Sources       []Source `json:"sources"`
}
type Input struct {
	ID  string
	ZIP []byte
}
type SourceResult struct {
	Source Source `json:"provenance"`
	Status string `json:"status"`
	Passed int    `json:"passed"`
}
type NameResult struct {
	Expected
	Status  string
	Sources []string
}
type Result struct {
	Feature             string
	Writer              string
	Gate                string
	ProductCommit       string
	ProductTree         string
	PlanSHA256          string
	InventorySHA256     string
	Status              string
	Passed              int
	Required            int
	Sources             []SourceResult
	Names               []NameResult
	Issues              []string
	ProductionQualified bool
	ReleaseQualified    bool
	AuthorizesMutation  bool
}

var token = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)
var commit = regexp.MustCompile(`^[0-9a-f]{40}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func valid(s string) bool { return token.MatchString(s) && !strings.Contains(s, "..") }
func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func ParseInventory(b []byte) ([]Expected, error) {
	if len(b) > MaxJSON {
		return nil, fmt.Errorf("inventory_size")
	}
	var out []Expected
	seen := map[Expected]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) != 4 {
			return nil, fmt.Errorf("inventory_record")
		}
		e := Expected{f[0], f[1], f[2], f[3]}
		if !valid(e.Lane) || !valid(e.Package) || !valid(e.Name) || !valid(e.Prefix) || !strings.HasPrefix(e.Name, e.Prefix) || seen[e] || len(out) >= MaxNames {
			return nil, fmt.Errorf("inventory_identity")
		}
		seen[e] = true
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("inventory_empty")
	}
	return out, nil
}

// rejectDuplicateKeys checks all JSON objects before typed decoding. Duplicate
// fields and trailing values cannot be interpreted as a verified event.
func rejectDuplicateKeys(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 32 {
			return fmt.Errorf("json_depth")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				s, ok := k.(string)
				s = strings.ToLower(s)
				if !ok || seen[s] {
					return fmt.Errorf("json_duplicate_key")
				}
				seen[s] = true
				if err = walk(depth + 1); err != nil {
					return err
				}
			}
			t, err = d.Token()
			if err != nil || t != json.Delim('}') {
				return fmt.Errorf("json_object")
			}
		case json.Delim('['):
			for d.More() {
				if err = walk(depth + 1); err != nil {
					return err
				}
			}
			t, err = d.Token()
			if err != nil || t != json.Delim(']') {
				return fmt.Errorf("json_array")
			}
		}
		return nil
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("json_trailing")
	}
	return nil
}
func ParsePlan(b []byte) (Plan, error) {
	var p Plan
	if len(b) > MaxJSON || rejectDuplicateKeys(b) != nil {
		return p, fmt.Errorf("plan_json_invalid")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return Plan{}, fmt.Errorf("plan_schema_invalid")
	}
	return p, nil
}
func provenanceOK(p Plan, s Source) bool {
	if !valid(s.ID) || !valid(s.Lane) || s.Repository != p.Repository || s.Run == 0 || s.Job == 0 || s.Attempt == 0 || s.ArtifactID == 0 || s.JobStatus != "success" {
		return false
	}
	for _, v := range []string{s.PublishedCommit, s.PublishedParent, s.PublishedTree, s.EventCommit, s.EventTree, s.CheckoutCommit, s.CheckoutTree} {
		if !commit.MatchString(v) {
			return false
		}
	}
	if s.CheckoutTree != p.ProductTree {
		return false
	}
	// Exact original product commit, or the verified event checkout of the
	// same tree for a PR merge. Public workflow-only child is never used as
	// a substitute for the product checkout.
	if s.CheckoutCommit != p.ProductCommit && !(s.Event == "pull_request" && s.CheckoutCommit == s.EventCommit && s.EventTree == p.ProductTree) {
		return false
	}
	if s.PublishedCommit == p.ProductCommit {
		if s.PublishedTree != p.ProductTree {
			return false
		}
	} else if s.PublishedParent != p.ProductCommit {
		return false
	}
	switch s.Event {
	case "push":
		if s.EventCommit != s.PublishedCommit || s.EventTree != s.PublishedTree || s.EventBase != "" || s.EventHead != "" {
			return false
		}
	case "pull_request":
		if !commit.MatchString(s.EventBase) || s.EventHead != s.PublishedCommit || s.EventTree != s.PublishedTree {
			return false
		}
	default:
		return false
	}
	return s.ZIPBytes > 0 && s.ZIPBytes <= MaxZIP && s.JSONBytes > 0 && s.JSONBytes <= MaxJSON && digest.MatchString(s.ZIPHash) && digest.MatchString(s.JSONHash) && valid(s.Member) && !strings.ContainsAny(s.Member, "/\\")
}
func readZIP(s Source, b []byte) ([]byte, error) {
	if len(b) != s.ZIPBytes || sha(b) != s.ZIPHash {
		return nil, fmt.Errorf("zip_digest")
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) != 1 {
		return nil, fmt.Errorf("zip_layout")
	}
	f := z.File[0]
	if f.Name != s.Member || !f.Mode().IsRegular() || f.UncompressedSize64 != uint64(s.JSONBytes) {
		return nil, fmt.Errorf("zip_member")
	}
	r, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("zip_open")
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, int64(s.JSONBytes)+1))
	if err != nil || len(data) != s.JSONBytes || sha(data) != s.JSONHash {
		return nil, fmt.Errorf("json_digest")
	}
	return data, nil
}

type event struct {
	Action  string
	Package string
	Test    string
}
type occurrence struct{ run, pass int }

func examine(data []byte, want []Expected) (map[Expected]bool, string) {
	ids := map[[2]string]Expected{}
	pkgs := map[string]int{}
	prefixes := map[string][]string{}
	counts := map[Expected]occurrence{}
	for _, e := range want {
		ids[[2]string{e.Package, e.Name}] = e
		pkgs[e.Package] = 0
		prefixes[e.Package] = append(prefixes[e.Package], e.Prefix)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), MaxJSON)
	for sc.Scan() {
		line := sc.Bytes()
		var ev event
		if rejectDuplicateKeys(line) != nil || json.Unmarshal(line, &ev) != nil || ev.Action == "" {
			return nil, "event_invalid"
		}
		switch ev.Action {
		case "fail", "skip", "build-fail":
			return nil, "event_fail_or_skip"
		case "start", "run", "pause", "cont", "pass", "bench", "output", "build-output":
		default:
			return nil, "event_action_unknown"
		}
		if ev.Test != "" && (ev.Action == "run" || ev.Action == "pass") && pkgs[ev.Package] > 0 {
			return nil, "named_after_package_terminal"
		}
		if ev.Test == "" && ev.Action == "pass" {
			if _, ok := pkgs[ev.Package]; ok {
				pkgs[ev.Package]++
			}
		}
		k := [2]string{ev.Package, ev.Test}
		e, ok := ids[k]
		if !ok {
			if ev.Action == "run" || ev.Action == "pass" {
				for _, prefix := range prefixes[ev.Package] {
					if strings.HasPrefix(ev.Test, prefix) {
						return nil, "unexpected_named_event"
					}
				}
			}
			continue
		}
		v := counts[e]
		switch ev.Action {
		case "run":
			v.run++
		case "pass":
			if v.run != 1 {
				return nil, "event_order"
			}
			v.pass++
		}
		if v.run > 1 || v.pass > 1 {
			return nil, "duplicate_named_event"
		}
		counts[e] = v
	}
	if sc.Err() != nil {
		return nil, "event_read"
	}
	for _, n := range pkgs {
		if n > 1 {
			return nil, "package_pass_duplicate"
		}
		if n == 0 {
			return nil, "named_missing"
		}
	}
	pass := map[Expected]bool{}
	for _, e := range want {
		v := counts[e]
		if v.run == 1 && v.pass == 1 {
			pass[e] = true
		}
	}
	if len(pass) != len(want) {
		return pass, "named_missing"
	}
	return pass, ""
}

// Join does not mutate inputs. It requires already reviewed provenance and
// independently maintained expected names; it does not certify their authority.
func Join(p Plan, expected []Expected, inputs []Input) Result {
	r := Result{Feature: p.Feature, Writer: p.Writer, Gate: p.Gate, ProductCommit: p.ProductCommit, ProductTree: p.ProductTree, Status: "UNKNOWN", Required: len(expected), Sources: []SourceResult{}, Names: []NameResult{}, Issues: []string{}}
	reject := func(code string) { r.Status = "CONTRADICTION"; r.Issues = append(r.Issues, code) }
	if !valid(p.Feature) || !valid(p.Writer) || !valid(p.Gate) || !valid(p.Repository) || !commit.MatchString(p.ProductCommit) || !commit.MatchString(p.ProductTree) || len(expected) == 0 || len(expected) > MaxNames || len(p.Sources) == 0 || len(p.Sources) > MaxSources || len(inputs) > 2*MaxSources {
		reject("plan_invalid")
		return r
	}
	names := append([]Expected(nil), expected...)
	sort.Slice(names, func(i, j int) bool { return fmt.Sprint(names[i]) < fmt.Sprint(names[j]) })
	lanes := map[string][]Expected{}
	seen := map[Expected]bool{}
	nameIDs := map[[2]string]bool{}
	for _, e := range names {
		key := [2]string{e.Package, e.Name}
		if seen[e] || nameIDs[key] || !valid(e.Lane) || !valid(e.Package) || !valid(e.Name) || !valid(e.Prefix) || !strings.HasPrefix(e.Name, e.Prefix) {
			reject("inventory_invalid")
			return r
		}
		seen[e] = true
		nameIDs[key] = true
		lanes[e.Lane] = append(lanes[e.Lane], e)
	}
	sources := append([]Source(nil), p.Sources...)
	sort.Slice(sources, func(i, j int) bool { return sources[i].ID < sources[j].ID })
	known := map[string]bool{}
	artifactIDs := map[uint64]bool{}
	jobIDs := map[[3]uint64]bool{}
	for _, s := range sources {
		job := [3]uint64{s.Run, s.Job, s.Attempt}
		if known[s.ID] || artifactIDs[s.ArtifactID] || jobIDs[job] || len(lanes[s.Lane]) == 0 || !provenanceOK(p, s) {
			reject("source_provenance_invalid")
			return r
		}
		known[s.ID] = true
		artifactIDs[s.ArtifactID] = true
		jobIDs[job] = true
	}
	in := map[string][]byte{}
	for _, v := range inputs {
		if !known[v.ID] || len(v.ZIP) > MaxZIP {
			reject("input_identity_invalid")
			return r
		}
		if old, ok := in[v.ID]; ok && !bytes.Equal(old, v.ZIP) {
			reject("input_duplicate_conflict")
			return r
		}
		in[v.ID] = v.ZIP
	}
	all := map[Expected][]string{}
	missing := false
	for _, s := range sources {
		sr := SourceResult{Source: s, Status: "UNKNOWN"}
		raw, ok := in[s.ID]
		if !ok {
			missing = true
			r.Issues = append(r.Issues, s.ID+":artifact_missing")
			r.Sources = append(r.Sources, sr)
			continue
		}
		data, err := readZIP(s, raw)
		if err != nil {
			sr.Status = "CONTRADICTION"
			reject(s.ID + ":" + err.Error())
			r.Sources = append(r.Sources, sr)
			continue
		}
		pass, issue := examine(data, lanes[s.Lane])
		sr.Passed = len(pass)
		if issue == "named_missing" {
			missing = true
			r.Issues = append(r.Issues, s.ID+":"+issue)
		} else if issue != "" {
			sr.Status = "CONTRADICTION"
			reject(s.ID + ":" + issue)
		} else {
			sr.Status = "PASS"
		}
		// Only a complete, non-conflicting source contributes positive evidence.
		if sr.Status == "PASS" {
			for e := range pass {
				all[e] = append(all[e], s.ID)
			}
		}
		r.Sources = append(r.Sources, sr)
	}
	for _, e := range names {
		n := NameResult{Expected: e, Status: "UNKNOWN", Sources: []string{}}
		if len(all[e]) > 0 {
			n.Status = "PASS"
			n.Sources = all[e]
			r.Passed++
		}
		r.Names = append(r.Names, n)
	}
	if r.Status != "CONTRADICTION" && !missing && r.Passed == r.Required {
		r.Status = "SYNTHETIC_EVIDENCE_PASS"
	}
	return r
}
