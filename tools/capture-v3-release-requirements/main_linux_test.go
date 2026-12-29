//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	lifecycle "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
	"github.com/Kome-Lab/Autostream-Updater/internal/releasecapture"
	"github.com/Kome-Lab/Autostream-Updater/internal/releasequalification"
)

func TestWS602CaptureCLIActualProjection(t *testing.T) {
	raw, err := os.ReadFile("../../internal/releasequalification/testdata/conformance.json")
	if err != nil {
		t.Fatal("fixed test fixture unavailable")
	}
	var fixture struct {
		Base json.RawMessage `json:"base"`
	}
	if json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("fixed test fixture invalid")
	}
	d, err := releasequalification.Decode(fixture.Base, 2*1024*1024, 64)
	if err != nil {
		t.Fatal("fixed descriptor invalid")
	}
	makeFrame := func(role releasecapture.Role, tuple releasequalification.Tuple, record lifecycle.Record, vector lifecycle.RevisionVector) releasecapture.Frame {
		entry := vector[0]
		frame := record.Membership.SourceFrames[0]
		return releasecapture.Frame{Profile: releasecapture.Profile, Role: role, Tuple: tuple,
			Membership: record, Vector: vector, OwnerRef: entry.Key.OwnerID, Incarnation: entry.Incarnation,
			FrameRef: frame.FrameRef, SourceRevision: frame.SourceRevision}
	}
	h := makeFrame(releasecapture.Historical, d.CapturedOriginalTuple, d.CaptureMembership, d.CaptureVector)
	h.OriginalRef, h.CaptureRef = d.OriginalRef, d.CaptureRef
	c := makeFrame(releasecapture.Current, d.ObservedTuple, d.CurrentMembership, d.CurrentVector)
	c.CandidateRevision = d.CandidateRevision
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal("synthetic root mode setup failed")
	}
	for name, frame := range map[string]releasecapture.Frame{"historical-capture.json": h, "current-observation.json": c} {
		data, err := json.Marshal(frame)
		path := filepath.Join(root, name)
		if err != nil || os.WriteFile(path, data, 0600) != nil || os.Chmod(path, 0600) != nil {
			t.Fatal("synthetic projection setup failed")
		}
	}
	d.ObservedTuple, d.CapturedOriginalTuple = releasequalification.Tuple{}, releasequalification.Tuple{}
	d.CurrentMembership, d.CurrentVector = lifecycle.Record{}, nil
	desc, err := json.Marshal(d)
	if err != nil {
		t.Fatal("synthetic descriptor encode failed")
	}
	args := []string{"--metadata-root", root, "--max-input-bytes", "2097152", "--max-frame-bytes", "262144", "--max-depth", "64"}
	var output, diagnostic bytes.Buffer
	if run(args, bytes.NewReader(desc), &output, &diagnostic) != 0 || diagnostic.Len() != 0 {
		t.Fatal("read-only CLI failed")
	}
	var value map[string]any
	if json.Unmarshal(output.Bytes(), &value) != nil || value["status"] != "StructurallyCoherent" ||
		value["historical"] != "OBSERVED_METADATA" || value["current"] != "OBSERVED_METADATA" {
		t.Fatal("CLI did not use actual metadata projections")
	}
	for _, field := range []string{"authorizes_mutation", "reusable_for_commit", "production_qualified", "common_restore_freshness_proven"} {
		if value[field] != false {
			t.Fatal("CLI promoted metadata")
		}
	}
	if os.Remove(filepath.Join(root, "current-observation.json")) != nil {
		t.Fatal("synthetic absence setup failed")
	}
	output.Reset()
	if run(args, bytes.NewReader(desc), &output, &diagnostic) != 0 {
		t.Fatal("partial metadata result unavailable")
	}
	value = nil
	if json.Unmarshal(output.Bytes(), &value) != nil || value["status"] != "NeedsEvidence" ||
		value["current"] != "NOT_OBSERVED" || value["requirements"] != nil {
		t.Fatal("CLI manufactured current observation")
	}
}

func TestWS602CaptureCLIExplicitInputs(t *testing.T) {
	var output, diagnostic bytes.Buffer
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal("synthetic root mode setup failed")
	}
	for _, args := range [][]string{
		nil,
		{"--metadata-root", root, "--max-input-bytes", "0", "--max-frame-bytes", "1", "--max-depth", "1"},
		{"--metadata-root", root, "--max-input-bytes", "1024", "--max-frame-bytes", "1024", "--max-depth", "64"},
	} {
		output.Reset()
		diagnostic.Reset()
		if run(args, strings.NewReader(`{"raw_payload":"fixture-only-unknown-value"}`), &output, &diagnostic) != 2 ||
			output.Len() != 0 || strings.Contains(diagnostic.String(), "fixture-only-unknown-value") ||
			strings.Contains(diagnostic.String(), root) {
			t.Fatal("invalid inputs exposed raw data or silently supplied defaults")
		}
	}
}
