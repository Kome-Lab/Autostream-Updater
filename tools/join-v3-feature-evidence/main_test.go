package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWS605CLIInputBoundary(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "plan.json")
	inv := filepath.Join(d, "inventory.txt")
	if err := os.WriteFile(p, []byte(`{"feature":"F","writer":"W","gate":"synthetic","repository":"A/B","product_commit":"1111111111111111111111111111111111111111","product_tree":"2222222222222222222222222222222222222222","sources":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inv, []byte("lane|example/pkg|Test|TestOne\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	if c := run([]string{"-plan", p, "-inventory", inv}, &out, &diag); c != 1 || !strings.Contains(out.String(), "\"Status\":\"CONTRADICTION\"") || !strings.Contains(out.String(), "\"ReleaseQualified\":false") {
		t.Fatalf("exit %d", c)
	}
	first := out.String()
	out.Reset()
	diag.Reset()
	if c := run([]string{"-plan", p, "-inventory", inv}, &out, &diag); c != 1 || out.String() != first {
		t.Fatal("repeat changed")
	}
	out.Reset()
	diag.Reset()
	if c := run([]string{"-plan", p, "-inventory", inv, "-artifact", "a=" + filepath.Join(d, "missing.zip")}, &out, &diag); c != 2 || out.Len() != 0 {
		t.Fatal("missing input accepted")
	}
}
