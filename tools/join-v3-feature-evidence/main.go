// Offline evidence join. The plan and inventory must be independently reviewed;
// this command does not authenticate provenance or authorize a release.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/Kome-Lab/Autostream-Updater/internal/releasequalification/evidence"
	"io"
	"os"
	"strings"
)

type inputs []string

func (i *inputs) String() string { return "" }
func (i *inputs) Set(v string) error {
	if len(*i) >= 2*evidence.MaxSources {
		return fmt.Errorf("input_limit")
	}
	*i = append(*i, v)
	return nil
}
func read(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("input_unavailable")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > int64(max) {
		return nil, fmt.Errorf("input_invalid")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || len(b) > max {
		return nil, fmt.Errorf("input_invalid")
	}
	return b, nil
}
func run(args []string, out, diag io.Writer) int {
	f := flag.NewFlagSet("join-v3-feature-evidence", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	plan := f.String("plan", "", "reviewed provenance JSON")
	inventory := f.String("inventory", "", "independent expected inventory")
	var artifacts inputs
	f.Var(&artifacts, "artifact", "id=zip path (repeatable)")
	invalid := func() int { fmt.Fprintln(diag, "evidence_input_invalid"); return 2 }
	if f.Parse(args) != nil || f.NArg() != 0 || *plan == "" || *inventory == "" {
		return invalid()
	}
	pRaw, err := read(*plan, evidence.MaxJSON)
	if err != nil {
		return invalid()
	}
	p, err := evidence.ParsePlan(pRaw)
	if err != nil {
		return invalid()
	}
	iRaw, err := read(*inventory, evidence.MaxJSON)
	if err != nil {
		return invalid()
	}
	exp, err := evidence.ParseInventory(iRaw)
	if err != nil {
		return invalid()
	}
	var in []evidence.Input
	for _, a := range artifacts {
		parts := strings.SplitN(a, "=", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return invalid()
		}
		b, err := read(parts[1], evidence.MaxZIP)
		if err != nil {
			return invalid()
		}
		in = append(in, evidence.Input{ID: parts[0], ZIP: b})
	}
	r := evidence.Join(p, exp, in)
	ph, ih := sha256.Sum256(pRaw), sha256.Sum256(iRaw)
	r.PlanSHA256 = hex.EncodeToString(ph[:])
	r.InventorySHA256 = hex.EncodeToString(ih[:])
	if json.NewEncoder(out).Encode(r) != nil {
		return 2
	}
	if r.Status == "SYNTHETIC_EVIDENCE_PASS" {
		return 0
	}
	return 1
}
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
