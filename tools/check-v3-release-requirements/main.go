// This offline checker reads only stdin and writes non-authority JSON. It does
// not compose the executor, agent, Provider, credentials or a storage adapter.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Kome-Lab/Autostream-Updater/internal/releasequalification"
)

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, in io.Reader, out, diagnostic io.Writer) int {
	flags := flag.NewFlagSet("check-v3-release-requirements", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	describe := flags.Bool("describe", false, "print the exact non-authority evaluator contract")
	capture := flags.Bool("capture-metadata", false, "evaluate submitted preservation metadata; no live capture")
	maxBytes := flags.Int("max-input-bytes", 0, "required explicit positive input budget")
	maxDepth := flags.Int("max-depth", 0, "required explicit positive JSON depth budget")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		fmt.Fprintln(diagnostic, "checker_arguments_invalid")
		return 2
	}
	if *describe {
		if *capture || *maxBytes != 0 || *maxDepth != 0 {
			fmt.Fprintln(diagnostic, "checker_arguments_invalid")
			return 2
		}
		if json.NewEncoder(out).Encode(map[string]any{"profile": releasequalification.Profile, "contracts_commit": releasequalification.ContractsCommit, "authorizes_mutation": false, "reusable_for_commit": false, "production_qualified": false}) != nil {
			return 2
		}
		return 0
	}
	if *maxBytes <= 0 || *maxBytes > 16*1024*1024 || *maxDepth <= 0 || *maxDepth > 256 {
		fmt.Fprintln(diagnostic, "checker_explicit_budget_required")
		return 2
	}
	data, err := io.ReadAll(io.LimitReader(in, int64(*maxBytes)+1))
	if err != nil {
		fmt.Fprintln(diagnostic, "checker_input_unavailable")
		return 2
	}
	if *capture {
		result, err := releasequalification.GenerateCapture(context.Background(), data, *maxBytes, *maxDepth)
		if err != nil || json.NewEncoder(out).Encode(result) != nil {
			fmt.Fprintln(diagnostic, "checker_capture_unavailable")
			return 2
		}
		return 0
	}
	descriptor, err := releasequalification.Decode(data, *maxBytes, *maxDepth)
	if err != nil {
		fmt.Fprintln(diagnostic, "checker_descriptor_invalid")
		return 2
	}
	if json.NewEncoder(out).Encode(releasequalification.Evaluate(descriptor)) != nil {
		fmt.Fprintln(diagnostic, "checker_output_unavailable")
		return 2
	}
	return 0
}
