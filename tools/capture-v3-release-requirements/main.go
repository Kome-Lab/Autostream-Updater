// This offline command reads only an explicit private metadata projection root
// and a bounded descriptor on stdin. It never opens a production store.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Kome-Lab/Autostream-Updater/internal/releasecapture"
	"github.com/Kome-Lab/Autostream-Updater/internal/releasequalification"
)

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, in io.Reader, out, diagnostic io.Writer) int {
	flags := flag.NewFlagSet("capture-v3-release-requirements", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("metadata-root", "", "explicit private metadata projection root; no default")
	maxInput := flags.Int("max-input-bytes", 0, "required positive descriptor byte budget")
	maxFrame := flags.Int("max-frame-bytes", 0, "required positive metadata-frame byte budget")
	maxDepth := flags.Int("max-depth", 0, "required positive JSON depth budget")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *root == "" ||
		*maxInput <= 0 || *maxInput > 2*1024*1024 || *maxFrame <= 0 || *maxFrame > 256*1024 ||
		*maxDepth <= 0 || *maxDepth > 64 {
		fmt.Fprintln(diagnostic, "capture_explicit_inputs_required")
		return 2
	}
	data, err := io.ReadAll(io.LimitReader(in, int64(*maxInput)+1))
	if err != nil {
		fmt.Fprintln(diagnostic, "capture_descriptor_unavailable")
		return 2
	}
	descriptor, err := releasequalification.Decode(data, *maxInput, *maxDepth)
	if err != nil {
		fmt.Fprintln(diagnostic, "capture_descriptor_invalid")
		return 2
	}
	port, err := releasecapture.OpenProjectionRoot(*root)
	if err != nil {
		fmt.Fprintln(diagnostic, "capture_projection_root_unavailable")
		return 2
	}
	result, runErr := releasecapture.Produce(context.Background(), descriptor, port, *maxFrame, *maxDepth)
	closeErr := port.Close()
	if runErr != nil || closeErr != nil {
		fmt.Fprintln(diagnostic, "capture_projection_unavailable")
		return 2
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		fmt.Fprintln(diagnostic, "capture_output_unavailable")
		return 2
	}
	return 0
}
