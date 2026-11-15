package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestIUWS6CheckerNoAuthority(t *testing.T) {
	var out, diagnostic bytes.Buffer
	if run([]string{"--describe"}, strings.NewReader(""), &out, &diagnostic) != 0 {
		t.Fatal("descriptor contract handshake failed")
	}
	var wire map[string]any
	if json.Unmarshal(out.Bytes(), &wire) != nil || wire["profile"] != "IU-WS6-01/RELEASE-RETURN/1" || wire["contracts_commit"] != "d32ea3514b1c1010391caae0348b0ff9e751f447" || wire["authorizes_mutation"] != false || wire["production_qualified"] != false {
		t.Fatal("handshake issued authority or drifted")
	}
	for _, args := range [][]string{{}, {"--max-input-bytes", "100"}, {"--max-input-bytes", "0", "--max-depth", "32"}, {"--max-input-bytes", "100", "--max-depth", "32", "apply"}, {"--unknown"}} {
		out.Reset()
		diagnostic.Reset()
		if run(args, strings.NewReader(`{"raw_payload":"synthetic-only"}`), &out, &diagnostic) != 2 || strings.Contains(diagnostic.String(), "synthetic-only") {
			t.Fatal("missing budget/raw input/actuating arguments were accepted or echoed")
		}
	}
}
