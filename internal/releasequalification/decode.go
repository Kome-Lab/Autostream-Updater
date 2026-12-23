package releasequalification

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Decode requires explicit transport budgets and rejects raw/extra fields,
// duplicate keys (also differing only by case), trailing values and deep input.
// It never returns input text in diagnostics.
func Decode(data []byte, maxBytes, maxDepth int) (Descriptor, error) {
	var d Descriptor
	if maxBytes <= 0 || maxDepth <= 0 || len(data) > maxBytes {
		return d, errors.New("descriptor_budget_invalid")
	}
	scan := json.NewDecoder(bytes.NewReader(data))
	if err := scanJSON(scan, 0, maxDepth); err != nil {
		return d, errors.New("descriptor_json_invalid")
	}
	if _, err := scan.Token(); err != io.EOF {
		return d, errors.New("descriptor_trailing_value")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&d); err != nil {
		return Descriptor{}, errors.New("descriptor_schema_invalid")
	}
	return d, nil
}

func scanJSON(decoder *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return errors.New("depth")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok {
				return errors.New("key")
			}
			key = strings.ToLower(key)
			if seen[key] {
				return errors.New("duplicate")
			}
			seen[key] = true
			if err := scanJSON(decoder, depth+1, maxDepth); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("object")
		}
	case '[':
		for decoder.More() {
			if err := scanJSON(decoder, depth+1, maxDepth); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("array")
		}
	default:
		return errors.New("delimiter")
	}
	return nil
}
