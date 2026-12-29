package releasecapture

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Projection input is closed, bounded and duplicate-free, including case
// aliases. No decoder error or raw input is reported to a caller.
func decodeFrame(data []byte, maxDepth int) (*Frame, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("projection_encoding_invalid")
	}
	scan := json.NewDecoder(bytes.NewReader(data))
	if err := scanValue(scan, 0, maxDepth); err != nil {
		return nil, errors.New("projection_json_invalid")
	}
	if _, err := scan.Token(); err != io.EOF {
		return nil, errors.New("projection_trailing_value")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var frame *Frame
	if err := decoder.Decode(&frame); err != nil || frame == nil {
		return nil, errors.New("projection_schema_invalid")
	}
	return frame, nil
}

func scanValue(d *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return errors.New("depth")
	}
	token, err := d.Token()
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
		for d.More() {
			token, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok || seen[strings.ToLower(key)] {
				return errors.New("duplicate")
			}
			seen[strings.ToLower(key)] = true
			if err := scanValue(d, depth+1, maxDepth); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("object")
		}
	case '[':
		for d.More() {
			if err := scanValue(d, depth+1, maxDepth); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("array")
		}
	default:
		return errors.New("delimiter")
	}
	return nil
}
