package oidc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
	"unicode/utf8"
)

var errNotObject = errors.New("oidc: not a JSON object of valid UTF-8 without a repeated member")

// object is a decoded JSON object whose members stay raw until read.
type object map[string]json.RawMessage

// parseObject decodes body as one JSON object: valid UTF-8, no repeated
// top-level member, nothing after the closing brace. The error is fixed.
func parseObject(body []byte) (object, error) {
	if !utf8.Valid(body) {
		return nil, errNotObject
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errNotObject
	}
	obj := object{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errNotObject
		}
		name, ok := tok.(string)
		if !ok {
			return nil, errNotObject
		}
		if _, dup := obj[name]; dup {
			return nil, errNotObject
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, errNotObject
		}
		obj[name] = raw
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errNotObject
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errNotObject
	}
	return obj, nil
}

// isNull reports whether a raw member is the JSON null.
func isNull(raw json.RawMessage) bool { return string(bytes.TrimSpace(raw)) == "null" }

// str reads a string member. present is false for an absent member and for a
// null; ok is false when the member is present and no string.
func (o object) str(name string) (value string, present, ok bool) {
	raw, there := o[name]
	if !there || isNull(raw) {
		return "", false, true
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, false
	}
	return value, true, true
}

// strs reads a member that is an array of strings, or one string.
func (o object) strs(name string, single bool) (values []string, present, ok bool) {
	raw, there := o[name]
	if !there || isNull(raw) {
		return nil, false, true
	}
	var list []*string
	if err := json.Unmarshal(raw, &list); err == nil {
		values = make([]string, 0, len(list))
		for _, v := range list {
			if v == nil {
				return nil, true, false
			}
			values = append(values, *v)
		}
		return values, true, true
	}
	if single {
		var one string
		if err := json.Unmarshal(raw, &one); err == nil {
			return []string{one}, true, true
		}
	}
	return nil, true, false
}

// boolean reads a member that is the JSON true or false and nothing else.
func (o object) boolean(name string) (value, present, ok bool) {
	raw, there := o[name]
	if !there || isNull(raw) {
		return false, false, true
	}
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, true, true
	case "false":
		return false, true, true
	}
	return false, true, false
}

// number reads a NumericDate member (a JSON number of seconds, fractions
// allowed).
func (o object) number(name string) (t time.Time, present, ok bool) {
	raw, there := o[name]
	if !there || isNull(raw) {
		return time.Time{}, false, true
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) ||
		f < 0 || f > 1e12 {
		return time.Time{}, true, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), true, true
}
