package jsondoc

import (
	"strings"
	"testing"
)

func TestCanonicalize(t *testing.T) {
	t.Parallel()

	got, err := Canonicalize([]byte("{\n  \"b\": 9007199254740993,\n  \"a\": [\"<x>\", 1.50]\n}\n"))
	if err != nil {
		t.Fatalf("Canonicalize() error = %v", err)
	}
	if want := `{"a":["<x>",1.50],"b":9007199254740993}`; string(got) != want {
		t.Fatalf("Canonicalize() = %s, want %s", got, want)
	}

	for name, input := range map[string]string{
		"invalid UTF-8":      "{\"a\":\"\xff\"}",
		"duplicate key":      `{"a":1,"a":2}`,
		"nested duplicate":   `{"a":{"b":1,"b":2}}`,
		"trailing data":      `{"a":1} {}`,
		"truncated document": `{"a":`,
	} {
		if _, err := Canonicalize([]byte(input)); err == nil {
			t.Errorf("%s: Canonicalize() accepted %q", name, input)
		}
	}
}

func TestSchemaValidate(t *testing.T) {
	t.Parallel()

	schema, err := CompileSchema("test.json", []byte(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type": "object", "required": ["a"], "additionalProperties": false,
		"properties": {"a": {"type": "integer"}}}`))
	if err != nil {
		t.Fatalf("CompileSchema() error = %v", err)
	}
	if err := schema.Validate([]byte(`{"a":1}`)); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	for _, document := range []string{`{}`, `{"a":"x"}`, `{"a":1,"b":2}`} {
		if err := schema.Validate([]byte(document)); err == nil {
			t.Errorf("Validate(%s) accepted an invalid document", document)
		}
	}
	if _, err := CompileSchema("bad.json", []byte(`{"type": 7}`)); err == nil ||
		!strings.Contains(err.Error(), "bad.json") {
		t.Fatalf("CompileSchema() error = %v, want one naming bad.json", err)
	}
}
