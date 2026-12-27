// Package jsondoc canonicalizes JSON documents and validates them against JSON
// Schema 2020-12. Both the platform contract tooling and the runtime
// configuration loader use it, so CI and the deployed binary accept exactly the
// same documents.
package jsondoc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Canonicalize converts one JSON document to canonical UTF-8 JSON: object keys
// sorted, no insignificant whitespace, numbers preserved exactly, and no HTML
// escaping. Invalid UTF-8, duplicate keys, and trailing data are rejected.
func Canonicalize(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("document is not valid UTF-8")
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, err
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("parsing JSON: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the JSON document")
	}

	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	// encoding/json writes map keys in sorted order.
	if err := encoder.Encode(document); err != nil {
		return nil, fmt.Errorf("encoding JSON: %w", err)
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// Schema is a compiled JSON Schema.
type Schema struct {
	schema *jsonschema.Schema
}

// CompileSchema compiles a JSON Schema document. name identifies the schema
// in error messages.
func CompileSchema(name string, raw []byte) (*Schema, error) {
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("parsing schema %s: %w", name, err)
	}
	compiler := jsonschema.NewCompiler()
	location := "file:///" + name
	if err := compiler.AddResource(location, document); err != nil {
		return nil, fmt.Errorf("loading schema %s: %w", name, err)
	}
	schema, err := compiler.Compile(location)
	if err != nil {
		return nil, fmt.Errorf("compiling schema %s: %w", name, err)
	}
	return &Schema{schema: schema}, nil
}

// Validate checks one JSON document against the schema.
func (s *Schema) Validate(document []byte) error {
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(document))
	if err != nil {
		return fmt.Errorf("parsing document: %w", err)
	}
	return s.schema.Validate(instance)
}

func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return walkValue(decoder, "$")
}

func walkValue(decoder *json.Decoder, path string) error {
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("parsing JSON: %w", err)
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return fmt.Errorf("parsing JSON: %w", err)
			}
			key := keyToken.(string)
			if seen[key] {
				return fmt.Errorf("duplicate key %s.%s", path, key)
			}
			seen[key] = true
			if err := walkValue(decoder, path+"."+key); err != nil {
				return err
			}
		}
	case '[':
		for index := 0; decoder.More(); index++ {
			if err := walkValue(decoder, fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	}
	_, err = decoder.Token() // closing delimiter
	return err
}
