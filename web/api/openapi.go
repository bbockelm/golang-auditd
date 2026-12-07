package api

import (
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/google/jsonschema-go/jsonschema"
)

// ResultSchema is the JSON schema of an endpoint's result.
func ResultSchema(t reflect.Type) (*jsonschema.Schema, error) {
	return jsonschema.ForType(t, &jsonschema.ForOptions{})
}

// paramSchema is a parameter's JSON schema, as a query parameter or a tool argument carries it.
func paramSchema(p Param) *jsonschema.Schema {
	s := &jsonschema.Schema{Description: p.Description}
	switch p.Kind {
	case KindBool:
		s.Type = "boolean"
	case KindInt:
		s.Type = "integer"
		zero := 0.0
		s.Minimum = &zero
	case KindStrings:
		s.Type = "array"
		s.Items = &jsonschema.Schema{Type: "string"}
	default:
		s.Type = "string"
	}
	for _, v := range p.Enum {
		s.Enum = append(s.Enum, v)
	}
	return s
}

// buildOpenAPI is the OpenAPI 3.1 document of the API.
func buildOpenAPI() ([]byte, error) {
	paths := map[string]any{}
	errResp := map[string]any{
		"description": "An error: {\"error\": \"...\"}.",
		"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
			"type": "object", "properties": map[string]any{"error": map[string]any{"type": "string"}}}}},
	}
	for _, e := range Endpoints {
		rs, err := ResultSchema(e.Result)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name, err)
		}
		var params []any
		for _, p := range e.Params {
			params = append(params, map[string]any{
				"name": p.Name, "in": "query", "required": p.Required, "description": p.Description,
				"schema": paramSchema(p), "explode": p.Kind == KindStrings,
			})
		}
		op := map[string]any{
			"operationId": e.Tool,
			"summary":     e.Title,
			"description": e.Description,
			"responses": map[string]any{
				"200": map[string]any{"description": e.Title,
					"content": map[string]any{"application/json": map[string]any{"schema": rs}}},
				"400": errResp, "401": errResp, "403": errResp, "502": errResp, "503": errResp, "504": errResp,
			},
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		paths[Prefix+e.Name] = map[string]any{"get": op}
	}
	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "htcondor-auditd audit API",
			"version":     "1",
			"description": "Read-only questions about the pool's audit trail. Every result says what it was read from (basis).",
		},
		"paths": paths,
		"components": map[string]any{"securitySchemes": map[string]any{
			"session": map[string]any{"type": "apiKey", "in": "cookie", "name": SessionCookieName,
				"description": "The session cookie a browser receives on signing in at /auth/login."},
		}},
		"security": []any{map[string]any{"session": []string{}}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// SessionCookieName is the browser session's cookie, named here for the OpenAPI document.
const SessionCookieName = "__Host-auditd-session"
