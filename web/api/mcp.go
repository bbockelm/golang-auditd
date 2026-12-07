package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const mcpInstructions = "Read-only questions about an HTCondor pool's audit trail, which htcondor-auditd " +
	"collects from the daemons' audit journals: failed authentication, sessions, credentials, peers, identities, " +
	"who acted for whom, the pool's daemon versions and how much of it is audited. Every result has a basis " +
	"saying whether it came from raw records or summaries and how current it is; say which when you report " +
	"numbers. Windowed tools take since and until as RFC 3339 times or durations back from now (24h, 7d)."

// NewMCPServer returns an MCP server with one read-only tool per endpoint.
func NewMCPServer(r *Runner, version string) (*mcp.Server, error) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "htcondor-auditd", Title: "HTCondor audit trail", Version: version},
		&mcp.ServerOptions{Instructions: mcpInstructions})
	for i := range Endpoints {
		e := &Endpoints[i]
		out, err := ResultSchema(e.Result)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name, err)
		}
		srv.AddTool(&mcp.Tool{
			Name:         e.Tool,
			Title:        e.Title,
			Description:  e.Description,
			InputSchema:  InputSchema(e),
			OutputSchema: out,
			Annotations:  &mcp.ToolAnnotations{Title: e.Title, ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(false)},
		}, toolHandler(r, e))
	}
	return srv, nil
}

// InputSchema is a tool's arguments: the endpoint's parameters as an object.
func InputSchema(e *Endpoint) *jsonschema.Schema {
	s := &jsonschema.Schema{Type: "object", Properties: map[string]*jsonschema.Schema{}}
	for _, p := range e.Params {
		ps := paramSchema(p)
		if p.Kind == KindTime {
			ps.Description += " Example: 2026-12-01T00:00:00Z or 24h."
		}
		s.Properties[p.Name] = ps
		if p.Required {
			s.Required = append(s.Required, p.Name)
		}
	}
	return s
}

func toolHandler(r *Runner, e *Endpoint) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, err := toolArgs(req.Params.Arguments)
		if err != nil {
			return toolError(err), nil
		}
		res, err := r.Run(ctx, e, args, "mcp")
		if err != nil {
			return toolError(err), nil
		}
		text, err := json.Marshal(res)
		if err != nil {
			return nil, err
		}
		var structured any
		if err := json.Unmarshal(text, &structured); err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(text)}},
			StructuredContent: structured}, nil
	}
}

func toolError(err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}
}

// toolArgs converts a tool call's JSON arguments to parameter values, as a query string carries
// them.
func toolArgs(raw json.RawMessage) (map[string][]string, error) {
	args := map[string][]string{}
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return args, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, paramErr("the arguments are not a JSON object: %v", err)
	}
	for k, v := range m {
		switch t := v.(type) {
		case nil:
		case string:
			args[k] = []string{t}
		case json.Number:
			args[k] = []string{t.String()}
		case bool:
			args[k] = []string{strconv.FormatBool(t)}
		case []any:
			vals := []string{}
			for _, x := range t {
				s, ok := x.(string)
				if !ok {
					return nil, paramErr("argument %q must be a list of strings", k)
				}
				vals = append(vals, s)
			}
			args[k] = vals
		default:
			return nil, paramErr("argument %q has an unusable type", k)
		}
	}
	return args, nil
}
