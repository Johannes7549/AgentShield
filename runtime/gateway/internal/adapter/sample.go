package adapter

import (
	"context"
	"time"
)

const SampleEcho = "sample.echo"

type SampleResult struct {
	Adapter   string `json:"adapter"`
	Label     string `json:"label"`
	Operation string `json:"operation"`
	Resource  string `json:"resource"`
}

func Echo(operation string, resource string) (SampleResult, bool) {
	if operation != SampleEcho {
		return SampleResult{}, false
	}
	return SampleResult{
		Adapter:   SampleEcho,
		Label:     "sample adapter with no external side effect",
		Operation: operation,
		Resource:  resource,
	}, true
}

// Sample is sample.echo. It has no external side effect and ignores arguments.
type Sample struct{}

func (Sample) Name() string                   { return SampleEcho }
func (Sample) Supports(operation string) bool { return operation == SampleEcho }
func (Sample) UsesArguments() bool            { return false }
func (Sample) Timeout() time.Duration         { return 0 }
func (Sample) Validate(Call) error            { return nil }

func (Sample) Run(ctx context.Context, call Call) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	echo, ok := Echo(call.Operation, call.Resource)
	if !ok {
		return nil, invalid("sample adapter rejected the operation")
	}
	return map[string]any{
		"adapter":   echo.Adapter,
		"label":     echo.Label,
		"operation": echo.Operation,
		"resource":  echo.Resource,
	}, nil
}
