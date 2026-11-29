// Package adapter contains the tool handlers the gateway is willing to call.
//
// A tool name maps to one adapter. An adapter declares the operations it
// supports, validates a call before anything is dispatched, and runs it.
// A tool with no registered adapter is unsupported, which the gateway reports
// as 501 rather than as a fake success.
package adapter

import (
	"context"
	"errors"
	"sort"
	"time"
)

// Call is one authorized tool invocation. Arguments is nil when the adapter
// does not use arguments. Otherwise it holds the arguments whose hash matched
// the stored decision.
type Call struct {
	ToolName  string
	Operation string
	Resource  string
	Arguments map[string]any
}

// Adapter runs one tool. Validate must not have side effects. Run may, and
// is called at most once per authorized execution.
type Adapter interface {
	Name() string
	Supports(operation string) bool
	UsesArguments() bool
	// Timeout is the adapter deadline. Zero means the gateway default.
	Timeout() time.Duration
	Validate(call Call) error
	Run(ctx context.Context, call Call) (map[string]any, error)
}

// InvalidError means the call was rejected before any side effect. Its
// message is safe to return to the agent.
type InvalidError struct {
	Message string
}

func (e *InvalidError) Error() string { return e.Message }

func invalid(message string) error { return &InvalidError{Message: message} }

// IsInvalid reports whether err is a validation rejection.
func IsInvalid(err error) bool {
	var target *InvalidError
	return errors.As(err, &target)
}

// Registry maps tool names to adapters.
type Registry struct {
	byName map[string]Adapter
}

// NewRegistry registers adapters by name. A duplicate name is an error.
func NewRegistry(adapters ...Adapter) (*Registry, error) {
	registry := &Registry{byName: map[string]Adapter{}}
	for _, item := range adapters {
		if item == nil {
			continue
		}
		name := item.Name()
		if name == "" {
			return nil, errors.New("adapter name is required")
		}
		if _, exists := registry.byName[name]; exists {
			return nil, errors.New("adapter " + name + " is registered twice")
		}
		registry.byName[name] = item
	}
	return registry, nil
}

// Default returns a registry with only sample.echo.
func Default() *Registry {
	registry, _ := NewRegistry(Sample{})
	return registry
}

// Lookup returns the adapter for a tool name.
func (r *Registry) Lookup(toolName string) (Adapter, bool) {
	if r == nil {
		return nil, false
	}
	item, ok := r.byName[toolName]
	return item, ok
}

// Names lists registered tool names in order.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	names := make([]string, 0, len(r.byName))
	for name := range r.byName {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
