package adapter

import (
	"errors"
	"fmt"
	"os"
)

const maximumToolsFileBytes = 1 << 20

// Load builds the registry from the tools file at path. An empty path
// registers sample.echo only. sample.echo is always registered.
func Load(path string, getenv func(string) string, production bool) (*Registry, error) {
	if path == "" {
		return Default(), nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("GATEWAY_TOOLS_CONFIG cannot be read")
	}
	if info.Size() > maximumToolsFileBytes {
		return nil, errors.New("GATEWAY_TOOLS_CONFIG is too large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("GATEWAY_TOOLS_CONFIG cannot be read")
	}
	file, err := ParseToolsFile(raw)
	if err != nil {
		return nil, err
	}
	return Build(file, getenv, production)
}

// Build registers sample.echo and every adapter the tools file enables.
func Build(file ToolsFile, getenv func(string) string, production bool) (*Registry, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	adapters := []Adapter{Sample{}}
	if file.HTTP != nil {
		httpAdapter, err := NewHTTP(*file.HTTP, getenv, production)
		if err != nil {
			return nil, err
		}
		adapters = append(adapters, httpAdapter)
	}
	registry, err := NewRegistry(adapters...)
	if err != nil {
		return nil, fmt.Errorf("tools config: %w", err)
	}
	return registry, nil
}
