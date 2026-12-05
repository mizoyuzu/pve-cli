package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// coerceScalar converts a flag-provided string to a typed value so typed config
// fields (bools like tls.verify, numbers like rate_limit.qps) round-trip
// correctly instead of being written as strings (which breaks typed loading).
func coerceScalar(s string) any {
	switch s {
	case "true":
		return true
	case "false":
		return false
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	return s
}

// GetValue reads a dotted key (e.g. "current_context" or
// "profiles.home.server") from the config file at path.
func GetValue(path, dotted string) (string, error) {
	m, err := loadMap(path)
	if err != nil {
		return "", err
	}
	keys := strings.Split(dotted, ".")
	var cur any = m
	for _, k := range keys {
		var (
			next any
			ok   bool
		)
		switch node := cur.(type) {
		case map[string]any:
			next, ok = node[k]
		case map[any]any:
			next, ok = node[k]
		default:
			return "", fmt.Errorf("key %q not found", dotted)
		}
		if !ok {
			return "", fmt.Errorf("key %q not found", dotted)
		}
		cur = next
	}
	if isAggregateValue(cur) {
		cur = redactAggregateValueAt(cur, keys)
	}
	return fmt.Sprintf("%v", cur), nil
}

// SetValue sets a dotted key to a string value in the config file at path,
// creating intermediate maps as needed, and writes it back. It reports whether
// saved headers were cleared because a profile's effective endpoint changed.
func SetValue(path, dotted, value string) (clearedHeaders bool, err error) {
	keys := strings.Split(dotted, ".")
	if isProfileHeadersPath(keys) || isProfileHeadersServerPath(keys) {
		return false, fmt.Errorf("custom headers must be managed with pc config header set, not config set")
	}
	m, err := loadMap(path)
	if err != nil {
		return false, err
	}
	if isProfileEndpointPath(keys) {
		clearedHeaders = clearHeadersForEndpointChange(m, keys[1], keys[2], value)
	}
	if err := setDottedValue(m, keys, coerceScalar(value)); err != nil {
		return false, err
	}

	b, err := yaml.Marshal(m)
	if err != nil {
		return false, err
	}
	if err := writeConfigFile(path, b); err != nil {
		return false, err
	}
	return clearedHeaders, nil
}

func isProfileHeadersPath(keys []string) bool {
	return len(keys) >= 3 && keys[0] == "profiles" && keys[1] != "" && strings.EqualFold(keys[2], "headers")
}

func isProfileHeadersServerPath(keys []string) bool {
	return len(keys) >= 3 && keys[0] == "profiles" && keys[1] != "" && strings.EqualFold(keys[2], "headers_server")
}

func isExactProfileHeadersPath(keys []string) bool {
	return len(keys) == 3 && keys[0] == "profiles" && keys[1] != "" && strings.EqualFold(keys[2], "headers")
}

func isExactProfileHeadersServerPath(keys []string) bool {
	return len(keys) == 3 && keys[0] == "profiles" && keys[1] != "" && strings.EqualFold(keys[2], "headers_server")
}

func isProfileEndpointPath(keys []string) bool {
	return len(keys) == 3 && keys[0] == "profiles" && keys[1] != "" && (keys[2] == "server" || keys[2] == "provider")
}

func clearHeadersForEndpointChange(m map[string]any, profileName, field, newValue string) bool {
	profiles, ok := lookupStringKey(m, "profiles")
	if !ok {
		return false
	}
	profile, ok := lookupStringKey(profiles, profileName)
	if !ok {
		return false
	}
	oldServerValue, _ := lookupStringKey(profile, "server")
	oldServer, _ := oldServerValue.(string)
	oldProviderValue, _ := lookupStringKey(profile, "provider")
	oldProvider, _ := oldProviderValue.(string)
	newServer, newProvider := oldServer, oldProvider
	if field == "server" {
		newServer = newValue
	} else {
		newProvider = newValue
	}
	if sameServerEndpoint(oldProvider, oldServer, newProvider, newServer) {
		return false
	}
	value, exists := lookupStringKey(profile, "headers")
	deleteStringKey(profile, "headers")
	deleteStringKey(profile, "headers_server")
	return exists && hasConfiguredHeaders(value)
}

func setDottedValue(root map[string]any, keys []string, value any) error {
	var current any = root
	for _, key := range keys[:len(keys)-1] {
		next, ok := lookupStringKey(current, key)
		if !ok || !isMapValue(next) {
			next = map[string]any{}
			if !setStringKey(current, key, next) {
				return fmt.Errorf("cannot set key %q in non-map config value", key)
			}
		}
		current = next
	}
	if !setStringKey(current, keys[len(keys)-1], value) {
		return fmt.Errorf("cannot set key %q in non-map config value", keys[len(keys)-1])
	}
	return nil
}

func isMapValue(value any) bool {
	switch value.(type) {
	case map[string]any, map[any]any:
		return true
	default:
		return false
	}
}

func lookupStringKey(value any, key string) (any, bool) {
	switch node := value.(type) {
	case map[string]any:
		result, ok := node[key]
		return result, ok
	case map[any]any:
		result, ok := node[key]
		return result, ok
	default:
		return nil, false
	}
}

func setStringKey(value any, key string, child any) bool {
	switch node := value.(type) {
	case map[string]any:
		node[key] = child
		return true
	case map[any]any:
		node[key] = child
		return true
	default:
		return false
	}
}

func deleteStringKey(value any, key string) {
	switch node := value.(type) {
	case map[string]any:
		delete(node, key)
	case map[any]any:
		delete(node, key)
	}
}

func hasConfiguredHeaders(value any) bool {
	switch headers := value.(type) {
	case map[string]any:
		return len(headers) > 0
	case map[any]any:
		return len(headers) > 0
	case map[string]string:
		return len(headers) > 0
	case nil:
		return false
	default:
		return true
	}
}

func isAggregateValue(value any) bool {
	switch value.(type) {
	case map[string]any, map[any]any, []any:
		return true
	default:
		return false
	}
}

func redactAggregateValue(value any) any {
	return redactAggregateValueAt(value, nil)
}

func redactAggregateValueAt(value any, path []string) any {
	if isExactProfileHeadersPath(path) {
		return redactHeaderValues(value)
	}
	if isExactProfileHeadersServerPath(path) {
		return sanitizeEndpointValue(value)
	}
	switch aggregate := value.(type) {
	case map[string]any:
		redacted := make(map[string]any, len(aggregate))
		for key, child := range aggregate {
			childPath := appendConfigPath(path, key)
			switch {
			case strings.EqualFold(key, "secret") && hasSecretValue(child):
				redacted[key] = "***redacted***"
			default:
				redacted[key] = redactAggregateValueAt(child, childPath)
			}
		}
		return redacted
	case map[any]any:
		redacted := make(map[any]any, len(aggregate))
		for key, child := range aggregate {
			name, isString := key.(string)
			childPath := appendConfigPath(path, fmt.Sprint(key))
			switch {
			case isString && strings.EqualFold(name, "secret") && hasSecretValue(child):
				redacted[key] = "***redacted***"
			default:
				redacted[key] = redactAggregateValueAt(child, childPath)
			}
		}
		return redacted
	case []any:
		redacted := make([]any, len(aggregate))
		for i, child := range aggregate {
			redacted[i] = redactAggregateValueAt(child, path)
		}
		return redacted
	default:
		return value
	}
}

func appendConfigPath(path []string, key string) []string {
	result := make([]string, len(path)+1)
	copy(result, path)
	result[len(path)] = key
	return result
}

func sanitizeEndpointValue(value any) any {
	if value == nil {
		return nil
	}
	endpoint, ok := value.(string)
	if !ok {
		return "<invalid endpoint>"
	}
	return SanitizeEndpoint(endpoint)
}

func redactHeaderValues(value any) any {
	switch headers := value.(type) {
	case map[string]any:
		redacted := make(map[string]any, len(headers))
		for name, headerValue := range headers {
			if SensitiveHeaderName(name) {
				redacted[name] = "***redacted***"
			} else {
				redacted[name] = redactAggregateValue(headerValue)
			}
		}
		return redacted
	case map[any]any:
		redacted := make(map[any]any, len(headers))
		for key, headerValue := range headers {
			name, isString := key.(string)
			if isString && SensitiveHeaderName(name) {
				redacted[key] = "***redacted***"
			} else {
				redacted[key] = redactAggregateValue(headerValue)
			}
		}
		return redacted
	default:
		return redactAggregateValue(value)
	}
}

func hasSecretValue(value any) bool {
	if value == nil {
		return false
	}
	if text, ok := value.(string); ok {
		return text != ""
	}
	return true
}

// loadMap loads the config file as a generic map (empty if the file is absent).
func loadMap(path string) (map[string]any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{}, nil
		}
		return nil, err
	}
	m := map[string]any{}
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return m, nil
}
