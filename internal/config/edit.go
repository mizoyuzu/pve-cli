package config

import (
	"bytes"
	"fmt"
	"os"
	"sort"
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

// UpdateProfileHeaders edits only the selected profile's headers and binding
// in the original YAML document. Unlike Load followed by Save, this retains
// comments and fields unknown to this version of pve-cli.
func UpdateProfileHeaders(path, profileName string, headers Headers, headersServer string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("parse config %s: expected a YAML mapping", path)
	}
	root := document.Content[0]
	profilesNode, ok := yamlMappingValue(root, "profiles")
	if !ok {
		return fmt.Errorf("profile %q not found in config", profileName)
	}
	if profilesNode.Kind == yaml.AliasNode {
		return unsupportedProfileHeaderEditError()
	}
	if profilesNode.Kind != yaml.MappingNode {
		return fmt.Errorf("profile %q not found in config", profileName)
	}
	profileNode, ok := yamlMappingValue(profilesNode, profileName)
	if !ok {
		return fmt.Errorf("profile %q not found in config", profileName)
	}
	if profileNode.Kind == yaml.AliasNode {
		return unsupportedProfileHeaderEditError()
	}
	if profileNode.Kind != yaml.MappingNode {
		return fmt.Errorf("profile %q not found in config", profileName)
	}
	if err := validateProfileHeaderEdit(root, profilesNode, profileNode); err != nil {
		return err
	}

	if err := updateYAMLHeaderMap(profileNode, headers); err != nil {
		return err
	}
	if err := updateYAMLMappingScalar(profileNode, "headers_server", headersServer); err != nil {
		return err
	}

	var encoded bytes.Buffer
	encoder := yaml.NewEncoder(&encoded)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	return writeConfigFile(path, encoded.Bytes())
}

// validateProfileHeaderEdit rejects YAML features that make an in-place edit
// affect other profiles or leave inherited values effective. Materializing
// aliases would discard comment/style details, so ask users to edit those
// configurations directly instead.
func validateProfileHeaderEdit(root, profiles, profile *yaml.Node) error {
	if root.Anchor != "" || profiles.Anchor != "" || profile.Anchor != "" ||
		root.Kind == yaml.AliasNode || profiles.Kind == yaml.AliasNode || profile.Kind == yaml.AliasNode ||
		yamlMappingHasMergeKey(profile) {
		return unsupportedProfileHeaderEditError()
	}
	for i := 0; i+1 < len(profile.Content); i += 2 {
		key := profile.Content[i]
		if key.Kind == yaml.AliasNode && key.Alias != nil && key.Alias.Kind == yaml.ScalarNode &&
			(key.Alias.Value == "headers" || key.Alias.Value == "headers_server") {
			return unsupportedProfileHeaderEditError()
		}
	}

	// Every field the edit writes is checked, including its mapping key:
	// headers (a mapping) and headers_server (a scalar). An anchor or alias on
	// either node, on any child, or a merge key in the header map would make an
	// in-place edit affect another profile or leave inherited values effective.
	selected := map[*yaml.Node]struct{}{profile: {}}
	for _, name := range []string{"headers", "headers_server"} {
		for _, index := range yamlMappingIndices(profile, name) {
			key, value := profile.Content[index], profile.Content[index+1]
			selected[key] = struct{}{}
			collectYAMLNodes(value, selected)
			if yamlSubtreeHasYAMLReferences(key) || yamlSubtreeHasYAMLReferences(value) {
				return unsupportedProfileHeaderEditError()
			}
			if name == "headers" && yamlMappingHasMergeKey(value) {
				return unsupportedProfileHeaderEditError()
			}
		}
	}
	if yamlHasAliasTo(root, selected) {
		return unsupportedProfileHeaderEditError()
	}
	return nil
}

func unsupportedProfileHeaderEditError() error {
	return fmt.Errorf("custom header edits do not support YAML anchors, aliases, or merge keys around the selected profile; edit the config file directly")
}

func yamlMappingHasMergeKey(mapping *yaml.Node) bool {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key := mapping.Content[i]
		if key.Kind == yaml.ScalarNode && key.Value == "<<" {
			return true
		}
	}
	return false
}

func yamlSubtreeHasYAMLReferences(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if node.Anchor != "" || node.Kind == yaml.AliasNode {
		return true
	}
	for _, child := range node.Content {
		if yamlSubtreeHasYAMLReferences(child) {
			return true
		}
	}
	return false
}

func collectYAMLNodes(node *yaml.Node, nodes map[*yaml.Node]struct{}) {
	if node == nil {
		return
	}
	nodes[node] = struct{}{}
	for _, child := range node.Content {
		collectYAMLNodes(child, nodes)
	}
}

func yamlHasAliasTo(node *yaml.Node, targets map[*yaml.Node]struct{}) bool {
	if node == nil {
		return false
	}
	if node.Kind == yaml.AliasNode {
		if _, ok := targets[node.Alias]; ok {
			return true
		}
	}
	for _, child := range node.Content {
		if yamlHasAliasTo(child, targets) {
			return true
		}
	}
	return false
}

func yamlMappingValue(mapping *yaml.Node, name string) (*yaml.Node, bool) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil, false
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key := mapping.Content[i]
		if key.Kind == yaml.ScalarNode && key.Value == name {
			return mapping.Content[i+1], true
		}
	}
	return nil, false
}

func updateYAMLMappingScalar(mapping *yaml.Node, name, value string) error {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return fmt.Errorf("cannot update %q in a non-map profile", name)
	}
	indices := yamlMappingIndices(mapping, name)
	if value == "" {
		deleteYAMLMappingIndices(mapping, indices)
		return nil
	}
	if len(indices) == 0 {
		mapping.Content = append(mapping.Content, yamlStringNode(name), yamlStringNode(value))
		return nil
	}
	valueNode := mapping.Content[indices[0]+1]
	if valueNode.Kind != yaml.ScalarNode {
		valueNode = yamlStringNode(value)
		mapping.Content[indices[0]+1] = valueNode
	} else {
		valueNode.Value = value
		valueNode.Tag = "!!str"
	}
	deleteYAMLMappingIndices(mapping, indices[1:])
	return nil
}

func updateYAMLHeaderMap(profile *yaml.Node, headers Headers) error {
	if profile == nil || profile.Kind != yaml.MappingNode {
		return fmt.Errorf("cannot update headers in a non-map profile")
	}
	indices := yamlMappingIndices(profile, "headers")
	if len(headers) == 0 {
		deleteYAMLMappingIndices(profile, indices)
		return nil
	}

	var existing *yaml.Node
	if len(indices) > 0 {
		existing = profile.Content[indices[0]+1]
		deleteYAMLMappingIndices(profile, indices[1:])
	}
	if existing == nil || existing.Kind != yaml.MappingNode {
		existing = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}

	remaining := make(map[string]string, len(headers))
	for name, value := range headers {
		remaining[name] = value
	}
	content := make([]*yaml.Node, 0, len(headers)*2)
	for i := 0; i+1 < len(existing.Content); i += 2 {
		key, value := existing.Content[i], existing.Content[i+1]
		if key.Kind != yaml.ScalarNode {
			continue
		}
		newValue, keep := remaining[key.Value]
		remainingName := key.Value
		if !keep {
			canonical, err := CanonicalHeaderName(key.Value, "profile headers")
			if err == nil {
				newValue, keep = remaining[canonical]
				remainingName = canonical
			}
		}
		if !keep {
			continue
		}
		if value.Kind != yaml.ScalarNode {
			value = yamlStringNode(newValue)
		} else {
			value.Value = newValue
			value.Tag = "!!str"
		}
		content = append(content, key, value)
		delete(remaining, remainingName)
	}
	existing.Content = content
	names := make([]string, 0, len(remaining))
	for name := range remaining {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		existing.Content = append(existing.Content, yamlStringNode(name), yamlStringNode(remaining[name]))
	}
	if len(indices) == 0 {
		profile.Content = append(profile.Content, yamlStringNode("headers"), existing)
	} else {
		profile.Content[indices[0]+1] = existing
	}
	return nil
}

func yamlMappingIndices(mapping *yaml.Node, name string) []int {
	var indices []int
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key := mapping.Content[i]
		if key.Kind == yaml.ScalarNode && key.Value == name {
			indices = append(indices, i)
		}
	}
	return indices
}

func deleteYAMLMappingIndices(mapping *yaml.Node, indices []int) {
	if len(indices) == 0 {
		return
	}
	remove := make(map[int]struct{}, len(indices))
	for _, index := range indices {
		remove[index] = struct{}{}
	}
	content := make([]*yaml.Node, 0, len(mapping.Content)-len(indices)*2)
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if _, ok := remove[i]; ok {
			continue
		}
		content = append(content, mapping.Content[i], mapping.Content[i+1])
	}
	mapping.Content = content
}

func yamlStringNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func isProfileHeadersPath(keys []string) bool {
	return len(keys) >= 3 && keys[0] == "profiles" && keys[1] != "" && strings.EqualFold(keys[2], "headers")
}

func isProfileHeadersServerPath(keys []string) bool {
	return len(keys) >= 3 && keys[0] == "profiles" && keys[1] != "" && strings.EqualFold(keys[2], "headers_server")
}

func isExactProfileHeadersPath(keys []string) bool {
	return len(keys) == 3 && keys[0] == "profiles" && strings.EqualFold(keys[2], "headers")
}

func isExactProfileHeadersServerPath(keys []string) bool {
	return len(keys) == 3 && keys[0] == "profiles" && strings.EqualFold(keys[2], "headers_server")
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
