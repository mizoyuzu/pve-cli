package transport

import (
	"fmt"
	"net/url"
	"strings"
)

// apiRequestURL appends an API path to the configured base path while
// preserving escaped characters in that prefix. Request paths keep their
// existing semantics: they are appended as URL.Path text and escaped by net/url.
func apiRequestURL(base *url.URL, requestPath string) (*url.URL, error) {
	u := *base
	escapedBasePath := strings.TrimRight(base.EscapedPath(), "/")
	basePath, err := url.PathUnescape(escapedBasePath)
	if err != nil {
		return nil, fmt.Errorf("transport: invalid escaped base path: %w", err)
	}

	apiPath := "/api2/json" + requestPath
	u.Path = basePath + apiPath
	escapedPath := escapedBasePath + (&url.URL{Path: apiPath}).EscapedPath()
	if escapedPath != (&url.URL{Path: u.Path}).EscapedPath() {
		u.RawPath = escapedPath
	} else {
		u.RawPath = ""
	}
	return &u, nil
}
