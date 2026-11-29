package adapter

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// HTTPRequest is the tool name of the outbound HTTP adapter.
const HTTPRequest = "http.request"

const (
	defaultHTTPTimeout       = 5 * time.Second
	maximumHTTPTimeout       = 30 * time.Second
	defaultHTTPResponseBytes = 256 << 10
	maximumHTTPResponseBytes = 4 << 20
	maximumRequestBodyBytes  = 256 << 10
	gatewayUserAgent         = "AgentShield-Gateway/0.1"
)

var httpMethods = map[string]string{
	"http.get":    http.MethodGet,
	"http.head":   http.MethodHead,
	"http.post":   http.MethodPost,
	"http.put":    http.MethodPut,
	"http.patch":  http.MethodPatch,
	"http.delete": http.MethodDelete,
}

// Headers an agent may set. Credentials are injected by the gateway from
// host configuration and are never accepted from the agent.
var agentHeaders = map[string]bool{
	"Accept":          true,
	"Accept-Language": true,
	"If-Match":        true,
	"If-None-Match":   true,
}

// Response headers returned to the agent. Others, including Set-Cookie,
// are dropped.
var returnedHeaders = []string{"Content-Type", "Content-Length", "Etag", "Last-Modified", "Location", "Retry-After"}

// HTTPConfig is the "http" section of the gateway tools file.
type HTTPConfig struct {
	AllowInsecureHTTP    bool       `json:"allow_insecure_http"`
	AllowPrivateNetworks bool       `json:"allow_private_networks"`
	MaxResponseBytes     int64      `json:"max_response_bytes"`
	Timeout              string     `json:"timeout"`
	Hosts                []HTTPHost `json:"hosts"`
}

// HTTPHost allows one host. Host is a lowercase hostname, optionally with a
// port. Headers are injected into every request to that host.
type HTTPHost struct {
	Host    string               `json:"host"`
	Headers map[string]SecretRef `json:"headers"`
}

// SecretRef names an environment variable that holds a header value, so
// the tools file itself contains no secret.
type SecretRef struct {
	Env string `json:"env"`
}

// ToolsFile is the document named by GATEWAY_TOOLS_CONFIG.
type ToolsFile struct {
	HTTP *HTTPConfig `json:"http"`
}

// ParseToolsFile decodes the tools file and rejects unknown fields.
func ParseToolsFile(raw []byte) (ToolsFile, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var file ToolsFile
	if err := dec.Decode(&file); err != nil || dec.More() {
		return ToolsFile{}, errors.New("tools config is invalid")
	}
	return file, nil
}

// HTTP is the http.request adapter.
type HTTP struct {
	client       *http.Client
	insecure     bool
	maxBytes     int64
	timeout      time.Duration
	hosts        map[string]http.Header
	allowPrivate bool
}

// NewHTTP builds the adapter. getenv resolves header secrets. Production
// refuses plain HTTP and private networks.
func NewHTTP(config HTTPConfig, getenv func(string) string, production bool) (*HTTP, error) {
	if production && (config.AllowInsecureHTTP || config.AllowPrivateNetworks) {
		return nil, errors.New("http tool: allow_insecure_http and allow_private_networks are refused in production")
	}
	if len(config.Hosts) == 0 {
		return nil, errors.New("http tool: at least one host is required")
	}
	timeout := defaultHTTPTimeout
	if config.Timeout != "" {
		parsed, err := time.ParseDuration(config.Timeout)
		if err != nil || parsed <= 0 || parsed > maximumHTTPTimeout {
			return nil, fmt.Errorf("http tool: timeout must be between 1ms and %s", maximumHTTPTimeout)
		}
		timeout = parsed
	}
	maxBytes := int64(defaultHTTPResponseBytes)
	if config.MaxResponseBytes != 0 {
		if config.MaxResponseBytes < 0 || config.MaxResponseBytes > maximumHTTPResponseBytes {
			return nil, fmt.Errorf("http tool: max_response_bytes must be between 1 and %d", maximumHTTPResponseBytes)
		}
		maxBytes = config.MaxResponseBytes
	}
	hosts := map[string]http.Header{}
	for _, entry := range config.Hosts {
		host, err := normalizeHost(entry.Host)
		if err != nil {
			return nil, fmt.Errorf("http tool: host %q: %w", entry.Host, err)
		}
		if _, exists := hosts[host]; exists {
			return nil, fmt.Errorf("http tool: host %q is listed twice", host)
		}
		headers := http.Header{}
		for name, ref := range entry.Headers {
			canonical := http.CanonicalHeaderKey(name)
			if canonical == "Host" || canonical == "Content-Length" || canonical == "Transfer-Encoding" || canonical == "Connection" {
				return nil, fmt.Errorf("http tool: header %q cannot be injected", name)
			}
			if ref.Env == "" {
				return nil, fmt.Errorf("http tool: header %q needs an env name", name)
			}
			value := getenv(ref.Env)
			if value == "" {
				return nil, fmt.Errorf("http tool: environment variable %s is empty", ref.Env)
			}
			if strings.ContainsAny(value, "\r\n") {
				return nil, fmt.Errorf("http tool: environment variable %s is not a valid header value", ref.Env)
			}
			headers.Set(canonical, value)
		}
		hosts[host] = headers
	}
	adapter := &HTTP{
		insecure:     config.AllowInsecureHTTP,
		maxBytes:     maxBytes,
		timeout:      timeout,
		hosts:        hosts,
		allowPrivate: config.AllowPrivateNetworks,
	}
	adapter.client = &http.Client{
		Transport: adapter.transport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return adapter, nil
}

func (h *HTTP) transport() *http.Transport {
	dialer := &net.Dialer{
		Timeout: h.timeout,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			if h.allowPrivate {
				return nil
			}
			return checkDialAddress(address)
		},
	}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   h.timeout,
		ResponseHeaderTimeout: h.timeout,
		DisableCompression:    false,
	}
}

func (h *HTTP) Name() string { return HTTPRequest }

func (h *HTTP) Supports(operation string) bool {
	_, ok := httpMethods[operation]
	return ok
}

func (h *HTTP) UsesArguments() bool { return true }

func (h *HTTP) Timeout() time.Duration { return h.timeout }

type httpArguments struct {
	Query   url.Values
	Headers http.Header
	Body    []byte
	HasBody bool
}

func (h *HTTP) Validate(call Call) error {
	_, _, err := h.prepare(call)
	return err
}

func (h *HTTP) prepare(call Call) (*url.URL, httpArguments, error) {
	method, ok := httpMethods[call.Operation]
	if !ok {
		return nil, httpArguments{}, invalid("operation is not an http method")
	}
	target, err := h.parseResource(call.Resource)
	if err != nil {
		return nil, httpArguments{}, err
	}
	args, err := parseHTTPArguments(call.Arguments)
	if err != nil {
		return nil, httpArguments{}, err
	}
	if args.HasBody && (method == http.MethodGet || method == http.MethodHead || method == http.MethodDelete) {
		return nil, httpArguments{}, invalid("body is only accepted for post, put, and patch")
	}
	return target, args, nil
}

// parseResource accepts only a canonical URL without query, fragment, or
// userinfo, on an allowed host. Policy resource rules compare exactly, so a
// second spelling of the same URL must not exist.
func (h *HTTP) parseResource(resource string) (*url.URL, error) {
	target, err := url.Parse(resource)
	if err != nil {
		return nil, invalid("resource must be an absolute URL")
	}
	switch target.Scheme {
	case "https":
	case "http":
		if !h.insecure {
			return nil, invalid("resource must use https")
		}
	default:
		return nil, invalid("resource must use https")
	}
	if target.User != nil || target.Opaque != "" || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || strings.ContainsAny(resource, "?#") {
		return nil, invalid("resource must not contain userinfo, a query, or a fragment. Put query parameters in arguments.query")
	}
	host, err := normalizeHost(target.Host)
	if err != nil || host != target.Host {
		return nil, invalid("resource host must be lowercase and canonical")
	}
	if _, ok := h.hosts[host]; !ok {
		return nil, invalid("resource host is not allowed by the gateway")
	}
	if target.Path == "" || !strings.HasPrefix(target.Path, "/") {
		return nil, invalid("resource must include a path, at least /")
	}
	for _, segment := range strings.Split(target.Path, "/") {
		if segment == "." || segment == ".." {
			return nil, invalid("resource path must not contain dot segments")
		}
	}
	canonical := target.Scheme + "://" + host + target.EscapedPath()
	if canonical != resource {
		return nil, invalid("resource must be in canonical form: " + canonical)
	}
	return target, nil
}

func parseHTTPArguments(arguments map[string]any) (httpArguments, error) {
	args := httpArguments{Query: url.Values{}, Headers: http.Header{}}
	for key, value := range arguments {
		switch key {
		case "query":
			object, ok := value.(map[string]any)
			if !ok {
				return httpArguments{}, invalid("arguments.query must be an object")
			}
			for name, raw := range object {
				switch typed := raw.(type) {
				case string:
					args.Query.Add(name, typed)
				case []any:
					for _, item := range typed {
						text, ok := item.(string)
						if !ok {
							return httpArguments{}, invalid("arguments.query values must be strings")
						}
						args.Query.Add(name, text)
					}
				default:
					return httpArguments{}, invalid("arguments.query values must be strings")
				}
			}
		case "headers":
			object, ok := value.(map[string]any)
			if !ok {
				return httpArguments{}, invalid("arguments.headers must be an object")
			}
			for name, raw := range object {
				canonical := http.CanonicalHeaderKey(name)
				if !agentHeaders[canonical] {
					return httpArguments{}, invalid("header " + canonical + " cannot be set by the agent")
				}
				text, ok := raw.(string)
				if !ok || strings.ContainsAny(text, "\r\n") {
					return httpArguments{}, invalid("header values must be single-line strings")
				}
				args.Headers.Set(canonical, text)
			}
		case "body":
			encoded, err := json.Marshal(value)
			if err != nil {
				return httpArguments{}, invalid("arguments.body is not valid JSON")
			}
			if len(encoded) > maximumRequestBodyBytes {
				return httpArguments{}, invalid("arguments.body is too large")
			}
			args.Body = encoded
			args.HasBody = true
		default:
			return httpArguments{}, invalid("unknown argument " + strconv.Quote(key) + ". Accepted: query, headers, body")
		}
	}
	return args, nil
}

func (h *HTTP) Run(ctx context.Context, call Call) (map[string]any, error) {
	target, args, err := h.prepare(call)
	if err != nil {
		return nil, err
	}
	requestURL := *target
	requestURL.RawQuery = args.Query.Encode()
	var body io.Reader
	if args.HasBody {
		body = bytes.NewReader(args.Body)
	}
	request, err := http.NewRequestWithContext(ctx, httpMethods[call.Operation], requestURL.String(), body)
	if err != nil {
		return nil, invalid("request could not be built")
	}
	for name, values := range args.Headers {
		request.Header[name] = values
	}
	if args.HasBody {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("User-Agent", gatewayUserAgent)
	for name, values := range h.hosts[target.Host] {
		request.Header[name] = values
	}

	response, err := h.client.Do(request)
	if err != nil {
		if errors.Is(err, errBlockedAddress) {
			return nil, invalid("resource host resolves to a blocked network address")
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, errors.New("http request failed")
	}
	defer response.Body.Close()
	payload, truncated, err := readLimited(response.Body, h.maxBytes)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, errors.New("http response could not be read")
	}
	result := map[string]any{
		"status":    response.StatusCode,
		"headers":   pickHeaders(response.Header),
		"truncated": truncated,
	}
	describeBody(result, response.Header.Get("Content-Type"), payload, truncated)
	return result, nil
}

func readLimited(reader io.Reader, limit int64) ([]byte, bool, error) {
	payload, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(payload)) > limit {
		return payload[:limit], true, nil
	}
	return payload, false, nil
}

func pickHeaders(header http.Header) map[string]any {
	out := map[string]any{}
	for _, name := range returnedHeaders {
		if value := header.Get(name); value != "" {
			out[name] = value
		}
	}
	return out
}

func describeBody(result map[string]any, contentType string, payload []byte, truncated bool) {
	if len(payload) == 0 {
		return
	}
	mediaType, _, _ := mime.ParseMediaType(contentType)
	if !truncated && (mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")) {
		var decoded any
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.UseNumber()
		if decoder.Decode(&decoded) == nil && !decoder.More() {
			result["json"] = decoded
			return
		}
	}
	if utf8.Valid(payload) {
		result["text"] = string(payload)
		return
	}
	result["body_base64"] = base64.StdEncoding.EncodeToString(payload)
}

func normalizeHost(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("host is empty")
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host, port = raw, ""
	}
	if host == "" || strings.ContainsAny(host, "/@?#[] ") {
		return "", errors.New("host is invalid")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", errors.New("use a hostname, not an IP address")
	}
	lowered := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, label := range strings.Split(lowered, ".") {
		if label == "" || len(label) > 63 {
			return "", errors.New("host is invalid")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", errors.New("host is invalid")
			}
		}
	}
	if port == "" {
		return lowered, nil
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
		return "", errors.New("port is invalid")
	}
	return lowered + ":" + port, nil
}

var errBlockedAddress = errors.New("blocked network address")

var blockedPrefixes = mustPrefixes(
	"0.0.0.0/8",
	"100.64.0.0/10",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"240.0.0.0/4",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"2001:db8::/32",
	"2002::/16",
	"fc00::/7",
)

func mustPrefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}

// checkDialAddress runs after DNS resolution, on the address the socket is
// about to connect to, so a hostname that resolves to an internal address is
// refused even when it changes between lookups.
func checkDialAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errBlockedAddress
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return errBlockedAddress
	}
	if blockedAddress(ip) {
		return errBlockedAddress
	}
	return nil
}

func blockedAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || !ip.IsGlobalUnicast() {
		return true
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
