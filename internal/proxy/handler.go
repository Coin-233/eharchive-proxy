package proxy

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"eharchive-proxy/internal/config"
	"eharchive-proxy/internal/sign"
)

var (
	archiveHrefRegex = regexp.MustCompile(`(?i)href="(/archive/[^"]+)"`)
	forwardHeaders   = []string{
		"Range",
		"If-Range",
		"If-Match",
		"If-None-Match",
		"If-Modified-Since",
		"If-Unmodified-Since",
		"User-Agent",
		"Accept",
		"Accept-Language",
		"Referer",
	}
)

type Handler struct {
	client *http.Client
	config config.Config
	now    func() time.Time
}

func NewHandler(cfg config.Config) *Handler {
	return NewHandlerWithClient(cfg, NewUpstreamClient())
}

func NewHandlerWithClient(cfg config.Config, client *http.Client) *Handler {
	return &Handler{
		client: WrapClient(client),
		config: cfg,
		now:    time.Now,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("ok"))
		}
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/hath/") {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	host, decodedRest, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/hath/"), "/")
	if !ok {
		http.Error(w, "Invalid archive URL", http.StatusBadRequest)
		return
	}
	_, escapedRest, escapedOK := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/hath/"), "/")
	if !escapedOK {
		http.Error(w, "Invalid archive URL", http.StatusBadRequest)
		return
	}
	decodedPath := "/" + decodedRest
	escapedPath := "/" + escapedRest

	if !ValidHathHost(host) || !ValidArchivePath(decodedPath) {
		http.Error(w, "Invalid archive URL", http.StatusBadRequest)
		return
	}

	query := r.URL.Query()
	signValue := query.Get("sign")
	canonical := sign.CanonicalTarget(host, decodedPath, query)
	if _, err := sign.Verify(h.config.ArchiveProxyToken, signValue, canonical, h.now()); err != nil {
		http.Error(w, "Forbidden: invalid or expired signature", http.StatusForbidden)
		return
	}

	upstreamQuery := make(url.Values, len(query))
	for k, v := range query {
		if k == "sign" {
			continue
		}
		upstreamQuery[k] = v
	}

	normalizedHost := strings.ToLower(host)
	targetURL := "https://" + normalizedHost + escapedPath
	if encoded := upstreamQuery.Encode(); encoded != "" {
		targetURL += "?" + encoded
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, nil)
	if err != nil {
		http.Error(w, "Failed to create upstream request", http.StatusInternalServerError)
		return
	}

	for _, name := range forwardHeaders {
		for _, v := range r.Header.Values(name) {
			req.Header.Add(name, v)
		}
	}
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := h.client.Do(req)
	if err != nil {
		http.Error(w, fmt.Sprintf("Upstream request failed: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	contentType := resp.Header.Get("Content-Type")
	isHTML := strings.Contains(strings.ToLower(contentType), "text/html")

	copyResponseHeaders(w.Header(), resp.Header, isHTML)

	if isHTML && r.Method != http.MethodHead {
		bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if err != nil {
			http.Error(w, "Failed to read upstream response", http.StatusBadGateway)
			return
		}
		rewritten := h.rewriteArchiveLinks(string(bodyBytes), normalizedHost)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write([]byte(rewritten))
		return
	}

	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, resp.Body)
	}
}

func (h *Handler) rewriteArchiveLinks(content, host string) string {
	ttl := time.Duration(h.config.SignTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	exp := h.now().Add(ttl)
	return archiveHrefRegex.ReplaceAllStringFunc(content, func(match string) string {
		sub := archiveHrefRegex.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		rawHref := html.UnescapeString(sub[1])
		u, err := url.Parse(rawHref)
		if err != nil || !ValidArchivePath(u.Path) {
			return match
		}
		q := u.Query()
		q.Del("sign")
		canonical := sign.CanonicalTarget(host, u.Path, q)
		sig, err := sign.Generate(h.config.ArchiveProxyToken, canonical, exp)
		if err != nil {
			return match
		}
		signedHref := "/hath/" + host + u.EscapedPath()
		if encoded := q.Encode(); encoded != "" {
			signedHref += "?" + encoded + "&sign=" + sig
		} else {
			signedHref += "?sign=" + sig
		}
		return `href="` + html.EscapeString(signedHref) + `"`
	})
}

func copyResponseHeaders(dst, src http.Header, stripContentLength bool) {
	for k, values := range src {
		switch strings.ToLower(k) {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
			"te", "trailers", "transfer-encoding", "upgrade", "set-cookie":
			continue
		case "content-length":
			if stripContentLength {
				continue
			}
		}
		for _, v := range values {
			dst.Add(k, v)
		}
	}
}
