package proxy

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var dnsHostname = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]+$`)

// 验证是否为合法的 *.hath.network 域名
func ValidHathHost(authority string) bool {
	host, port, hasPort := strings.Cut(authority, ":")
	if hasPort {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	return len(host) <= 253 && strings.HasSuffix(strings.ToLower(host), ".hath.network") && dnsHostname.MatchString(host)
}

// 验证路径
func ValidArchivePath(decodedPath string) bool {
	if !strings.HasPrefix(decodedPath, "/archive/") || len(decodedPath) <= len("/archive/") {
		return false
	}
	if strings.ContainsRune(decodedPath, '\\') || strings.ContainsRune(decodedPath, '\x00') {
		return false
	}
	for _, seg := range strings.Split(decodedPath, "/") {
		if seg == ".." || seg == "." {
			return false
		}
	}
	return true
}

func NewUpstreamClient() *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}
	return WrapClient(&http.Client{
		Transport: transport,
	})
}

func WrapClient(client *http.Client) *http.Client {
	checkRedirect := func(req *http.Request, via []*http.Request) error {
		if !validRedirectURL(req.URL) {
			return errors.New("forbidden upstream redirect")
		}
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			return errors.New("forbidden H@H redirect method")
		}
		req.Header.Del("Cookie")
		req.Header.Del("Authorization")
		if client.CheckRedirect != nil {
			return client.CheckRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &http.Client{
		Transport:     client.Transport,
		Timeout:       client.Timeout,
		CheckRedirect: checkRedirect,
	}
}

func validRedirectURL(u *url.URL) bool {
	return u != nil &&
		u.Scheme == "https" &&
		u.User == nil &&
		ValidHathHost(u.Host) &&
		ValidArchivePath(u.Path)
}
