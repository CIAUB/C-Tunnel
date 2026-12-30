package fleetupdate

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"ctunnel/pkg/tgrelay"
)

const (
	// DefaultGitHubReleasesAPI is the pinned official releases endpoint.
	DefaultGitHubReleasesAPI = "https://api.github.com/repos/CIAUB/C-Tunnel/releases"

	maxReleaseJSONBytes = 2 << 20
	maxGitHubRedirects  = 10
)

var (
	semverTagRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

	pinnedGitHubHosts = map[string]bool{
		"github.com":                           true,
		"api.github.com":                       true,
		"objects.githubusercontent.com":        true,
		"release-assets.githubusercontent.com": true,
		"codeload.github.com":                  true,
	}

	// ErrSSRFBlocked indicates a URL or redirect violated the pinned GitHub allowlist.
	ErrSSRFBlocked = errors.New("blocked disallowed URL or redirect")
)

// ValidateReleaseTag permits only "", "latest", or strict semver tags vX.Y.Z.
func ValidateReleaseTag(tag string) (string, error) {
	tag = strings.TrimSpace(tag)
	if tag == "" || tag == "latest" {
		return "latest", nil
	}
	if !semverTagRe.MatchString(tag) {
		return "", fmt.Errorf("invalid release version %q (expected latest or vX.Y.Z)", tag)
	}
	return tag, nil
}

// ValidateGitHubURL verifies that rawURL uses HTTPS without userinfo and targets
// only pinned official GitHub hosts on port 443.
func ValidateGitHubURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%w: invalid URL: %v", ErrSSRFBlocked, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: only https is allowed (got %q)", ErrSSRFBlocked, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: userinfo in URL is not allowed", ErrSSRFBlocked)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port != "" && port != "443" {
		return fmt.Errorf("%w: disallowed port %q", ErrSSRFBlocked, port)
	}
	if !pinnedGitHubHosts[host] {
		return fmt.Errorf("%w: disallowed host %q", ErrSSRFBlocked, host)
	}
	return nil
}

// CheckGitHubRedirect enforces the pinned HTTPS GitHub host allowlist on every redirect.
func CheckGitHubRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxGitHubRedirects {
		return fmt.Errorf("%w: stopped after %d redirects", ErrSSRFBlocked, maxGitHubRedirects)
	}
	return ValidateGitHubURL(req.URL.String())
}

// DownloadedRelease describes a verified-size release archive streamed to disk.
type DownloadedRelease struct {
	Path    string
	Version string
	SHA256  string
	Size    int64
}

// Fetcher downloads official CIAUB/C-Tunnel release bundles strictly over TLS >= 1.2
// with anti-SSRF redirect pinning and optional tgrelay fallback.
type Fetcher struct {
	StoreDir string
	// BaseAPIURL defaults strictly to DefaultGitHubReleasesAPI. Non-default values
	// are rejected unless explicitly allowed by an unexported test flag.
	BaseAPIURL string
	// AllowRelay lets the fetcher retry via tgrelay.IranRoutes on transport error.
	AllowRelay bool
	// HTTPClientTimeout bounds API metadata requests.
	APITimeout time.Duration
	// DownloadTimeout bounds streaming bundle downloads.
	DownloadTimeout time.Duration

	allowCustomTestURL bool
	testClient         *http.Client
}

// NewFetcher returns a Fetcher pinned to the official C-Tunnel GitHub releases API.
func NewFetcher(storeDir string) *Fetcher {
	return &Fetcher{
		StoreDir:        storeDir,
		BaseAPIURL:      DefaultGitHubReleasesAPI,
		AllowRelay:      true,
		APITimeout:      15 * time.Second,
		DownloadTimeout: 5 * time.Minute,
	}
}

func (f *Fetcher) apiBase() (string, error) {
	base := strings.TrimRight(strings.TrimSpace(f.BaseAPIURL), "/")
	if base == "" {
		base = DefaultGitHubReleasesAPI
	}
	if !f.allowCustomTestURL && base != DefaultGitHubReleasesAPI {
		return "", fmt.Errorf("%w: untrusted release API base %q", ErrSSRFBlocked, base)
	}
	return base, nil
}

func (f *Fetcher) validateURL(rawURL string) error {
	if f.allowCustomTestURL {
		return nil
	}
	return ValidateGitHubURL(rawURL)
}

func (f *Fetcher) newClient(timeout time.Duration, route *tgrelay.Route) *http.Client {
	if f.testClient != nil && route == nil {
		return f.testClient
	}
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}
	if route != nil {
		r := *route
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return tgrelay.DialTarget(ctx, r, addr)
		}
	} else {
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		tr.DialContext = dialer.DialContext
	}
	checkRedirect := CheckGitHubRedirect
	if f.allowCustomTestURL {
		checkRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxGitHubRedirects {
				return fmt.Errorf("%w: stopped after %d redirects", ErrSSRFBlocked, maxGitHubRedirects)
			}
			return CheckGitHubRedirect(req, via)
		}
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: checkRedirect,
	}
}

func closeTransport(c *http.Client) {
	if c == nil {
		return
	}
	if tr, ok := c.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

type githubReleaseJSON struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
	} `json:"assets"`
}

type httpStatusError struct {
	what string
	code int
}

func (e *httpStatusError) Error() string { return fmt.Sprintf("%s returned HTTP %d", e.what, e.code) }

func (f *Fetcher) doWithFallback(ctx context.Context, timeout time.Duration, fn func(client *http.Client) error) error {
	direct := f.newClient(timeout, nil)
	if f.testClient == nil {
		defer closeTransport(direct)
	}
	err := fn(direct)
	var hse *httpStatusError
	if err == nil || errors.Is(err, ErrSSRFBlocked) || errors.Is(err, ErrArchiveTooLarge) || (errors.As(err, &hse) && hse.code >= 400 && hse.code < 500) || ctx.Err() != nil {
		return err
	}
	if !f.AllowRelay || f.StoreDir == "" {
		return err
	}
	routes := tgrelay.IranRoutes(f.StoreDir)
	for i := range routes {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rc := f.newClient(timeout, &routes[i])
		rerr := fn(rc)
		closeTransport(rc)
		if rerr == nil {
			return nil
		}
		if errors.Is(rerr, ErrSSRFBlocked) || errors.Is(rerr, ErrArchiveTooLarge) {
			return rerr
		}
		err = rerr
	}
	return err
}

// DownloadRelease resolves the pinned GitHub release ("latest" or vX.Y.Z) and
// streams the matching offline .tar.gz bundle straight into a 0600 file in dstDir
// using a fixed 32 KiB buffer.
func (f *Fetcher) DownloadRelease(ctx context.Context, tag, arch, dstDir string) (*DownloadedRelease, error) {
	validatedTag, err := ValidateReleaseTag(tag)
	if err != nil {
		return nil, err
	}
	base, err := f.apiBase()
	if err != nil {
		return nil, err
	}
	arch = NormalizeArch(arch)
	metaURL := base + "/latest"
	if validatedTag != "latest" {
		metaURL = base + "/tags/" + validatedTag
	}
	if err := f.validateURL(metaURL); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return nil, err
	}

	apiTimeout := f.APITimeout
	if apiTimeout <= 0 {
		apiTimeout = 15 * time.Second
	}
	dlTimeout := f.DownloadTimeout
	if dlTimeout <= 0 {
		dlTimeout = 5 * time.Minute
	}

	var rel githubReleaseJSON
	err = f.doWithFallback(ctx, apiTimeout, func(client *http.Client) error {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
		if rerr != nil {
			return rerr
		}
		req.Header.Set("User-Agent", "ctunnel-fleetupdate")
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, rerr := client.Do(req)
		if rerr != nil {
			return rerr
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return &httpStatusError{what: "github release API", code: resp.StatusCode}
		}
		dec := json.NewDecoder(io.LimitReader(resp.Body, maxReleaseJSONBytes))
		if rerr := dec.Decode(&rel); rerr != nil {
			return fmt.Errorf("invalid github release metadata: %w", rerr)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	resolvedTag := strings.TrimSpace(rel.TagName)
	if !semverTagRe.MatchString(resolvedTag) {
		return nil, fmt.Errorf("unexpected release tag %q from GitHub API", resolvedTag)
	}

	wantNames := []string{"ctunnel-offline.tar.gz"}
	if arch != "" {
		wantNames = []string{
			fmt.Sprintf("ctunnel-offline-%s.tar.gz", arch),
			"ctunnel-offline.tar.gz",
		}
	}
	var assetName, assetURL string
	for _, want := range wantNames {
		for _, a := range rel.Assets {
			if a.Name == want {
				if a.Size > MaxCompressedSize {
					return nil, fmt.Errorf("%w: asset %s size %d exceeds limit %d", ErrArchiveTooLarge, a.Name, a.Size, MaxCompressedSize)
				}
				assetName = a.Name
				assetURL = strings.TrimSpace(a.BrowserDownloadURL)
				break
			}
		}
		if assetURL != "" {
			break
		}
	}
	if assetURL == "" {
		return nil, fmt.Errorf("release %s does not include a matching .tar.gz bundle for arch %q", resolvedTag, arch)
	}
	if err := f.validateURL(assetURL); err != nil {
		return nil, err
	}

	outFile, err := os.CreateTemp(dstDir, "gh-"+assetName+".*.tmp")
	if err != nil {
		return nil, err
	}
	tmpPath := outFile.Name()
	_ = outFile.Close()
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}

	var digest string
	var total int64
	err = f.doWithFallback(ctx, dlTimeout, func(client *http.Client) error {
		fOut, ferr := os.OpenFile(tmpPath, os.O_WRONLY|os.O_TRUNC, 0o600)
		if ferr != nil {
			return ferr
		}
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
		if rerr != nil {
			_ = fOut.Close()
			return rerr
		}
		req.Header.Set("User-Agent", "ctunnel-fleetupdate")
		resp, rerr := client.Do(req)
		if rerr != nil {
			_ = fOut.Close()
			return rerr
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = fOut.Close()
			return &httpStatusError{what: "asset download", code: resp.StatusCode}
		}
		if resp.ContentLength > MaxCompressedSize {
			_ = fOut.Close()
			return fmt.Errorf("%w: asset content-length %d exceeds limit %d", ErrArchiveTooLarge, resp.ContentLength, MaxCompressedSize)
		}
		hasher := sha256.New()
		buf := make([]byte, StreamChunkSize)
		n, cerr := io.CopyBuffer(io.MultiWriter(fOut, hasher), io.LimitReader(resp.Body, MaxCompressedSize+1), buf)
		syncErr := fOut.Sync()
		closeErr := fOut.Close()
		if cerr != nil {
			return cerr
		}
		if n > MaxCompressedSize {
			return fmt.Errorf("%w: asset exceeded %d bytes during download", ErrArchiveTooLarge, MaxCompressedSize)
		}
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
		total = n
		digest = hex.EncodeToString(hasher.Sum(nil))
		return nil
	})
	if err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return &DownloadedRelease{
		Path:    tmpPath,
		Version: strings.TrimPrefix(resolvedTag, "v"),
		SHA256:  digest,
		Size:    total,
	}, nil
}
