package main

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func loadRepoProxyMatcher(t *testing.T) ProxyMatcher {
	t.Helper()
	m, err := loadProxyConfig("proxy_cidr.toml")
	if err != nil {
		t.Fatalf("loadProxyConfig failed: %v", err)
	}
	return m
}

func TestLoadRepoProxyTOML(t *testing.T) {
	m := loadRepoProxyMatcher(t)

	if len(m.blockHeaders) != 1 || m.blockHeaders[0] != "Cf-Worker" {
		t.Fatalf("global blockHeaders = %v, want [Cf-Worker]", m.blockHeaders)
	}

	checks := []struct {
		name      string
		ip        string
		wantGroup string // empty = untrusted
	}{
		{"cloudflare v4", "172.70.1.1", "cloudflare"},
		{"cloudflare v6", "2a06:98c0:3600::103", "cloudflare"},
		{"warp v4 untrusted", "104.28.0.1", ""},
		{"warp v6 untrusted", "2a09:bac1::1", ""},
		{"cloudfront new global v4", "24.110.128.1", "cloudfront"},
		{"cloudfront new eusc v4", "51.74.21.1", "cloudfront"},
		{"cloudfront new global v6", "2600:9000:6000::1", "cloudfront"},
		{"cloudfront origin-facing regional v6", "2600:1f18:7530:7200::1", "cloudfront"},
		{"akamai v4", "23.32.0.1", "akamai"},
		{"akamai v6", "2600:1400::1", "akamai"},
		{"local v4", "10.0.0.5", "local"},
		{"local v6", "::1", "local"},
		{"public ip untrusted", "8.8.8.8", ""},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			id := m.Lookup(netip.MustParseAddr(tc.ip))
			gotGroup := ""
			if id != 0 {
				gotGroup = m.group(id).name
			}
			if gotGroup != tc.wantGroup {
				t.Fatalf("Lookup(%s) group = %q (id=%d), want %q", tc.ip, gotGroup, id, tc.wantGroup)
			}
		})
	}
}

func TestIPv4MappedPrefixNormalized(t *testing.T) {
	// 以前 ::ffff:x.x.x.x/N 会在 Insert 中越界 panic
	m, err := parseProxyTOML("[a]\ncidrs = [\"::ffff:10.0.0.0/104\"]\n")
	if err != nil {
		t.Fatalf("parseProxyTOML failed: %v", err)
	}
	if id := m.Lookup(netip.MustParseAddr("10.1.2.3")); id == 0 {
		t.Fatal("10.1.2.3 should match ::ffff:10.0.0.0/104")
	}
	if id := m.Lookup(netip.MustParseAddr("11.0.0.1")); id != 0 {
		t.Fatalf("11.0.0.1 should not match, got group id %d", id)
	}
}

func TestDuplicatePrefixAcrossGroupsWarns(t *testing.T) {
	var buf bytes.Buffer
	oldOut := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(oldOut)

	src := `
[local]
local = true
cidrs = ["10.0.0.0/8", "10.0.0.0/8"]

[cdn]
cidrs = ["10.9.9.9/8"]
`
	m, err := parseProxyTOML(src)
	if err != nil {
		t.Fatalf("duplicate prefix should only warn, got error: %v", err)
	}
	out := buf.String()
	if strings.Count(out, "[WARN]") != 1 || !strings.Contains(out, "10.0.0.0/8 in [cdn] overrides the same prefix in [local]") {
		t.Fatalf("unexpected warn output: %q", out)
	}
	if got := m.group(m.Lookup(netip.MustParseAddr("10.1.1.1"))).name; got != "cdn" {
		t.Fatalf("10.1.1.1 group = %q, want cdn (later group wins)", got)
	}
}

func TestParseProxyTOMLEdgeAndErrors(t *testing.T) {
	validTOML := "\uFEFF" + `
# top comment
block_headers = ['CF-Worker', "X-Evil-Proxy",] # inline comment

["custom cdn"]
header = 'Fastly-Client-IP' # literal string
block_headers = ["X-Group-Block"]
max_xff_hops = 2
cidrs = [
  "151.101.0.0/16", # Fastly
]

[local]
local = true
cidrs = ["10.0.0.0/8"]
`
	m, err := parseProxyTOML(validTOML)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(m.blockHeaders) != 2 || m.blockHeaders[0] != "Cf-Worker" || m.blockHeaders[1] != "X-Evil-Proxy" {
		t.Fatalf("unexpected global blockHeaders: %v", m.blockHeaders)
	}
	id := m.Lookup(netip.MustParseAddr("151.101.1.1"))
	if id == 0 {
		t.Fatal("expected 151.101.1.1 to match")
	}
	g := m.group(id)
	if g.name != "custom cdn" || g.header != "Fastly-Client-Ip" || g.maxXFFHops != 2 || len(g.blockHeaders) != 1 || g.blockHeaders[0] != "X-Group-Block" {
		t.Fatalf("unexpected group metadata: %+v", *g)
	}

	invalidCases := []struct {
		name string
		src  string
	}{
		{"duplicate table", "[a]\ncidrs=[]\n[a]\ncidrs=[]\n"},
		{"unknown top-level key", "foo = \"bar\"\n"},
		{"unknown group key", "[a]\nunknown = true\n"},
		{"invalid cidr", "[a]\ncidrs = [\"999.0.0.1/24\"]\n"},
		{"header_format removed", "[a]\nheader_format = \"ip\"\n"},
		{"ipv4-mapped prefix shorter than /96", "[a]\ncidrs = [\"::ffff:0:0/80\"]\n"},
		{"negative max_xff_hops", "[a]\nmax_xff_hops = -1\n"},
		{"unterminated array", "[a]\ncidrs = [\"1.1.1.0/24\"\n"},
		{"trailing garbage", "[a] extra\ncidrs = []\n"},
		{"empty header", "[a]\nheader = \"\"\n"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseProxyTOML(tc.src); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLongestPrefixMatchAcrossGroups(t *testing.T) {
	src := `
[broad]
cidrs = ["198.18.0.0/16"]

[specific]
header = "X-Specific-IP"
cidrs = ["198.18.1.0/24"]
`
	m, err := parseProxyTOML(src)
	if err != nil {
		t.Fatalf("parseProxyTOML failed: %v", err)
	}
	if got := m.group(m.Lookup(netip.MustParseAddr("198.18.2.1"))).name; got != "broad" {
		t.Fatalf("198.18.2.1 group = %q, want broad", got)
	}
	if got := m.group(m.Lookup(netip.MustParseAddr("198.18.1.5"))).name; got != "specific" {
		t.Fatalf("198.18.1.5 group = %q, want specific", got)
	}
}

func TestGetRealIP(t *testing.T) {
	oldMatcher := proxyMatcher
	proxyMatcher = loadRepoProxyMatcher(t)
	defer func() { proxyMatcher = oldMatcher }()

	tests := []struct {
		name       string
		remoteAddr string
		headers    map[string][]string
		wantIP     string
		wantOK     bool
		wantCode   int
	}{
		{
			name:       "direct public client ignores all spoofed headers",
			remoteAddr: "198.51.100.9:5555",
			headers: map[string][]string{
				"X-Forwarded-For":           {"8.8.8.8"},
				"CF-Connecting-IP":          {"8.8.8.8"},
				"CloudFront-Viewer-Address": {"8.8.8.8:1234"},
			},
			wantIP:   "198.51.100.9",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "warp client direct cannot spoof via xff",
			remoteAddr: "104.28.12.34:44321",
			headers: map[string][]string{
				"X-Forwarded-For":  {"8.8.8.8"},
				"CF-Connecting-IP": {"8.8.8.8"},
			},
			wantIP:   "104.28.12.34",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "cf-worker header directly to origin blocked with 403",
			remoteAddr: "172.70.1.1:44321",
			headers: map[string][]string{
				"CF-Worker":        {"evil.workers.dev"},
				"CF-Connecting-IP": {"8.8.8.8"},
				"X-Forwarded-For":  {"8.8.8.8"},
			},
			wantOK:   false,
			wantCode: http.StatusForbidden,
		},
		{
			name:       "cf-worker header via cloudfront blocked with 403",
			remoteAddr: "54.230.1.1:44321",
			headers: map[string][]string{
				"Cf-Worker":       {"evil.workers.dev"},
				"X-Forwarded-For": {"8.8.8.8, 172.70.1.1"},
			},
			wantOK:   false,
			wantCode: http.StatusForbidden,
		},
		{
			name:       "cloudflare reads CF-Connecting-IP directly",
			remoteAddr: "172.70.1.1:44321",
			headers: map[string][]string{
				"CF-Connecting-IP": {"203.0.113.7"},
				"X-Forwarded-For":  {"8.8.8.8, 203.0.113.7"},
			},
			wantIP:   "203.0.113.7",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "cloudflare behind local nginx strips local then reads CF-Connecting-IP",
			remoteAddr: "127.0.0.1:44321",
			headers: map[string][]string{
				"CF-Connecting-IP": {"203.0.113.7"},
				"X-Forwarded-For":  {"8.8.8.8, 203.0.113.7, 172.70.1.1, 10.0.0.5"},
			},
			wantIP:   "203.0.113.7",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "cloudflare cross-zone sentinel 2a06:98c0:3600::103 not stripped even without CF-Worker",
			remoteAddr: "172.70.1.1:44321",
			headers: map[string][]string{
				"CF-Connecting-IP": {"2a06:98c0:3600::103"},
				"X-Forwarded-For":  {"8.8.8.8, 2a06:98c0:3600::103"},
			},
			wantIP:   "2a06:98c0:3600::103",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "cloudflare fallback without CF-Connecting-IP respects max_xff_hops=1",
			remoteAddr: "172.70.1.1:44321",
			headers: map[string][]string{
				"X-Forwarded-For": {"8.8.8.8, 2a06:98c0:3600::103"},
			},
			wantIP:   "2a06:98c0:3600::103",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "cross-cdn cloudfront to cloudflare stops at cloudfront ip",
			remoteAddr: "172.70.1.1:44321",
			headers: map[string][]string{
				"CF-Connecting-IP": {"54.230.1.1"},
				"X-Forwarded-For":  {"8.8.8.8, 54.230.1.1"},
			},
			wantIP:   "54.230.1.1",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "local proxy without cloudflare ignores spoofed CF-Connecting-IP",
			remoteAddr: "127.0.0.1:44321",
			headers: map[string][]string{
				"CF-Connecting-IP": {"8.8.8.8"},
				"X-Forwarded-For":  {"1.1.1.1, 203.0.113.55"},
			},
			wantIP:   "203.0.113.55",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "cloudfront ignores forged CloudFront-Viewer-Address and strips xff ipv4",
			remoteAddr: "24.110.128.5:44321",
			headers: map[string][]string{
				"CloudFront-Viewer-Address": {"8.8.4.4:54321"},
				"X-Forwarded-For":           {"8.8.8.8, 203.0.113.88"},
			},
			wantIP:   "203.0.113.88",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "cloudfront ignores forged CloudFront-Viewer-Address and strips xff ipv6",
			remoteAddr: "[2600:1f18:7530:7200::1]:44321",
			headers: map[string][]string{
				"CloudFront-Viewer-Address": {"8.8.4.4:60776"},
				"X-Forwarded-For":           {"2001:db8:feed::1, 2600:9000:6000::1"},
			},
			wantIP:   "2001:db8:feed::1",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "ipv6 zone stripped from xff so it cannot inject into signed payload",
			remoteAddr: "127.0.0.1:44321",
			headers: map[string][]string{
				"X-Forwarded-For": {"fe80::1%a|9.9.9.9|1"},
			},
			wantIP:   "fe80::1",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "ipv6 zone stripped from remote addr",
			remoteAddr: "[fe80::1%eth0]:44321",
			wantIP:     "fe80::1",
			wantOK:     true,
			wantCode:   http.StatusOK,
		},
		{
			name:       "cloudfront strips own origin shield hop but stops at cloudflare worker ip",
			remoteAddr: "54.230.1.1:44321",
			headers: map[string][]string{
				"X-Forwarded-For": {"8.8.8.8, 172.70.1.1, 24.110.128.5"},
			},
			wantIP:   "172.70.1.1",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "akamai strips own tiered hops and returns real client",
			remoteAddr: "23.32.0.10:44321",
			headers: map[string][]string{
				"True-Client-IP":  {"8.8.8.8"},
				"X-Forwarded-For": {"9.9.9.9, 203.0.113.99, 2.16.0.5"},
			},
			wantIP:   "203.0.113.99",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "cross-cdn cloudflare worker to akamai stops at cloudflare ip",
			remoteAddr: "23.32.0.10:44321",
			headers: map[string][]string{
				"X-Forwarded-For": {"8.8.8.8, 172.70.1.1"},
			},
			wantIP:   "172.70.1.1",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "readme localhost spoof test returns 8.8.8.8",
			remoteAddr: "127.0.0.1:44321",
			headers: map[string][]string{
				"X-Forwarded-For": {"1.1.1.1, 8.8.8.8"},
			},
			wantIP:   "8.8.8.8",
			wantOK:   true,
			wantCode: http.StatusOK,
		},
		{
			name:       "localhost with no xff returns 127.0.0.1",
			remoteAddr: "127.0.0.1:44321",
			wantIP:     "127.0.0.1",
			wantOK:     true,
			wantCode:   http.StatusOK,
		},
		{
			name:       "xff exceeds max length returns 418",
			remoteAddr: "172.70.1.1:44321",
			headers: map[string][]string{
				"X-Forwarded-For": {strings.Repeat("1.1.1.1,", 600)},
			},
			wantOK:   false,
			wantCode: http.StatusTeapot,
		},
		{
			name:       "xff exceeds max hops returns 418",
			remoteAddr: "54.230.1.1:44321",
			headers: map[string][]string{
				"X-Forwarded-For": {strings.Repeat("54.230.1.2,", MaxXFFHops+2) + "54.230.1.2"},
			},
			wantOK:   false,
			wantCode: http.StatusTeapot,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			req.RemoteAddr = tc.remoteAddr
			for k, vals := range tc.headers {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			rec := httptest.NewRecorder()

			gotIP, gotOK := getRealIP(req, rec)
			if gotOK != tc.wantOK {
				t.Fatalf("getRealIP ok=%v, want %v (ip=%q, code=%d)", gotOK, tc.wantOK, gotIP, rec.Code)
			}
			if rec.Code != tc.wantCode {
				t.Fatalf("status code=%d, want %d", rec.Code, tc.wantCode)
			}
			if gotOK && gotIP != tc.wantIP {
				t.Fatalf("getRealIP ip=%q, want %q", gotIP, tc.wantIP)
			}
		})
	}
}

func TestDynamicTOMLCdnExtension(t *testing.T) {
	// 验证无需改 Go 代码，直接在 TOML 中新增自定义 CDN 分组及组内拦截头即可生效且与其它组隔离
	customTOML := `
[local]
local = true
cidrs = ["10.0.0.0/8"]

[fastly]
header = "Fastly-Client-IP"
block_headers = ["X-Fastly-Abuse"]
cidrs = ["151.101.0.0/16"]

[gcore]
cidrs = ["92.223.64.0/18"]
`
	m, err := parseProxyTOML(customTOML)
	if err != nil {
		t.Fatalf("parseProxyTOML failed: %v", err)
	}

	oldMatcher := proxyMatcher
	proxyMatcher = m
	defer func() { proxyMatcher = oldMatcher }()

	// 1. local -> fastly -> 读取 Fastly-Client-IP
	req1 := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req1.RemoteAddr = "10.0.0.1:12345"
	req1.Header.Set("X-Forwarded-For", "8.8.8.8, 203.0.113.5, 151.101.1.1")
	req1.Header.Set("Fastly-Client-IP", "203.0.113.5")
	rec1 := httptest.NewRecorder()
	if ip, ok := getRealIP(req1, rec1); !ok || ip != "203.0.113.5" {
		t.Fatalf("case1 got (%q, %v), want (203.0.113.5, true)", ip, ok)
	}

	// 2. 命中 fastly 组内 block_headers 返回 403
	req2 := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req2.RemoteAddr = "151.101.1.1:12345"
	req2.Header.Set("X-Fastly-Abuse", "1")
	rec2 := httptest.NewRecorder()
	if _, ok := getRealIP(req2, rec2); ok || rec2.Code != http.StatusForbidden {
		t.Fatalf("case2 got (ok=%v, code=%d), want (false, 403)", ok, rec2.Code)
	}

	// 3. 跨 CDN 隔离：gcore 不会剥离 fastly 网段
	req3 := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req3.RemoteAddr = "92.223.64.10:12345"
	req3.Header.Set("X-Forwarded-For", "8.8.8.8, 151.101.1.1")
	rec3 := httptest.NewRecorder()
	if ip, ok := getRealIP(req3, rec3); !ok || ip != "151.101.1.1" {
		t.Fatalf("case3 got (%q, %v), want (151.101.1.1, true)", ip, ok)
	}
}

func BenchmarkGetRealIPCloudflare(b *testing.B) {
	m, err := loadProxyConfig("proxy_cidr.toml")
	if err != nil {
		b.Fatal(err)
	}
	oldMatcher := proxyMatcher
	proxyMatcher = m
	defer func() { proxyMatcher = oldMatcher }()

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "127.0.0.1:44321"
	req.Header.Set("CF-Connecting-IP", "203.0.113.7")
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 172.70.1.1")
	rec := httptest.NewRecorder()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = getRealIP(req, rec)
	}
}

func BenchmarkGetRealIPCloudFront(b *testing.B) {
	m, err := loadProxyConfig("proxy_cidr.toml")
	if err != nil {
		b.Fatal(err)
	}
	oldMatcher := proxyMatcher
	proxyMatcher = m
	defer func() { proxyMatcher = oldMatcher }()

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "54.230.1.1:44321"
	req.Header.Set("X-Forwarded-For", "2001:db8:feed::1, 2600:9000:6000::1")
	rec := httptest.NewRecorder()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = getRealIP(req, rec)
	}
}
