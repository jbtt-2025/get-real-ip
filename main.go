package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"log"
	"math"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RadixNode 基数树节点，groupID == 0 表示非前缀节点，> 0 表示所属分组 ID
type RadixNode struct {
	children [2]*RadixNode
	groupID  uint16
}

// IPPrefixTrie 区分 v4/v6 的高性能分组前缀树（支持最长前缀匹配）
type IPPrefixTrie struct {
	v4Root RadixNode
	v6Root RadixNode
}

// Insert 写入前缀并返回该前缀节点原先所属的分组 ID（0 表示此前未被任何分组占用）。
// prefix 需先经 parseTrustedPrefix 规范化：IPv4-mapped 前缀直接传入会落在 v6 树中，永远不会被命中。
func (t *IPPrefixTrie) Insert(prefix netip.Prefix, groupID uint16) uint16 {
	if groupID == 0 {
		return 0
	}

	addr := prefix.Addr()
	bits := prefix.Bits()
	var current *RadixNode
	var ipBytes []byte

	if addr.Is4() {
		current = &t.v4Root
		v4 := addr.As4()
		ipBytes = v4[:]
	} else {
		current = &t.v6Root
		v6 := addr.As16()
		ipBytes = v6[:]
	}

	for i := 0; i < bits; i++ {
		bit := (ipBytes[i>>3] >> (7 - (i & 7))) & 1
		if current.children[bit] == nil {
			current.children[bit] = &RadixNode{}
		}
		current = current.children[bit]
	}

	prev := current.groupID
	current.groupID = groupID
	return prev
}

// Lookup 返回 IP 命中的最长前缀分组 ID；0 表示未命中任何可信代理段
func (t *IPPrefixTrie) Lookup(ip netip.Addr) uint16 {
	var current *RadixNode
	var ipBytes []byte

	if ip.Is4() {
		current = &t.v4Root
		v4 := ip.As4()
		ipBytes = v4[:]
	} else {
		current = &t.v6Root
		v6 := ip.As16()
		ipBytes = v6[:]
	}

	var matched uint16
	totalBits := len(ipBytes) * 8
	for i := 0; i < totalBits; i++ {
		if current.groupID != 0 {
			matched = current.groupID
		}

		bit := (ipBytes[i>>3] >> (7 - (i & 7))) & 1
		current = current.children[bit]
		if current == nil {
			return matched
		}
	}

	if current.groupID != 0 {
		matched = current.groupID
	}
	return matched
}

// ProxyGroup 描述 proxy_cidr.toml 中的单个代理/CDN 分组策略
type ProxyGroup struct {
	name         string
	isLocal      bool
	header       string
	blockHeaders []string
	maxXFFHops   int
}

// ProxyMatcher 单棵分组 Radix-Trie + 全配置驱动的分组元信息
type ProxyMatcher struct {
	trie         IPPrefixTrie
	groups       []ProxyGroup // 1-based: groupID=0 表示未命中，元信息位于 groups[groupID-1]
	blockHeaders []string     // 全局拦截的规范化 HTTP Header 名
}

func (m *ProxyMatcher) Lookup(ip netip.Addr) uint16 {
	return m.trie.Lookup(ip)
}

func (m *ProxyMatcher) group(id uint16) *ProxyGroup {
	return &m.groups[id-1]
}

var (
	proxyMatcher ProxyMatcher
	signToken    string
	hmacPool     sync.Pool
	bufferPool   sync.Pool
)

const (
	MaxXFFLength = 4096
	MaxXFFHops   = 32
)

func initConfig() {
	configPath := os.Getenv("PROXY_CONFIG")
	if configPath == "" {
		configPath = "proxy_cidr.toml"
	}

	m, err := loadProxyConfig(configPath)
	if err != nil {
		log.Fatalf("Failed to load %s: %v", configPath, err)
	}
	proxyMatcher = m

	signToken = os.Getenv("SIGN_TOKEN")
	if signToken != "" {
		hmacPool = sync.Pool{
			New: func() any {
				return hmac.New(sha256.New, []byte(signToken))
			},
		}

		bufferPool = sync.Pool{
			New: func() any {
				b := make([]byte, 0, 512)
				return &b
			},
		}
	}
}

func loadProxyConfig(filePath string) (ProxyMatcher, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return ProxyMatcher{}, err
	}
	return parseProxyTOML(string(data))
}

// tomlParser 零依赖轻量 TOML 1.0 子集解析器，支持顶层键值、[table]、字符串、布尔、整数、多行字符串数组及注释
type tomlParser struct {
	src  string
	pos  int
	line int
}

func parseProxyTOML(input string) (ProxyMatcher, error) {
	input = strings.TrimPrefix(input, "\uFEFF")
	p := &tomlParser{src: input, line: 1}

	var m ProxyMatcher
	seenTables := make(map[string]bool)
	var currentGroupID uint16

	for {
		p.skipWSAndNewlines()
		if p.eof() {
			break
		}

		if p.peek() == '[' {
			name, err := p.parseTableHeader()
			if err != nil {
				return ProxyMatcher{}, err
			}
			if seenTables[name] {
				return ProxyMatcher{}, fmt.Errorf("line %d: duplicate table [%s]", p.line, name)
			}
			if len(m.groups) >= math.MaxUint16 {
				return ProxyMatcher{}, fmt.Errorf("line %d: too many proxy groups", p.line)
			}
			seenTables[name] = true
			m.groups = append(m.groups, ProxyGroup{name: name})
			currentGroupID = uint16(len(m.groups))
			if err := p.expectEOL(); err != nil {
				return ProxyMatcher{}, err
			}
			continue
		}

		keyLine := p.line
		key, err := p.parseKey()
		if err != nil {
			return ProxyMatcher{}, err
		}
		p.skipHorizontalWS()
		if p.eof() || p.peek() != '=' {
			return ProxyMatcher{}, fmt.Errorf("line %d: expected '=' after key %q", keyLine, key)
		}
		p.advance()
		p.skipHorizontalWS()

		if currentGroupID == 0 {
			switch key {
			case "block_headers":
				vals, err := p.parseStringArray()
				if err != nil {
					return ProxyMatcher{}, err
				}
				headers, err := canonicalizeHeaders(vals, keyLine)
				if err != nil {
					return ProxyMatcher{}, err
				}
				m.blockHeaders = headers
			default:
				return ProxyMatcher{}, fmt.Errorf("line %d: unknown top-level key %q", keyLine, key)
			}
		} else {
			g := &m.groups[currentGroupID-1]
			switch key {
			case "local":
				v, err := p.parseBool()
				if err != nil {
					return ProxyMatcher{}, err
				}
				g.isLocal = v
			case "header":
				v, err := p.parseString()
				if err != nil {
					return ProxyMatcher{}, err
				}
				v = strings.TrimSpace(v)
				if v == "" {
					return ProxyMatcher{}, fmt.Errorf("line %d: header must not be empty", keyLine)
				}
				g.header = http.CanonicalHeaderKey(v)
			case "block_headers":
				vals, err := p.parseStringArray()
				if err != nil {
					return ProxyMatcher{}, err
				}
				headers, err := canonicalizeHeaders(vals, keyLine)
				if err != nil {
					return ProxyMatcher{}, err
				}
				g.blockHeaders = headers
			case "max_xff_hops":
				v, err := p.parseInt()
				if err != nil {
					return ProxyMatcher{}, err
				}
				g.maxXFFHops = v
			case "cidrs":
				vals, err := p.parseStringArray()
				if err != nil {
					return ProxyMatcher{}, err
				}
				for _, rawCIDR := range vals {
					prefix, err := parseTrustedPrefix(rawCIDR)
					if err != nil {
						return ProxyMatcher{}, fmt.Errorf("line %d: invalid CIDR %q in [%s]: %w", keyLine, rawCIDR, g.name, err)
					}
					if prev := m.trie.Insert(prefix, currentGroupID); prev != 0 && prev != currentGroupID {
						log.Printf("[WARN] line %d: CIDR %s in [%s] overrides the same prefix in [%s]",
							keyLine, prefix.Masked(), g.name, m.groups[prev-1].name)
					}
				}
			default:
				return ProxyMatcher{}, fmt.Errorf("line %d: unknown key %q in [%s]", keyLine, key, g.name)
			}
		}

		if err := p.expectEOL(); err != nil {
			return ProxyMatcher{}, err
		}
	}

	return m, nil
}

// parseTrustedPrefix 解析 CIDR；IPv4-mapped 前缀（如 ::ffff:10.0.0.0/104）转为等价 IPv4 前缀，
// 因为查询前地址都会先 Unmap，只有存进 v4 树才能被命中。
func parseTrustedPrefix(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, err
	}
	if addr := prefix.Addr(); addr.Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("IPv4-mapped prefix must be /96 or longer")
		}
		return netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96), nil
	}
	return prefix, nil
}

// normalizeAddr 去掉 IPv4-mapped 前缀和 IPv6 zone（如 fe80::1%eth0），
// 避免 zone 中的任意字符（如 '|'）进入输出与签名载荷。
func normalizeAddr(addr netip.Addr) netip.Addr {
	return addr.Unmap().WithZone("")
}

func canonicalizeHeaders(vals []string, line int) ([]string, error) {
	if len(vals) == 0 {
		return nil, nil
	}
	res := make([]string, 0, len(vals))
	for _, raw := range vals {
		h := strings.TrimSpace(raw)
		if h == "" {
			return nil, fmt.Errorf("line %d: block_headers entry must not be empty", line)
		}
		res = append(res, http.CanonicalHeaderKey(h))
	}
	return res, nil
}

func (p *tomlParser) eof() bool {
	return p.pos >= len(p.src)
}

func (p *tomlParser) peek() byte {
	return p.src[p.pos]
}

func (p *tomlParser) advance() byte {
	b := p.src[p.pos]
	p.pos++
	if b == '\n' {
		p.line++
	}
	return b
}

func (p *tomlParser) skipHorizontalWS() {
	for !p.eof() {
		b := p.peek()
		if b == ' ' || b == '\t' {
			p.pos++
		} else {
			break
		}
	}
}

func (p *tomlParser) skipComment() {
	for !p.eof() && p.peek() != '\n' {
		p.pos++
	}
}

func (p *tomlParser) skipWSAndNewlines() {
	for !p.eof() {
		b := p.peek()
		switch b {
		case ' ', '\t', '\r', '\n':
			p.advance()
		case '#':
			p.skipComment()
		default:
			return
		}
	}
}

func (p *tomlParser) expectEOL() error {
	p.skipHorizontalWS()
	if p.eof() {
		return nil
	}
	if p.peek() == '#' {
		p.skipComment()
	}
	if p.eof() {
		return nil
	}
	if p.peek() == '\r' {
		p.pos++
	}
	if !p.eof() && p.peek() == '\n' {
		p.advance()
		return nil
	}
	if p.eof() {
		return nil
	}
	return fmt.Errorf("line %d: unexpected trailing character %q", p.line, p.peek())
}

func (p *tomlParser) parseTableHeader() (string, error) {
	startLine := p.line
	p.advance() // consume '['
	p.skipHorizontalWS()
	name, err := p.parseKey()
	if err != nil {
		return "", err
	}
	p.skipHorizontalWS()
	if p.eof() || p.peek() != ']' {
		return "", fmt.Errorf("line %d: expected ']' to close table header", startLine)
	}
	p.advance() // consume ']'
	return name, nil
}

func isBareKeyChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-'
}

func (p *tomlParser) parseKey() (string, error) {
	if p.eof() {
		return "", fmt.Errorf("line %d: unexpected EOF while parsing key", p.line)
	}
	if p.peek() == '"' || p.peek() == '\'' {
		return p.parseString()
	}
	start := p.pos
	for !p.eof() && isBareKeyChar(p.peek()) {
		p.pos++
	}
	if p.pos == start {
		return "", fmt.Errorf("line %d: invalid key starting with %q", p.line, p.peek())
	}
	return p.src[start:p.pos], nil
}

func (p *tomlParser) parseString() (string, error) {
	if p.eof() {
		return "", fmt.Errorf("line %d: unexpected EOF while parsing string", p.line)
	}
	quote := p.peek()
	if quote != '"' && quote != '\'' {
		return "", fmt.Errorf("line %d: expected string, got %q", p.line, quote)
	}
	startLine := p.line
	p.advance()

	if quote == '\'' {
		start := p.pos
		for !p.eof() {
			b := p.peek()
			if b == '\'' {
				val := p.src[start:p.pos]
				p.advance()
				return val, nil
			}
			if b == '\n' || b == '\r' {
				return "", fmt.Errorf("line %d: unterminated literal string", startLine)
			}
			p.pos++
		}
		return "", fmt.Errorf("line %d: unterminated literal string", startLine)
	}

	var sb strings.Builder
	for !p.eof() {
		b := p.peek()
		if b == '"' {
			p.advance()
			return sb.String(), nil
		}
		if b == '\n' || b == '\r' {
			return "", fmt.Errorf("line %d: unterminated string", startLine)
		}
		if b == '\\' {
			p.pos++
			if p.eof() {
				return "", fmt.Errorf("line %d: unterminated escape sequence", startLine)
			}
			esc := p.advance()
			switch esc {
			case '"':
				sb.WriteByte('"')
			case '\\':
				sb.WriteByte('\\')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			default:
				return "", fmt.Errorf("line %d: unsupported escape sequence \\%c", startLine, esc)
			}
			continue
		}
		sb.WriteByte(b)
		p.pos++
	}
	return "", fmt.Errorf("line %d: unterminated string", startLine)
}

func (p *tomlParser) parseStringArray() ([]string, error) {
	if p.eof() || p.peek() != '[' {
		return nil, fmt.Errorf("line %d: expected '[' for array", p.line)
	}
	startLine := p.line
	p.advance() // consume '['

	var result []string
	for {
		p.skipWSAndNewlines()
		if p.eof() {
			return nil, fmt.Errorf("line %d: unterminated array", startLine)
		}
		if p.peek() == ']' {
			p.advance()
			return result, nil
		}

		val, err := p.parseString()
		if err != nil {
			return nil, err
		}
		result = append(result, val)

		p.skipWSAndNewlines()
		if p.eof() {
			return nil, fmt.Errorf("line %d: unterminated array", startLine)
		}
		if p.peek() == ']' {
			p.advance()
			return result, nil
		}
		if p.peek() != ',' {
			return nil, fmt.Errorf("line %d: expected ',' or ']' in array, got %q", p.line, p.peek())
		}
		p.advance() // consume ','
	}
}

func (p *tomlParser) parseBool() (bool, error) {
	start := p.pos
	for !p.eof() && isBareKeyChar(p.peek()) {
		p.pos++
	}
	tok := p.src[start:p.pos]
	switch tok {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("line %d: expected boolean (true/false), got %q", p.line, tok)
	}
}

func (p *tomlParser) parseInt() (int, error) {
	start := p.pos
	for !p.eof() {
		b := p.peek()
		if (b >= '0' && b <= '9') || b == '_' || b == '+' || b == '-' {
			p.pos++
		} else {
			break
		}
	}
	raw := strings.ReplaceAll(p.src[start:p.pos], "_", "")
	if raw == "" {
		return 0, fmt.Errorf("line %d: expected integer", p.line)
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("line %d: invalid non-negative integer %q", p.line, p.src[start:p.pos])
	}
	return v, nil
}

type xffCursor struct {
	headers   []string
	hIdx      int
	remaining string
	hopCount  int
}

func newXFFCursor(headers []string) xffCursor {
	return xffCursor{
		headers: headers,
		hIdx:    len(headers) - 1,
	}
}

func (c *xffCursor) next() (ipStr string, ok bool, exceeded bool) {
	for {
		if len(c.remaining) == 0 {
			if c.hIdx < 0 {
				return "", false, false
			}
			c.remaining = c.headers[c.hIdx]
			c.hIdx--
			continue
		}

		c.hopCount++
		if c.hopCount > MaxXFFHops {
			return "", false, true
		}

		idx := strings.LastIndexByte(c.remaining, ',')
		if idx == -1 {
			ipStr = strings.TrimSpace(c.remaining)
			c.remaining = ""
		} else {
			ipStr = strings.TrimSpace(c.remaining[idx+1:])
			c.remaining = c.remaining[:idx]
		}

		if ipStr == "" {
			continue
		}

		return ipStr, true, false
	}
}

func hasAnyHeader(h http.Header, canonicalKeys []string) bool {
	for _, k := range canonicalKeys {
		if len(h[k]) > 0 {
			return true
		}
	}
	return false
}

func parseSingleHeaderIP(vals []string) (netip.Addr, bool) {
	if len(vals) != 1 {
		return netip.Addr{}, false
	}
	s := strings.TrimSpace(vals[0])
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return normalizeAddr(addr), true
}

func stripSameGroup(startIP netip.Addr, groupID uint16, maxHops int, cursor *xffCursor, w http.ResponseWriter) (string, bool) {
	lastValidIP := startIP
	taken := 0
	for {
		ipStr, ok, exceeded := cursor.next()
		if exceeded {
			w.WriteHeader(http.StatusTeapot)
			return "", false
		}
		if !ok {
			return lastValidIP.String(), true
		}

		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return lastValidIP.String(), true
		}

		addr = normalizeAddr(addr)
		taken++
		if maxHops > 0 && taken >= maxHops {
			return addr.String(), true
		}

		if proxyMatcher.Lookup(addr) != groupID {
			return addr.String(), true
		}

		lastValidIP = addr
	}
}

func getRealIP(r *http.Request, w http.ResponseWriter) (string, bool) {
	if hasAnyHeader(r.Header, proxyMatcher.blockHeaders) {
		w.WriteHeader(http.StatusForbidden)
		return "", false
	}

	remoteAddrPort, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "", false
	}

	remoteIP := normalizeAddr(remoteAddrPort.Addr())
	groupID := proxyMatcher.Lookup(remoteIP)
	if groupID == 0 {
		return remoteIP.String(), true
	}

	xffHeaders := r.Header["X-Forwarded-For"]
	totalXFFLen := 0
	for _, xff := range xffHeaders {
		totalXFFLen += len(xff)
	}

	if totalXFFLen > MaxXFFLength {
		w.WriteHeader(http.StatusTeapot)
		return "", false
	}

	cursor := newXFFCursor(xffHeaders)
	edgeIP := remoteIP
	edgeGroupID := groupID

	// 第一步：仅剥离配置为 local = true 的内网/本机代理跳，定位第一个公网入站跳 edgeIP
	for edgeGroupID != 0 && proxyMatcher.group(edgeGroupID).isLocal {
		ipStr, ok, exceeded := cursor.next()
		if exceeded {
			w.WriteHeader(http.StatusTeapot)
			return "", false
		}
		if !ok {
			return edgeIP.String(), true
		}

		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return edgeIP.String(), true
		}

		edgeIP = normalizeAddr(addr)
		edgeGroupID = proxyMatcher.Lookup(edgeIP)
	}

	if edgeGroupID == 0 {
		return edgeIP.String(), true
	}

	// 第二步：按 edgeGroupID 对应分组策略处理，禁止跨 CDN 分组继续向左剥离
	g := proxyMatcher.group(edgeGroupID)
	if hasAnyHeader(r.Header, g.blockHeaders) {
		w.WriteHeader(http.StatusForbidden)
		return "", false
	}

	if g.header != "" {
		if ip, ok := parseSingleHeaderIP(r.Header[g.header]); ok {
			return ip.String(), true
		}
	}

	return stripSameGroup(edgeIP, edgeGroupID, g.maxXFFHops, &cursor, w)
}

func signAndWriteResponse(w http.ResponseWriter, ip string) {
	if signToken == "" {
		io.WriteString(w, ip)
		return
	}

	bufPtr := bufferPool.Get().(*[]byte)
	buf := (*bufPtr)[:0]

	buf = append(buf, ip...)
	buf = append(buf, '|')
	buf = strconv.AppendInt(buf, time.Now().UnixMilli(), 10)
	rawPayloadEnd := len(buf)

	b64Len := base64.StdEncoding.EncodedLen(rawPayloadEnd)
	neededTotal := b64Len + 1 + hex.EncodedLen(sha256.Size)
	encodeNeed := rawPayloadEnd + b64Len
	if encodeNeed > neededTotal {
		neededTotal = encodeNeed
	}

	if cap(buf) < neededTotal {
		newBuf := make([]byte, neededTotal)
		copy(newBuf, buf)
		buf = newBuf
	}

	b64Start := rawPayloadEnd
	buf = buf[:b64Start+b64Len]
	base64.StdEncoding.Encode(buf[b64Start:], buf[:rawPayloadEnd])

	h := hmacPool.Get().(hash.Hash)
	h.Write(buf[b64Start:])

	copy(buf[0:b64Len], buf[b64Start:])
	buf[b64Len] = '.'
	buf = buf[:b64Len+1]

	var sumBuf [sha256.Size]byte
	sum := h.Sum(sumBuf[:0])

	buf = hex.AppendEncode(buf, sum)

	w.Write(buf)

	h.Reset()
	hmacPool.Put(h)

	*bufPtr = buf
	bufferPool.Put(bufPtr)
}

func ipHandler(w http.ResponseWriter, r *http.Request) {
	realIP, ok := getRealIP(r, w)
	if !ok {
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	signAndWriteResponse(w, realIP)
}

func main() {
	initConfig()

	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = ":8080"
	}

	server := &http.Server{
		Addr:              listenAddr,
		Handler:           http.HandlerFunc(ipHandler),
		ReadHeaderTimeout: 2 * time.Second,
		WriteTimeout:      2 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	log.Printf("Production Ready Radix-Trie Edge Server running...")

	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
