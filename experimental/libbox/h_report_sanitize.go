package libbox

import (
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
)

// Reports leave the device unencrypted, so what could identify the user or their servers is
// taken out when they are archived: the configuration and the open connections are left out,
// and logs and other text files are scrubbed.

// sensitiveReportFile reports whether a report file is left out of an archive.
func sensitiveReportFile(name string) bool {
	return name == "configuration.json" || strings.HasSuffix(name, ".connections.json")
}

// textReportFile reports whether a report file is text to scrub; profiles and other binary
// files are copied as they are.
func textReportFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".log", ".txt", ".json":
		return true
	}
	return false
}

var reportScrubbers = []struct {
	pattern     *regexp.Regexp
	replacement string
}{
	// proxy share links and DNS stamps carry server, port and credentials; the link of a call is
	// the key of its tunnel
	{regexp.MustCompile(`(?i)\b(?:vless|vmess|trojan|ss|ssr|socks5?|hysteria2?|hy2|tuic|wireguard|wg|awg|warp|mieru|naive|anytls|shadowtls|sdns|ssh|sudoku|blink|dion|wbstream)://[^\s"'<>]+`), "<link>"},
	// URLs keep their scheme and host, not their path and query, which can hold tokens
	{regexp.MustCompile(`(?i)\b(https?|wss?)://([^/\s"'<>?#]+)[^\s"'<>]*`), "$1://<host>"},
	{regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`), "<uuid>"},
	{regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`), "<email>"},
	// private keys in PEM, their line breaks written out or escaped, also when the text ends in one
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`), "<key>"},
	// secrets written as key=value, "key": "value", or \"key\":\"value\" in JSON kept as a JSON
	// string, however deep: the WARP configs in the settings gave their private keys away
	// (hiddify-app #3023)
	{regexp.MustCompile(`(?i)(\b|_)(password|passwd|token|auth[_-]?token|secret|private[_-]?key|pre[_-]?shared[_-]?key|psk|key|cookie|license|uuid|client[_-]?id)((?:\\*["'])?\s*[:=]\s*(?:\\*["'])?)(?:\\+[^\s"'\\]|[^\s"',;&\\])+`), "$1$2$3<redacted>"},
	// what still looks like a key of 32 bytes or more in base64, whatever it is called
	{regexp.MustCompile(`[A-Za-z0-9+/]{42,}={1,2}`), "<key>"},
	{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), "<ipv4>"},
	// MAC addresses, as the BSSID of a Wi-Fi network, before IPv6, whose candidates they look like
	{regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`), "<mac>"},
}

// ipv6Candidate is text that may be an IPv6 address; scrubIPv6 keeps only real ones, so a time
// (10:01:22) stays: every line of a log has one, and the reports were unreadable.
var ipv6Candidate = regexp.MustCompile(`(?i)[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:]*(?:%[0-9a-z._-]+)?`)

func scrubIPv6(text string) string {
	var builder strings.Builder
	last := 0
	for _, match := range ipv6Candidate.FindAllStringIndex(text, -1) {
		start, end := match[0], match[1]
		// part of a word, as "d::" of "std::vector"
		if start > 0 && isWordByte(text[start-1]) || end < len(text) && isWordByte(text[end]) {
			continue
		}
		candidate := text[start:end]
		// a colon before or after the address belongs to the text around it ("from fe80::1:")
		for _, trimmed := range []string{candidate, trimSingleColons(candidate)} {
			if address, err := netip.ParseAddr(trimmed); err == nil && address.Is6() {
				builder.WriteString(text[last:start])
				builder.WriteString(strings.Replace(candidate, trimmed, "<ipv6>", 1))
				last = end
				break
			}
		}
	}
	builder.WriteString(text[last:])
	return builder.String()
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// trimSingleColons takes a colon off each end, unless it is half of "::".
func trimSingleColons(s string) string {
	if strings.HasPrefix(s, ":") && !strings.HasPrefix(s, "::") {
		s = s[1:]
	}
	if strings.HasSuffix(s, ":") && !strings.HasSuffix(s, "::") {
		s = s[:len(s)-1]
	}
	return s
}

// domainCandidate is text that may be a domain name: two or more labels and a top-level domain
// of letters. scrubDomains keeps only those with a known top-level domain, so a file name
// (configuration.json) or a call in a trace (ref.read) stays.
var domainCandidate = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})\b\.?`)

// genericTLDs are the top-level domains of more than two letters that are taken for domains;
// any two-letter one is a country's, except the file extensions in fileExtensionTLDs.
var genericTLDs = map[string]bool{
	"ir":  true,
	"com": true, "net": true, "org": true, "info": true, "biz": true, "edu": true, "gov": true,
	"mil": true, "int": true, "xyz": true, "top": true, "online": true, "site": true,
	"cloud": true, "club": true, "shop": true, "store": true, "tech": true, "space": true,
	"website": true, "icu": true, "vip": true, "pro": true, "live": true, "link": true,
	"click": true, "fun": true, "life": true, "world": true, "today": true, "news": true,
	"blog": true, "host": true, "network": true, "digital": true, "media": true, "work": true,
	"cyou": true, "buzz": true, "sbs": true, "lol": true, "monster": true, "rest": true,
	"best": true, "asia": true, "mobi": true, "name": true, "email": true, "lat": true,
	"uno": true, "run": true, "hair": true, "beauty": true, "quest": true, "skin": true,
}

// fileExtensionTLDs are two-letter top-level domains that are mostly file extensions in logs.
var fileExtensionTLDs = map[string]bool{
	"so": true, "sh": true, "py": true, "rs": true, "md": true, "pl": true, "cc": true,
	"mm": true, "js": true, "ts": true, "go": true, "kt": true, "gz": true, "xz": true,
	"db": true, "rb": true, "cs": true, "hh": true,
}

// scrubDomains hides domain names, keeping their top-level domain (<domain>.ir), which tells a
// local site from a foreign one. Hosts in a path (github.com/sagernet/sing-box in a trace,
// /Applications/Hiddify.app/) are kept.
func scrubDomains(text string) string {
	var builder strings.Builder
	last := 0
	for _, match := range domainCandidate.FindAllStringSubmatchIndex(text, -1) {
		start, end := match[0], match[1]
		tld := strings.ToLower(text[match[2]:match[3]])
		if !genericTLDs[tld] && (len(tld) != 2 || fileExtensionTLDs[tld]) {
			continue
		}
		if start > 0 && strings.ContainsRune("/\\<@", rune(text[start-1])) || end < len(text) && text[end] == '/' {
			continue
		}
		builder.WriteString(text[last:start])
		builder.WriteString("<domain>." + text[match[2]:match[3]])
		if text[end-1] == '.' {
			builder.WriteByte('.')
		}
		last = end
	}
	builder.WriteString(text[last:])
	return builder.String()
}

// sanitizeReportText removes addresses, domains, links, user IDs and secrets from report text.
func sanitizeReportText(content []byte) []byte {
	text := string(content)
	for _, scrubber := range reportScrubbers {
		text = scrubber.pattern.ReplaceAllString(text, scrubber.replacement)
	}
	return []byte(scrubDomains(scrubIPv6(text)))
}
