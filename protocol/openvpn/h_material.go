package openvpn

import "strings"

// hJoinInlineMaterial joins the lines of an inline certificate or key and turns every "\r\n" and
// "\r" into "\n". encoding/pem drops a "\r" only before a "\n", so lines split from a file with
// Windows line ends left "-----END ...-----\r" and the block was not found.
func hJoinInlineMaterial(lines []string) []byte {
	joined := strings.ReplaceAll(strings.Join(lines, "\n"), "\r\n", "\n")
	return []byte(strings.ReplaceAll(joined, "\r", "\n"))
}
