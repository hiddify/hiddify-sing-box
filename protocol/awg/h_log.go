package awg

import "strings"

// withoutSecrets is an IPC config for the log: whoever reads a log must not be able to use the tunnel. The keys are in
// hex here, so what hides the values of an encrypted config (hiddify/redact) would not find them.
func withoutSecrets(ipc string) string {
	lines := strings.Split(ipc, "\n")
	for i, line := range lines {
		switch key, _, _ := strings.Cut(line, "="); key {
		case "private_key", "preshared_key", "header_protection_key":
			lines[i] = key + "=***"
		}
	}
	return strings.Join(lines, "\n")
}
