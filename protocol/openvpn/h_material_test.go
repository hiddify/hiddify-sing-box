package openvpn

import (
	"encoding/pem"
	"strings"
	"testing"
)

func TestH_InlineMaterialWithWindowsLineEnds(t *testing.T) {
	block := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("certificate")}))
	material, err := materialSource("ca", strings.Split(strings.ReplaceAll(strings.TrimSpace(block), "\n", "\r\n")+"\r", "\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if decoded, _ := pem.Decode(material.Content); decoded == nil {
		t.Fatalf("no PEM block in %q", material.Content)
	}
}
