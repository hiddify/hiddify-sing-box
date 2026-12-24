package schema_test

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/schema"
)

func TestH_SensitiveFieldsMarked(t *testing.T) {
	content, err := schema.Generate(include.Context(context.Background()), reflect.TypeFor[option.Options]())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Defs map[string]struct {
			Properties map[string]map[string]any `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(content, &doc); err != nil {
		t.Fatal(err)
	}
	tls := doc.Defs["OutboundTLSOptions"].Properties
	if tls == nil {
		t.Fatal("OutboundTLSOptions not in schema")
	}
	for _, f := range []string{"server_name", "certificate"} {
		if tls[f]["x-sensitive"] != true {
			t.Errorf("%s is not marked sensitive: %v", f, tls[f])
		}
	}
	for _, f := range []string{"alpn", "min_version", "cipher_suites", "insecure"} {
		if _, ok := tls[f]["x-sensitive"]; ok {
			t.Errorf("%s must not be marked sensitive", f)
		}
	}
	if !schema.IsSensitiveField("uuid") || schema.IsSensitiveField("server_port") {
		t.Error("IsSensitiveField list is wrong")
	}
}

// The link of a call is the key of its tunnel, and its cookies are a login: a provider who protects a
// config hides both.
func TestH_CallSecretsMarked(t *testing.T) {
	content, err := schema.Generate(include.Context(context.Background()), reflect.TypeFor[option.Options]())
	if err != nil {
		t.Fatal(err)
	}
	var document any
	if err := json.Unmarshal(content, &document); err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	var walk func(node any)
	walk = func(node any) {
		switch node := node.(type) {
		case []any:
			for _, item := range node {
				walk(item)
			}
		case map[string]any:
			if properties, isMap := node["properties"].(map[string]any); isMap {
				for _, name := range []string{"join_link", "cookies"} {
					if property, isMap := properties[name].(map[string]any); isMap {
						found[name]++
						if property["x-sensitive"] != true {
							t.Errorf("%s is not marked sensitive", name)
						}
					}
				}
			}
			for _, item := range node {
				walk(item)
			}
		}
	}
	walk(document)
	if found["join_link"] == 0 || found["cookies"] == 0 {
		t.Fatal("the options of a call are not in the schema: ", found)
	}
}
