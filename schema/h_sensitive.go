package schema

import "sort"

// sensitiveFields are the JSON field names, at any depth of an outbound or
// endpoint, whose values find or unlock a server: addresses, names, paths,
// credentials, keys and certificates. The generator marks them
// "x-sensitive": true; hiddify-core's config encryption encrypts their values
// one by one ("enc:..."), and the app's config editor shows them locked.
//
// Enums and tuning values (alpn, min_version, cipher_suites, mux, ports...)
// are left out on purpose, so an encrypted config stays editable.
//
// To add or remove a sensitive field, edit this list. hiddify-core opens an encrypted value
// only in a field of this list: a config encrypted by a version with a longer list is refused
// by an older app, with a message to update it.
var sensitiveFields = map[string]bool{
	// where the server is
	"server": true, "servers": true, "server_name": true, "address": true, "local_address": true,
	"peer_address": true, "peer_address_ipv6": true, "remote": true, "fallback_address": true,
	"host": true, "headers": true, "extra_headers": true, "path": true, "path_root": true,
	"service_name": true, "obfs_host": true, "handshake": true, "server_url": true, "derp_servers": true,
	"reserved": true,
	// who the user is and what unlocks the server
	"uuid": true, "username": true, "user": true, "password": true, "psk": true, "userkey": true,
	"token": true, "auth_token": true, "cookie": true, "cookies": true, "join_link": true, "secret": true, "camouflage_secret": true, "pin": true, "license": true,
	"key": true, "private_key": true, "private_key_passphrase": true, "public_key": true,
	"pre_shared_key": true, "preshared_key": true, "peer_public_key": true, "server_public_key": true,
	"short_id": true, "mldsa65_seed": true, "mldsa65_verify": true, "static_key": true, "host_key": true, "header_protection_key": true,
	// certificates and pins
	"certificate": true, "certificate_path": true, "certificate_sha256": true,
	"certificate_public_key_sha256": true, "pinned_certchain_sha256": true,
	"client_certificate": true, "client_certificate_path": true, "client_key": true,
	"client_key_path": true, "key_path": true, "static_key_path": true,
}

// IsSensitiveField reports whether a JSON field name holds a sensitive value.
func IsSensitiveField(name string) bool {
	return sensitiveFields[name]
}

// SensitiveFields returns the sensitive JSON field names, sorted.
func SensitiveFields() []string {
	out := make([]string, 0, len(sensitiveFields))
	for name := range sensitiveFields {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// markSensitive returns a marked copy of node, so a shared node (a $ref or
// a reused definition) is not marked where the field is not sensitive.
func markSensitive(node *Node) *Node {
	copied := *node
	copied.Sensitive = true
	return &copied
}
