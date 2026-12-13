package psiphon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/parameters"
)

// A Psiphon outbound whose servers or keys are not Psiphon's own is a "ModPsiphon": a share link
// or a config can set its own server list and the key that signs it (remote_server_list_url,
// remote_server_list_signature_public_key), and then the servers it trusts are whatever that list
// names. It still works, but the app shows it as ModPsiphon, not as Psiphon, so a user does not
// take it for the Psiphon network; and it keeps its files apart from Psiphon's, so the servers it
// learned never mix with those signed by Psiphon, and the other way round.

const (
	// displayModPsiphon is the type the app shows for a ModPsiphon
	displayModPsiphon = "ModPsiphon"
	// modDirectorySuffix names the directory of the ModPsiphon outbounds, beside the data
	// directory: data/psiphon-mod/<servers>/<tag>
	modDirectorySuffix = "-mod"
)

// serverSource is what decides which servers a Psiphon client trusts: where its server lists come
// from, the keys that sign them and their entries, a server given directly, and the in-proxy
// brokers, which hand out server entries too (the DSL fetcher).
type serverSource struct {
	RemoteServerListURL                     string                             `json:",omitempty"`
	RemoteServerListURLs                    parameters.TransferURLs            `json:",omitempty"`
	RemoteServerListSignaturePublicKey      string                             `json:",omitempty"`
	ObfuscatedServerListRootURL             string                             `json:",omitempty"`
	ObfuscatedServerListRootURLs            parameters.TransferURLs            `json:",omitempty"`
	ServerEntrySignaturePublicKey           string                             `json:",omitempty"`
	TargetServerEntry                       string                             `json:",omitempty"`
	InproxyBrokerSpecs                      parameters.InproxyBrokerSpecsValue `json:",omitempty"`
	InproxyClientBrokerSpecs                parameters.InproxyBrokerSpecsValue `json:",omitempty"`
	InproxyPersonalPairingBrokerSpecs       parameters.InproxyBrokerSpecsValue `json:",omitempty"`
	InproxyClientPersonalPairingBrokerSpecs parameters.InproxyBrokerSpecsValue `json:",omitempty"`
	// ServerEntriesFile is the server_entries_file of the outbound: entries not signed by anyone
	ServerEntriesFile string `json:",omitempty"`
}

func serverSourceOf(config *psiphon.Config, serverEntriesFile string) string {
	content, _ := json.Marshal(serverSource{
		RemoteServerListURL:                     config.RemoteServerListUrl,
		RemoteServerListURLs:                    config.RemoteServerListURLs,
		RemoteServerListSignaturePublicKey:      config.RemoteServerListSignaturePublicKey,
		ObfuscatedServerListRootURL:             config.ObfuscatedServerListRootURL,
		ObfuscatedServerListRootURLs:            config.ObfuscatedServerListRootURLs,
		ServerEntrySignaturePublicKey:           config.ServerEntrySignaturePublicKey,
		TargetServerEntry:                       config.TargetServerEntry,
		InproxyBrokerSpecs:                      config.InproxyBrokerSpecs,
		InproxyClientBrokerSpecs:                config.InproxyClientBrokerSpecs,
		InproxyPersonalPairingBrokerSpecs:       config.InproxyPersonalPairingBrokerSpecs,
		InproxyClientPersonalPairingBrokerSpecs: config.InproxyClientPersonalPairingBrokerSpecs,
		ServerEntriesFile:                       serverEntriesFile,
	})
	return string(content)
}

// officialServerSources are the server sources of Psiphon's own configs: the default one, and the
// app's embedded config (config "hiddify") when this build has it. A config given as base64 or
// sealed with henc:// is not one of them: anyone can make one (henc:// is sealed with the app's
// public key).
func officialServerSources() []string {
	raws := []string{"{}"}
	if embeddedHiddifyConfig != "" {
		if raw, err := resolveConfig(hiddifyConfigName); err == nil {
			raws = append(raws, string(raw))
		}
	}
	var sources []string
	for _, raw := range raws {
		config, err := psiphon.LoadConfig([]byte(raw))
		if err != nil {
			continue
		}
		applyServerDefaults(config)
		sources = append(sources, serverSourceOf(config, ""))
	}
	return sources
}

// applyServerDefaults fills the server list and its key, when unset, with Psiphon's own, as
// buildConfig does.
func applyServerDefaults(config *psiphon.Config) {
	if config.RemoteServerListUrl == "" {
		config.RemoteServerListUrl = defaultRemoteServerListURL
	}
	if config.RemoteServerListSignaturePublicKey == "" {
		config.RemoteServerListSignaturePublicKey = defaultSignaturePublicKey
	}
}

// isModPsiphon reports whether config, with the server entries of serverEntriesFile, trusts servers
// that are not Psiphon's own.
func isModPsiphon(config *psiphon.Config, serverEntriesFile string) bool {
	source := serverSourceOf(config, serverEntriesFile)
	for _, official := range officialServerSources() {
		if source == official {
			return false
		}
	}
	return true
}

// modDataDirectory is the data directory of a ModPsiphon: beside dataDir, one per server source,
// so neither Psiphon's servers nor those of another ModPsiphon share its files.
func modDataDirectory(dataDir string, config *psiphon.Config, serverEntriesFile string) string {
	sum := sha256.Sum256([]byte(serverSourceOf(config, serverEntriesFile)))
	return filepath.Join(filepath.Clean(dataDir)+modDirectorySuffix, hex.EncodeToString(sum[:8]))
}

// DisplayType is ModPsiphon for an outbound whose servers are not Psiphon's own (see above).
func (h *Outbound) DisplayType() string {
	if h.modded {
		return displayModPsiphon
	}
	return h.Adapter.DisplayType()
}
