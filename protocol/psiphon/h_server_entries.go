package psiphon

import (
	"os"

	E "github.com/sagernet/sing/common/exceptions"
)

// server_entries_file (Aether's --psiphon-server-entries) is a file of server entries, in the form
// the remote server list unpacks to (one hex-encoded entry a line), imported into the data store at
// each start, before the controller runs: the first connection does not depend on downloading the
// remote list, which a censored network often blocks. A fetched list is merged over it, as the core
// does. The core does not check these entries' signatures, so the outbound is a ModPsiphon (see
// h_mod.go), with files of its own.

// checkServerEntriesFile fails at load when path is set and is not a file that can be read.
func checkServerEntriesFile(path string) error {
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return E.Cause(err, "psiphon: server_entries_file")
	}
	if info.IsDir() {
		return E.New("psiphon: server_entries_file ", path, " is a directory, not a file of server entries")
	}
	return nil
}
