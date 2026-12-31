package option

import "github.com/sagernet/sing/common/json"

// The masque-server endpoint also takes clients that are known by their key, as Cloudflare's WARP does, and the fields
// of the MASQUE inbound of GFW-knocker's Xray-core under their names there.
var (
	masqueServerNames = map[string]string{"privateKey": "private_key", "clients": "users", "transport": "version"}
	masqueUserNames   = map[string]string{"publicKey": "public_key", "email": "username"}
	masqueTransports  = map[string]string{"": "[2,3]", "both": "[2,3]", "h2": "[2]", "h3": "[3]"}
)

// renameMASQUEServer gives the fields of a masque-server endpoint the names we have for them.
func renameMASQUEServer(content []byte) []byte {
	var fields map[string]json.RawMessage
	if json.Unmarshal(content, &fields) != nil {
		return content // the decoder tells what is wrong with it
	}
	renamed := renameFields(fields, masqueServerNames)
	var transport string
	if value, has := fields["version"]; has && json.Unmarshal(value, &transport) == nil && masqueTransports[transport] != "" {
		fields["version"], renamed = json.RawMessage(masqueTransports[transport]), true
	}
	var users []map[string]json.RawMessage
	if json.Unmarshal(fields["users"], &users) == nil {
		usersRenamed := false
		for _, user := range users {
			usersRenamed = renameFields(user, masqueUserNames) || usersRenamed
		}
		if usersRenamed {
			fields["users"], _ = json.Marshal(users)
			renamed = true
		}
	}
	if !renamed {
		return content
	}
	content, _ = json.Marshal(fields)
	return content
}

// renameFields renames the fields that are in names. One that is there under our name too stays, and the decoder
// refuses it.
func renameFields(fields map[string]json.RawMessage, names map[string]string) (renamed bool) {
	for name, ours := range names {
		value, has := fields[name]
		if _, both := fields[ours]; !has || both {
			continue
		}
		delete(fields, name)
		fields[ours] = value
		renamed = true
	}
	return renamed
}
