package awg

import "os"

// SetPeers gives the running device a UAPI configuration of peers only. The peers it does not name keep
// their sessions.
func (d *Device) SetPeers(config string) error {
	if d.awgDevice == nil {
		return os.ErrInvalid
	}
	return d.awgDevice.IpcSet(config)
}
