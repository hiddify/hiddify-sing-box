package option

import C "github.com/sagernet/sing-box/constant"

// DownloadServerIsDomain tells whether the transport itself dials a second server that is given by
// name: the server of XHTTP's download block, dialled with the outbound's dialer. That dialer has to
// resolve names then, also when the outbound's own server is an address. With its own detour the
// download does not use the outbound's dialer.
func (o *V2RayTransportOptions) DownloadServerIsDomain() bool {
	if o == nil || o.Type != C.V2RayTransportTypeXHTTP {
		return false
	}
	download := o.XHTTPOptions.Download
	return download != nil && download.Detour == "" && download.ServerIsDomain()
}
