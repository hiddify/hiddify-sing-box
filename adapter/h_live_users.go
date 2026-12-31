package adapter

// LiveUsersInbound is an inbound that can take another list of users while it runs. A hot reload that
// changes nothing but "users" asks for it, instead of replacing the inbound and ending every
// connection on it.
type LiveUsersInbound interface {
	Inbound
	// UpdateLiveUsers takes the new options, which differ from the running ones only in "users".
	// It returns false, changing nothing, when this change needs a new inbound after all.
	UpdateLiveUsers(options any) (bool, error)
}
