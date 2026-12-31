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

// LiveUsersEndpoint is LiveUsersInbound for an endpoint that is a server. It says before anything is
// changed whether it can, because what goes through an endpoint is replaced with it.
type LiveUsersEndpoint interface {
	Endpoint
	// LiveUsersField is the option that holds the users.
	LiveUsersField() string
	// PrepareLiveUsers takes the new options, which differ from the running ones only in that field, and
	// returns what makes them the running ones: nil when this change needs a new endpoint.
	PrepareLiveUsers(options any) (update func() error, err error)
}
