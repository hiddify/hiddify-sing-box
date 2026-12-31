package option

// FieldError tells of a field of the link or config a proxy was made from that could not be read. The
// proxy runs without that field. It changes nothing in how the proxy runs: it is kept with the proxy for
// an app to show.
type FieldError struct {
	// Field is the name of the field, as the link has it.
	Field string `json:"field"`
	// Reason is why it could not be read, without its value.
	Reason string `json:"reason"`
}
