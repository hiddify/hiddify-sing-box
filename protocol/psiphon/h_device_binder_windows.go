package psiphon

// socketNetwork is empty on Windows: the control functions read the family off the socket there.
func socketNetwork(int) string {
	return ""
}
