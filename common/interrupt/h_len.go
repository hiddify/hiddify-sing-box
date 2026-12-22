package interrupt

// Len is how many connections of the group are open.
func (g *Group) Len() int {
	g.access.Lock()
	defer g.access.Unlock()
	return g.connections.Len()
}
