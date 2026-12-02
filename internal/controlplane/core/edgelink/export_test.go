package edgelink

// DrainingCount reports how many replaced links are still draining, so
// tests can wait until the dialer has switched to a replacement.
func (d *Dialer) DrainingCount() int { return len(d.drainingConns()) }
