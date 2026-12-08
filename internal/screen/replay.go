package screen

// Replay reads the bodies of launcher socket frames the way the connector does, without a socket:
// the first is the hello, the rest are applied in turn. It returns the last screen that was
// published (nil when none was) and the code the connection would close with ("" when it stays
// open). The run id is not checked here. The test vectors use it (internal/vectorgen).
func Replay(bodies [][]byte) (last *Snapshot, code string) {
	if len(bodies) == 0 {
		return nil, ""
	}
	if _, _, code = parseHello(bodies[0]); code != "" {
		return nil, code
	}
	var p parser
	for _, body := range bodies[1:] {
		switch {
		case len(body) == 0:
			return last, codeBadFrame
		case len(body) > maxBody:
			return last, codeTooLarge
		}
		publish, code := p.frame(body)
		if code != "" {
			return last, code
		}
		if publish {
			last = p.snapshot(1)
		}
	}
	return last, ""
}
