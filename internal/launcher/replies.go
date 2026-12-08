//go:build unix

package launcher

import (
	"bytes"
	"regexp"
)

// reply is one whole answer to a terminal query, of a shape this file allows. It can only be made
// by allowReply, and the PTY's write side takes nothing else (pty.go).
type reply struct{ b []byte }

// The answers a harness may get, each whole. The emulator writes each answer with one write to its
// own pipe, so one read of that pipe is one answer (drain in launcher.go); a read that is not
// exactly one of these is dropped and counted. That drops the mode 2048 size report, the OSC 10,
// 11 and 12 colour reports and anything a later emulator version adds.
var replyShapes = []*regexp.Regexp{
	regexp.MustCompile(`^\x1b\[\?62;1;6;22c$`),             // DA1, primary device attributes
	regexp.MustCompile(`^\x1b\[>1;10;0c$`),                 // DA2, secondary device attributes
	regexp.MustCompile(`^\x1b\[[0-9]{1,5};[0-9]{1,5}R$`),   // DSR 6, cursor position
	regexp.MustCompile(`^\x1b\[\?[0-9]{1,5};[0-9]{1,5}R$`), // DECXCPR, extended cursor position
	regexp.MustCompile(`^\x1b\[\??[0-9]{1,5};[0-4]\$y$`),   // DECRQM, ANSI and DEC modes
}

// The emulator answers DSR 5 with "CSI ? 0 n"; terminals answer "CSI 0 n".
var (
	dsr5Emulator = []byte("\x1b[?0n")
	dsr5Answer   = []byte("\x1b[0n")
)

// allowReply returns b as a reply when it is one whole answer of an allowed shape.
func allowReply(b []byte) (reply, bool) {
	if bytes.Equal(b, dsr5Emulator) {
		return reply{b: bytes.Clone(dsr5Answer)}, true
	}
	if len(b) > 32 {
		return reply{}, false
	}
	for _, re := range replyShapes {
		if re.Match(b) {
			return reply{b: bytes.Clone(b)}, true
		}
	}
	return reply{}, false
}
