package main

import (
	"bytes"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
	inputLimit = 2048
)

type terminalInput struct {
	pending []byte
	paste   []byte
	pasting bool
	over    bool
	control bool
}

// next separates terminal control sequences from commands the user typed.
func (d *terminalInput) next(expired bool) string {
	for len(d.pending) != 0 {
		switch {
		case d.pasting:
			end := bytes.Index(d.pending, []byte(pasteEnd))
			if at := bytes.IndexByte(d.pending, 3); at >= 0 && (end < 0 || at < end) {
				*d = terminalInput{}
				return "interrupt"
			}
			if end < 0 {
				// A delimiter can straddle two reads. Only retain its possible suffix.
				d.collectPaste(max(0, len(d.pending)-len(pasteEnd)+1))
				return ""
			}
			d.collectPaste(end)
			d.pending = d.pending[len(pasteEnd):]
			value := "paste:" + strings.Map(func(r rune) rune {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
					return -1
				}
				return r
			}, string(d.paste))
			if d.over {
				value = "paste-too-long"
			}
			d.pasting, d.over, d.paste = false, false, nil
			return value
		case d.control:
			if d.pending[0] == 3 {
				*d = terminalInput{}
				return "interrupt"
			}
			if d.pending[0] == 27 && len(d.pending) == 1 {
				return ""
			}
			if bytes.HasPrefix(d.pending, []byte("\x1b\\")) {
				d.pending, d.control = d.pending[2:], false
			} else {
				d.control = d.pending[0] != 7
				d.pending = d.pending[1:]
			}
		case d.pending[0] == 27:
			if len(d.pending) == 1 {
				if expired {
					d.pending = nil
					return "escape"
				}
				return ""
			}
			switch d.pending[1] {
			case 27:
				d.pending = d.pending[1:]
				return "escape"
			case ']', 'P', '_', '^', 'X':
				d.pending, d.control = d.pending[2:], true
			case '[', 'O':
				end := 2
				for end < len(d.pending) && d.pending[end] >= 0x20 && d.pending[end] <= 0x3f {
					end++
				}
				if end == len(d.pending) {
					if expired || end >= 64 {
						d.pending = nil
					}
					return ""
				}
				seq := string(d.pending[:end+1])
				d.pending = d.pending[end+1:]
				if seq == pasteStart {
					d.pasting = true
				} else if key := terminalKey(seq); key != "" {
					return key
				}
			default:
				// Treat a modified keystroke as a single uninterpreted event.
				if !utf8.FullRune(d.pending[1:]) && !expired {
					return ""
				}
				_, n := utf8.DecodeRune(d.pending[1:])
				d.pending = d.pending[1+n:]
			}
		default:
			if !utf8.FullRune(d.pending) {
				return ""
			}
			r, n := utf8.DecodeRune(d.pending)
			d.pending = d.pending[n:]
			switch r {
			case 3, 4:
				return "interrupt"
			case '\r', '\n':
				return "enter"
			case '\t':
				return "tab"
			case 8, 127:
				return "backspace"
			}
			if !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
				return "text:" + string(r)
			}
		}
	}
	return ""
}

func (d *terminalInput) collectPaste(n int) {
	if !d.over && len(d.paste)+n <= inputLimit {
		d.paste = append(d.paste, d.pending[:n]...)
	} else {
		d.over, d.paste = true, nil
	}
	d.pending = d.pending[n:]
}

func terminalKey(value string) string {
	if strings.HasPrefix(value, "\x1b[<") && strings.HasSuffix(value, "M") {
		parts := strings.Split(value[3:len(value)-1], ";")
		if len(parts) == 3 {
			button, err := strconv.Atoi(parts[0])
			x, xErr := strconv.Atoi(parts[1])
			y, yErr := strconv.Atoi(parts[2])
			if err == nil && xErr == nil && yErr == nil && button >= 0 && x > 0 && y > 0 {
				switch button &^ (4 | 8 | 16) {
				case 0:
					return "mouse:" + parts[1] + ":" + parts[2]
				case 64:
					return "up"
				case 65:
					return "down"
				}
			}
		}
	}
	switch value {
	case "\x1b[27u", "\x1b[27;1u", "\x1b[27;1:1u", "\x1b[27;1:2u", "\x1b[27;1;27~":
		return "escape"
	case "\x1b[A", "\x1bOA":
		return "up"
	case "\x1b[B", "\x1bOB":
		return "down"
	case "\x1b[C", "\x1bOC":
		return "right"
	case "\x1b[D", "\x1bOD":
		return "left"
	case "\x1b[Z":
		return "backtab"
	default:
		return ""
	}
}
