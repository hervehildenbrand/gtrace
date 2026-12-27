package hop

import "strings"

// CleanText strips C0 (0x00-0x1F), DEL (0x7F), and C1 (0x80-0x9F) control runes
// while preserving valid Unicode text.
func CleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			return -1
		}
		return r
	}, s)
}
