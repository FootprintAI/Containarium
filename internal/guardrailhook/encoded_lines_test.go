package guardrailhook

import (
	"regexp"
	"strings"
	"testing"
)

// wrapB64 is s in unpadded base64, in lines of width, 0 for one line.
func wrapB64(s string, width int) string {
	e, out := strings.TrimRight(b64(s), "="), ""
	for width > 0 && len(e) > width {
		out, e = out+e[:width]+"\n", e[width:]
	}
	return out + e + "\n"
}

// asWord finds the value where a detector does: not with a letter or digit
// beside it.
var asWord = regexp.MustCompile(`(^|[^A-Za-z0-9])` + synthKey + `([^A-Za-z0-9]|$)`)

func inViews(text string) bool {
	for _, v := range textViews("Exit code 1\n" + text) {
		if asWord.MatchString(v.text) {
			return true
		}
	}
	return false
}

const (
	hexSHA1   = "590a449c1f4ad9a0b1f0e6d53b8f3d2c9a7e4b11"
	hexSHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

// A line beside the encoded lines that is made of the same characters hides
// nothing, whatever the length of the encoded text and wherever the value is.
func TestEncodedLines_Neighbours(t *testing.T) {
	missed, all := map[string]int{}, 0
	for _, width := range []int{0, 64, 76} {
		for n := 0; n < 90; n++ {
			for _, data := range []string{
				strings.Repeat("a line, ", n/8) + strings.Repeat("x", n%8) + "\nID " + synthKey + "\nlast\n",
				strings.Repeat("a line, ", n/8) + strings.Repeat("x", n%8) + " " + synthKey, // the value ends the text
				synthKey + " " + strings.Repeat("y", n),                                     // or starts it
			} {
				enc := wrapB64(data, width)
				line, _, _ := strings.Cut(enc, "\n")
				word := strings.Repeat("Word", len(line)/4+1)[:len(line)] // as long as a line
				for name, text := range map[string]string{
					"same length":         word + "\n" + enc,
					"same length, failed": word + "\n" + enc + "failed\n",
					"other text before":   wrapB64(strings.Repeat("other ", 14)+"x", 0) + enc,
					"other text after":    enc + wrapB64(strings.Repeat(" other text", 12), max(len(line), 20)), // aligned, the two are one text
					"alone":               enc,
					"failed":              enc + "failed\n",
					"done":                enc + "done\n",
					"two words":           enc + "failed\nretrying\n",
					"Done before":         "Done\n" + enc,
					"both sides":          "Running\n" + enc + "failed\n",
					"SHA-256 before":      hexSHA256 + "\n" + enc,
					"SHA-1 before":        hexSHA1 + "\n" + enc,
					"two hashes":          hexSHA256 + "\n" + hexSHA256 + "\n" + enc + hexSHA1 + "\n",
					"long word":           "averylongnamewithoutanyspaceordotsinsideitwhichislongerthanthelinesthatfollowit\n" + enc,
				} {
					all++
					if !inViews(text) {
						missed[name]++
					}
				}
			}
		}
	}
	if len(missed) > 0 {
		t.Errorf("missed of %d: %v", all, missed)
	}
}

// Any short word before or after the encoded text.
func TestEncodedLines_WordsBeside(t *testing.T) {
	words := strings.Fields(`a ok OK no yes done Done DONE fail FAIL failed Failed error Error ERROR pass PASS test tests make end exit abort
		Killed killed Terminated Aborted stopped build main usage Usage warning hello foo bar baz null true false None nil root data total
		x y z go sh ls rm cat git npm cargo rustc retry skipped finished complete success timeout denied missing 0 1 2 12 100 404 2048`)
	missed, all := map[string]int{}, 0
	for _, width := range []int{0, 76} {
		for n := 0; n < 78; n++ {
			for _, data := range []string{strings.Repeat("x ", n/2) + strings.Repeat(" ", n%2) + " " + synthKey, synthKey + " " + strings.Repeat("y", n)} {
				enc := wrapB64(data, width)
				for _, w := range words {
					all++
					if !inViews(w + "\n" + enc) {
						missed["before: "+w]++
					}
					if !inViews(enc + w + "\n") {
						missed["after: "+w]++
					}
				}
			}
		}
	}
	if len(missed) > 0 {
		t.Errorf("missed of %d: %v", all, missed)
	}
}

// Encoded text cut anywhere before the value, by tail -c or by the agent.
func TestEncodedLines_CutBeforeTheValue(t *testing.T) {
	missed, all := map[string]int{}, 0
	for _, width := range []int{0, 64, 76} {
		for n := 300; n < 360; n++ {
			data := strings.Repeat("an ordinary line of text\n", 20)[:n] + "\nID " + synthKey + "\nlast line of the text\n"
			enc := wrapB64(data, width)
			at := (n + 1) * 4 / 3 // the base64 character "\nID" starts at
			if width > 0 {
				at += at / width
			}
			for cut := at - 160; cut < at-1; cut++ {
				for name, text := range map[string]string{"cut": enc[cut:], "cut, failed": enc[cut:] + "failed\n", "agent": enc[:40] + "\n\n... [200 characters truncated] ...\n\n" + enc[cut:]} {
					all++
					if !inViews(text) {
						missed[name]++
					}
				}
			}
		}
	}
	if len(missed) > 0 {
		t.Errorf("missed of %d: %v", all, missed)
	}
}

// What is added to a scan is bounded by the text itself.
func TestEncodedLines_BoundedByTheText(t *testing.T) {
	enc := wrapB64(strings.Repeat("an ordinary line of text\n", 400), 76)
	short := wrapB64(strings.Repeat("a", 57*150+6), 76) // ends in a line of 8
	for name, text := range map[string]string{
		"wrapped, short end":    short,
		"wrapped, after a word": "hello\n" + short,
		"wrapped, cut":          enc[30:],
		"wrapped":               enc,
		"cut":                   enc[30:],
		"one line":              wrapB64(strings.Repeat("an ordinary line of text\n", 400), 0) + "failed\n",
		"steps":                 strings.Repeat(wrapB64(strings.Repeat("a", 40), 0)+wrapB64(strings.Repeat("b", 50), 0), 200),
		"short steps":           strings.Repeat("Done\n"+wrapB64(strings.Repeat("a", 40), 0)+"done\n", 200),
		"hashes":                strings.Repeat(hexSHA256+"\n", 200),
		"words":                 strings.Repeat("Makefile\nREADME\nlongerdirectoryname\nanotherdirectory\n", 200),
		"not text":              wrapB64(strings.Repeat("\x89PNG\x00\xff\xfe", 1500), 76),
	} {
		size := 0
		for _, v := range textViews("Exit code 1\n" + text) {
			size += len(v.text)
		}
		t.Logf("%s: %d bytes, %d added", name, len(text), size)
		if strings.HasPrefix(name, "wrapped") && size > len(text) || size > 2*len(text) {
			t.Errorf("%s: %d bytes of text, %d added", name, len(text), size)
		}
	}
}

func TestBase64Line(t *testing.T) {
	for s, want := range map[string]bool{"cafe0123": true, hexSHA1: false, "QUJD-_+/==": true, "": false, "a b": false, "a=b": false} {
		if base64Line(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

// A line of the same length before, a word after a last line that is full, and
// the value across two lines.
func TestEncodedLines_BothNeighboursAndNoShortLine(t *testing.T) {
	enc := wrapB64(strings.Repeat("a", 45)+" "+synthKey+" "+strings.Repeat("b", 57*3-67), 76)
	if text := strings.Repeat("Word", 19) + "\n" + enc + "failed\n"; !inViews(text) {
		t.Errorf("missed in %q", text)
	}
}
