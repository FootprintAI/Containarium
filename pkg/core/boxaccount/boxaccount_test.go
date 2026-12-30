package boxaccount

import "testing"

func TestWriteRefusesUnsafeNames(t *testing.T) {
	dir := t.TempDir()
	for _, c := range [][2]string{
		{"../x", "a-container"}, {"a/b", "a-container"}, {"-a", "a-container"}, {".a", "a-container"},
		{"a", "victim"}, {"a", "../b-container"}, {"a", "-b-container"}, {"a", "b c-container"},
	} {
		if err := Write(dir, c[0], c[1]); err == nil {
			t.Errorf("Write(%q, %q) accepted", c[0], c[1])
		}
	}
	for _, content := range []string{"", "victim\n", "a-container\nb-container\n", "--project=x-container\n"} {
		if box, err := Parse([]byte(content)); err == nil {
			t.Errorf("Parse(%q) = %q", content, box)
		}
	}
}
