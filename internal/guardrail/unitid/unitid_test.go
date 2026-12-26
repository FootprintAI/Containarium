package unitid

import (
	"path"
	"testing"
)

func TestBuild(t *testing.T) {
	for _, c := range []struct {
		name  string
		index int
		path  string
		want  string
	}{
		{"no path", 3, "", "3"},
		{"path", 0, "src/A.java", "0:src/A.java"},
		{"path with colon", 2, `C:\w\A.java`, `2:C:\w\A.java`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Build(c.index, c.path); got != c.want {
				t.Fatalf("Build(%d, %q) = %q, want %q", c.index, c.path, got, c.want)
			}
		})
	}
}

func TestParse(t *testing.T) {
	for _, c := range []struct {
		name     string
		id       string
		wantIdx  int
		wantPath string
		wantErr  bool
	}{
		{"index only", "7", 7, "", false},
		{"path", "1:src/A.java", 1, "src/A.java", false},
		{"path containing colon", `2:C:\w\A.java`, 2, `C:\w\A.java`, false},
		{"empty path", "4:", 4, "", false},
		{"index not a number", "x:src/A.java", 0, "", true},
		{"bare non-number", "ready", 0, "", true},
		{"negative index", "-1:a", 0, "", true},
		{"empty id", "", 0, "", true},
		{"reference id is not an indexed unit", "ref:src/A.java", 0, "", true},
		{"manifest id is not an indexed unit", "manifest:paths", 0, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			idx, path, err := Parse(c.id)
			if (err != nil) != c.wantErr {
				t.Fatalf("Parse(%q) err = %v, wantErr %v", c.id, err, c.wantErr)
			}
			if err == nil && (idx != c.wantIdx || path != c.wantPath) {
				t.Fatalf("Parse(%q) = (%d, %q), want (%d, %q)", c.id, idx, path, c.wantIdx, c.wantPath)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	for _, p := range []string{"", "a", "a:b:c", "dir/with space/F.java"} {
		idx, path, err := Parse(Build(5, p))
		if err != nil || idx != 5 || path != p {
			t.Fatalf("round trip %q = (%d, %q, %v)", p, idx, path, err)
		}
	}
}

func TestReference(t *testing.T) {
	if got := BuildReference("src/A.java"); got != "ref:src/A.java" {
		t.Fatalf("BuildReference = %q", got)
	}
	for _, c := range []struct {
		id       string
		wantPath string
		wantOK   bool
	}{
		{"ref:src/A.java", "src/A.java", true},
		{"ref:a:b", "a:b", true},
		{"ref:", "", true},
		{"0:src/A.java", "", false},
		{"3", "", false},
		{"reference:x", "", false},
	} {
		path, ok := ParseReference(c.id)
		if ok != c.wantOK || path != c.wantPath {
			t.Fatalf("ParseReference(%q) = (%q, %v), want (%q, %v)", c.id, path, ok, c.wantPath, c.wantOK)
		}
		if IsReference(c.id) != c.wantOK {
			t.Fatalf("IsReference(%q) = %v", c.id, !c.wantOK)
		}
	}
}

func TestSplitType(t *testing.T) {
	for _, c := range []struct {
		in, wantType, wantLabel string
	}{
		{"API_KEY", "API_KEY", ""},
		{"NAME:com.acme.Secret", "NAME", "com.acme.Secret"},
		{"NAME:a:b", "NAME", "a:b"},
		{"NAME:", "NAME", ""},
		{":x", "", "x"},
		{"", "", ""},
	} {
		typ, label := SplitType(c.in)
		if typ != c.wantType || label != c.wantLabel {
			t.Fatalf("SplitType(%q) = (%q, %q), want (%q, %q)", c.in, typ, label, c.wantType, c.wantLabel)
		}
	}
}

func TestManifest(t *testing.T) {
	if got := BuildManifest("paths"); got != "manifest:paths" {
		t.Fatalf("BuildManifest = %q", got)
	}
	for _, c := range []struct {
		id       string
		wantName string
		wantOK   bool
	}{
		{"manifest:paths", "paths", true},
		{"manifest:a:b", "a:b", true},
		{"manifest:", "", true},
		{"ref:src/A.java", "", false},
		{"0:src/A.java", "", false},
		{"3", "", false},
		{"Manifest:x", "", false},
		{"manifests:x", "", false},
	} {
		name, ok := ParseManifest(c.id)
		if ok != c.wantOK || name != c.wantName {
			t.Fatalf("ParseManifest(%q) = (%q, %v), want (%q, %v)", c.id, name, ok, c.wantName, c.wantOK)
		}
		if IsManifest(c.id) != c.wantOK {
			t.Fatalf("IsManifest(%q) = %v", c.id, !c.wantOK)
		}
	}
}

// A manifest id is never a reference id and the other way round.
func TestManifestAndReferenceAreDistinct(t *testing.T) {
	if IsReference(BuildManifest("p")) || IsManifest(BuildReference("p")) {
		t.Fatal("manifest and reference ids overlap")
	}
}

// Context-only units (reference and manifest) carry no findings.
func TestIsContextOnly(t *testing.T) {
	for id, want := range map[string]bool{
		"ref:a": true, "manifest:p": true, "0": false, "1:a": false, "": false,
	} {
		if got := IsContextOnly(id); got != want {
			t.Fatalf("IsContextOnly(%q) = %v, want %v", id, got, want)
		}
	}
}

// A file path never becomes a reserved id, stays the same file as a path,
// and two different paths never share an id.
func TestFromFilePath(t *testing.T) {
	seen := map[string]string{}
	for p, want := range map[string]string{
		"a.txt":          "a.txt",
		"0:a.txt":        "0:a.txt",
		"sub/ref:x":      "sub/ref:x",
		"Ref:x":          "Ref:x",
		"reference":      "reference",
		"ref:x":          "./ref:x",
		"ref:":           "./ref:",
		"ref:d/x":        "./ref:d/x",
		"ref:ref:x":      "./ref:ref:x",
		"manifest:x":     "./manifest:x",
		"manifest:paths": "./manifest:paths",
	} {
		got := FromFilePath(p)
		if got != want {
			t.Errorf("FromFilePath(%q) = %q, want %q", p, got, want)
		}
		if IsContextOnly(got) {
			t.Errorf("FromFilePath(%q) = %q, a reserved id", p, got)
		}
		if path.Clean(got) != p {
			t.Errorf("FromFilePath(%q) = %q, which names the file %q", p, got, path.Clean(got))
		}
		if other, dup := seen[got]; dup {
			t.Errorf("%q and %q share the id %q", p, other, got)
		}
		seen[got] = p
	}
}
