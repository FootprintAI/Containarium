package gateway

import pathpkg "path"

// cleanRelPath makes a request path safe to join under a fixed directory:
// it is rooted before cleaning, so ".." can never climb above the root, and
// the result is returned relative ("" for the root).
func cleanRelPath(p string) string {
	c := pathpkg.Clean("/" + p)
	if c == "/" {
		return ""
	}
	return c[1:]
}
