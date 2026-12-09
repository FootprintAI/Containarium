package server

// No build constraint: tests built under both tag sets use this.

// discardBoxFileWrite is the file API seam for a test whose exec seams are
// canned and run no script: nothing reads the staged prompt.
func discardBoxFileWrite(box, path string, content []byte, mode string) error { return nil }
