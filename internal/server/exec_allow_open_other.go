//go:build !linux

package server

import (
	"errors"
	"os"
)

// openInBox needs Linux: there are no boxes to read elsewhere.
func openInBox(string, int64, string) (*os.File, error) {
	return nil, errors.New("reading box files needs Linux")
}

// openPathInBox needs Linux too.
func openPathInBox(string, int64, string) (*os.File, error) {
	return nil, errors.New("reading box files needs Linux")
}
