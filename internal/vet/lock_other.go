//go:build !unix

package vet

import "errors"

func lockFile(string) (func(), error) {
	return nil, errors.New("file locking needs a Unix system")
}
