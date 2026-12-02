// Copyright (c) marcschier. Licensed under the MIT License.

package main

import (
	"crypto"
	"errors"
	"hash"
)

func tpmCred() (hash.Hash, hash.Hash, crypto.Signer, func() error, error) {
	return nil, nil, nil, nil, errors.New("the Windows peer fixture uses software keys only")
}
