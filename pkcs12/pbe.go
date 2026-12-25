// Copyright The Go Authors. All rights reserved. Use of this source code is
// governed by a BSD-style license that can be found in the LICENSE file.

// pbe.go holds shaWith2KeyTripleDESCBC.

package pkcs12

import (
	"crypto/x509/pkix"
	"encoding/asn1"
)

var oidPBEWithSHAAnd2KeyTripleDESCBC = asn1.ObjectIdentifier([]int{1, 2, 840, 113549, 1, 12, 1, 4})

// shaWith2KeyTripleDESCBC is triple DES whose third key is the first again.
type shaWith2KeyTripleDESCBC struct {
	shaWithTripleDESCBC
}

func (shaWith2KeyTripleDESCBC) deriveKey(salt, password []byte, iterations int) []byte {
	key := pbkdf(sha1Sum, 20, 64, salt, password, iterations, 1, 16)
	return append(key[:16:16], key[:8]...)
}

// IsPBE reports whether DecryptPBE knows an algorithm.
func IsPBE(algorithm asn1.ObjectIdentifier) bool {
	return algorithm.Equal(oidPBEWithSHAAnd3KeyTripleDESCBC) ||
		algorithm.Equal(oidPBEWithSHAAnd2KeyTripleDESCBC) ||
		algorithm.Equal(oidPBEWithSHAAnd40BitRC2CBC)
}

// DecryptPBE opens data that a password encrypts with an algorithm of RFC 7292, appendix C. A wrong password gives
// ErrDecryption, or data that means nothing.
func DecryptPBE(algorithm pkix.AlgorithmIdentifier, data []byte, password string) ([]byte, error) {
	encoded, err := bmpString(password)
	if err != nil {
		return nil, err
	}
	return pbDecrypt(pbeData{algorithm, data}, encoded)
}

type pbeData struct {
	algorithm pkix.AlgorithmIdentifier
	data      []byte
}

func (d pbeData) Algorithm() pkix.AlgorithmIdentifier { return d.algorithm }
func (d pbeData) Data() []byte                        { return d.data }
