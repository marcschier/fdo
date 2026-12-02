// Copyright (c) marcschier. Licensed under the MIT License.

package protocol

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"

	"github.com/fido-device-onboard/go-fdo/cbor"
)

// parseFixturePssSPKI accepts the two exact signing profiles exercised by the wire fixture.
// The original SPKI stays in the voucher transcript; Go verifies the signatures and derives the channel.
func parseFixturePssSPKI(der []byte) (*rsa.PublicKey, error) {
	type subjectPublicKeyInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}

	var info subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil || len(rest) != 0 || info.PublicKey.BitLength != 8*len(info.PublicKey.Bytes) ||
		!info.Algorithm.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}) {
		return nil, errors.New("invalid fixture RSA-PSS SPKI")
	}
	canonical, err := asn1.Marshal(info)
	if err != nil || !bytes.Equal(der, canonical) {
		return nil, errors.New("noncanonical fixture RSA-PSS SPKI")
	}
	key, err := x509.ParsePKCS1PublicKey(info.PublicKey.Bytes)
	if err != nil {
		return nil, err
	}
	digest := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	saltLength := 32
	switch key.N.BitLen() {
	case 2048:
	case 3072:
		digest[8] = 2
		saltLength = 48
	default:
		return nil, errors.New("unexpected fixture RSA-PSS modulus size")
	}

	hash := pkix.AlgorithmIdentifier{Algorithm: digest, Parameters: asn1.NullRawValue}
	hashDER, err := asn1.Marshal(hash)
	if err != nil {
		return nil, err
	}
	parameters := struct {
		Hash       pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
		Mask       pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
		SaltLength int                      `asn1:"explicit,tag:2"`
	}{
		Hash: hash,
		Mask: pkix.AlgorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8},
			Parameters: asn1.RawValue{FullBytes: hashDER},
		},
		SaltLength: saltLength,
	}
	expected, err := asn1.Marshal(parameters)
	if err != nil || !bytes.Equal(info.Algorithm.Parameters.FullBytes, expected) {
		return nil, errors.New("unexpected fixture RSA-PSS hash, MGF1 or salt constraints")
	}
	return key, nil
}

// parseFixturePssCOSEKey accepts only the public key fields used in the signing-only fixtures.
func parseFixturePssCOSEKey(data []byte) (*rsa.PublicKey, error) {
	var fields map[int64]cbor.RawBytes
	if err := cbor.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	if len(fields) != 5 {
		return nil, errors.New("invalid fixture RSA-PSS COSE_Key map")
	}
	var keyType, algorithm int64
	var operations []int64
	var modulusBytes, exponentBytes []byte
	if cbor.Unmarshal(fields[1], &keyType) != nil || keyType != 3 ||
		cbor.Unmarshal(fields[3], &algorithm) != nil ||
		cbor.Unmarshal(fields[4], &operations) != nil || len(operations) != 1 || operations[0] != 2 ||
		cbor.Unmarshal(fields[-1], &modulusBytes) != nil || len(modulusBytes) == 0 || modulusBytes[0] == 0 ||
		cbor.Unmarshal(fields[-2], &exponentBytes) != nil || len(exponentBytes) == 0 || exponentBytes[0] == 0 {
		return nil, errors.New("invalid fixture RSA-PSS COSE_Key fields")
	}
	modulus := new(big.Int).SetBytes(modulusBytes)
	exponent := new(big.Int).SetBytes(exponentBytes)
	if modulus.Bit(0) == 0 || exponent.Bit(0) == 0 || exponent.BitLen() > 31 || exponent.Int64() < 3 {
		return nil, errors.New("invalid fixture RSA-PSS RSA parameters")
	}
	bits := modulus.BitLen()
	if (bits != 2048 || algorithm != -37) && (bits != 3072 || algorithm != -38) {
		return nil, errors.New("unexpected fixture RSA-PSS COSE algorithm or modulus size")
	}
	canonical, err := cbor.Marshal(map[int64]any{
		1: keyType, 3: algorithm, 4: operations, -1: modulusBytes, -2: exponentBytes,
	})
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, errors.New("noncanonical fixture RSA-PSS COSE_Key")
	}
	return &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}, nil
}
