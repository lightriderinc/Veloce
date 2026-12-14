package keys

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func Generate() error {
	if _, err := rsa.GenerateKey(rand.Reader, 4096); err != nil {
		return err
	}
	if _, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return err
	}
	if _, _, err := ed25519.GenerateKey(nil); err != nil {
		return err
	}
	_, err := ecdh.X25519().GenerateKey(rand.Reader)
	return err
}
