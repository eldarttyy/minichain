// Package wallet stores Ed25519 keys on disk.
package wallet

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"

	"minichain/core"
)

type keyFile struct {
	Seed    core.HexBytes `json:"seed"`
	PubKey  core.HexBytes `json:"pubkey"`
	Address core.Address  `json:"address"`
}

func Generate() ed25519.PrivateKey {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return priv
}

// Save writes the key with owner-only permissions.
func Save(path string, priv ed25519.PrivateKey) error {
	pub := priv.Public().(ed25519.PublicKey)
	b, _ := json.MarshalIndent(keyFile{priv.Seed(), core.HexBytes(pub), core.AddressFromPub(pub)}, "", "  ")
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func Load(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var k keyFile
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, err
	}
	if len(k.Seed) != ed25519.SeedSize {
		return nil, errors.New("wallet: bad seed length")
	}
	return ed25519.NewKeyFromSeed(k.Seed), nil
}
