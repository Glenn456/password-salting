// Argon2id in Go.
//
//	go mod tidy && go run argon2_example.go
//
// The Go crypto library gives you the raw primitive rather than an encoded
// string, so salt generation and encoding are your responsibility. This file
// implements the PHC string format so hashes stay portable across languages.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params holds Argon2id cost settings. OWASP baseline shown.
type Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

var Default = Params{
	Memory:      19456, // 19 MiB
	Iterations:  2,
	Parallelism: 1,
	SaltLength:  16,
	KeyLength:   32,
}

var (
	ErrInvalidHash         = errors.New("hash is not in the expected format")
	ErrIncompatibleVersion = errors.New("incompatible argon2 version")
)

// HashPassword returns a PHC-format encoded hash.
func HashPassword(password string, p Params) (string, error) {
	salt := make([]byte, p.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	key := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Iterations, p.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword compares in constant time.
func VerifyPassword(encoded, password string) (bool, error) {
	p, salt, key, err := decode(encoded)
	if err != nil {
		return false, err
	}

	candidate := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, uint32(len(key)))

	// ConstantTimeCompare, never bytes.Equal, and never ==.
	return subtle.ConstantTimeCompare(key, candidate) == 1, nil
}

// NeedsRehash reports whether a stored hash used weaker parameters than policy.
func NeedsRehash(encoded string, want Params) bool {
	p, _, _, err := decode(encoded)
	if err != nil {
		return true
	}
	return p.Memory < want.Memory || p.Iterations < want.Iterations
}

func decode(encoded string) (p Params, salt, key []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return p, nil, nil, ErrInvalidHash
	}

	var version int
	if _, err = fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return p, nil, nil, ErrInvalidHash
	}
	if version != argon2.Version {
		return p, nil, nil, ErrIncompatibleVersion
	}

	if _, err = fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Iterations, &p.Parallelism); err != nil {
		return p, nil, nil, ErrInvalidHash
	}

	if salt, err = base64.RawStdEncoding.Strict().DecodeString(parts[4]); err != nil {
		return p, nil, nil, ErrInvalidHash
	}
	if key, err = base64.RawStdEncoding.Strict().DecodeString(parts[5]); err != nil {
		return p, nil, nil, ErrInvalidHash
	}

	p.SaltLength = uint32(len(salt))
	p.KeyLength = uint32(len(key))
	return p, salt, key, nil
}

func main() {
	password := "correct horse battery staple"

	h1, err := HashPassword(password, Default)
	if err != nil {
		panic(err)
	}
	h2, _ := HashPassword(password, Default)

	fmt.Printf("Encoded hash:\n  %s\n\n", h1)

	fmt.Println("Same password hashed twice:")
	fmt.Printf("  %s...\n", h1[:60])
	fmt.Printf("  %s...\n", h2[:60])
	fmt.Printf("  identical: %v   <- unique salt each time\n\n", h1 == h2)

	ok, _ := VerifyPassword(h1, password)
	bad, _ := VerifyPassword(h1, "wrong")
	fmt.Printf("correct password -> %v\n", ok)
	fmt.Printf("wrong password   -> %v\n", bad)
	fmt.Printf("needs rehash     -> %v\n", NeedsRehash(h1, Default))

	weak, _ := HashPassword(password, Params{Memory: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	fmt.Printf("legacy weak hash -> needs rehash: %v\n", NeedsRehash(weak, Default))
}
