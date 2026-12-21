package usecase

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

func sha256Bytes(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func generateSessionToken() (rawToken string, tokenHash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	rawToken = base64.RawURLEncoding.EncodeToString(b)
	tokenHash = sha256Bytes([]byte(rawToken))
	return rawToken, tokenHash, nil
}
