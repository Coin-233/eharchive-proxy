// Package sign generates and verifies encrypted download signatures using a shared token.
package sign

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"
)

var (
	ErrEmptyToken  = errors.New("empty archive proxy token")
	ErrInvalidSign = errors.New("invalid signature")
	ErrExpiredSign = errors.New("expired signature")
)

const payloadSize = 8

func CanonicalTarget(host, decodedPath string, query url.Values) string {
	cleaned := make(url.Values, len(query))
	for k, v := range query {
		if k == "sign" {
			continue
		}
		cp := make([]string, len(v))
		copy(cp, v)
		cleaned[k] = cp
	}
	target := "https://" + strings.ToLower(host) + decodedPath
	if encoded := cleaned.Encode(); encoded != "" {
		target += "?" + encoded
	}
	return target
}

func newGCM(token string) (cipher.AEAD, error) {
	if token == "" {
		return nil, ErrEmptyToken
	}
	key := sha256.Sum256([]byte(token))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func Generate(token, canonicalTarget string, exp time.Time) (string, error) {
	gcm, err := newGCM(token)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	var plaintext [payloadSize]byte
	binary.BigEndian.PutUint64(plaintext[:], uint64(exp.Unix()))
	sealed := gcm.Seal(nonce, nonce, plaintext[:], []byte(canonicalTarget))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// 使用 token 和 canonicalTarget 作为 AAD 对 signValue 进行解密, 并根据当前时间检查是否已过期
func Verify(token, signValue, canonicalTarget string, now time.Time) (time.Time, error) {
	if signValue == "" {
		return time.Time{}, ErrInvalidSign
	}
	gcm, err := newGCM(token)
	if err != nil {
		return time.Time{}, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(signValue)
	if err != nil {
		return time.Time{}, ErrInvalidSign
	}
	expectedLen := gcm.NonceSize() + payloadSize + gcm.Overhead()
	if len(raw) != expectedLen {
		return time.Time{}, ErrInvalidSign
	}
	nonce := raw[:gcm.NonceSize()]
	ciphertext := raw[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(canonicalTarget))
	if err != nil || len(plaintext) != payloadSize {
		return time.Time{}, ErrInvalidSign
	}
	exp := time.Unix(int64(binary.BigEndian.Uint64(plaintext)), 0)
	if now.Unix() > exp.Unix() {
		return time.Time{}, ErrExpiredSign
	}
	return exp, nil
}
