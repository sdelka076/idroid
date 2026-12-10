// Package aea is pkg/aea of github.com/blacktop/ipsw v3.1.758 (MIT, LICENSE here), cut to
// what fwprep uses: the archive key from Apple's key server, decryption to a file and a
// random-access reader.
package aea

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type fcsResponse struct {
	EncRequest string `json:"enc-request,omitempty"`
	WrappedKey string `json:"wrapped-key,omitempty"`
}

type PrivateKey []byte

func (k PrivateKey) UnmarshalBinaryPrivateKey() ([]byte, error) {
	block, _ := pem.Decode(k)
	if block == nil {
		return nil, fmt.Errorf("failed to decode p8 key")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse p8 key: %v", err)
	}
	pkey, ok := parsedKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key must be of type ecdsa.PrivateKey")
	}
	return pkey.D.Bytes(), nil
}

type Metadata map[string][]byte

// keyHTTP is the client for Apple's key server. http.Get has no timeout at all: an install
// on a phone whose network went away between the download and the unpacking would wait for
// ever, with no line of progress and no error to say why. A key is a few kilobytes.
var keyHTTP = &http.Client{Timeout: 60 * time.Second}

// GetPrivateKey fetches the archive's private key from the URL its metadata names (Apple's
// key server), or takes `data` (a PEM key) when given.
func (md Metadata) GetPrivateKey(data []byte) (map[string]PrivateKey, error) {
	out := make(map[string]PrivateKey)
	if len(data) > 0 {
		out["com.apple.wkms.fcs-key-url"] = PrivateKey(data)
		return out, nil
	}
	privKeyURL, ok := md["com.apple.wkms.fcs-key-url"]
	if !ok {
		return nil, fmt.Errorf("fcs-key-url key NOT found")
	}
	resp, err := keyHTTP.Get(string(privKeyURL))
	if err != nil {
		return nil, fmt.Errorf("failed to connect to fcs-key URL: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("failed to connect to fcs-key URL: %s", resp.Status)
	}
	privKey, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	out[string(privKeyURL)] = PrivateKey(privKey)
	return out, nil
}

func (md Metadata) DecryptFCS(pemData []byte) ([]byte, error) {
	ddata, ok := md["com.apple.wkms.fcs-response"]
	if !ok {
		return nil, fmt.Errorf("no 'com.apple.wkms.fcs-response' found in AEA metadata")
	}
	var fcsResp fcsResponse
	if err := json.Unmarshal(ddata, &fcsResp); err != nil {
		return nil, err
	}
	encRequestData, err := base64.StdEncoding.WithPadding(base64.StdPadding).DecodeString(fcsResp.EncRequest)
	if err != nil {
		return nil, err
	}
	wrappedKeyData, err := base64.StdEncoding.WithPadding(base64.StdPadding).DecodeString(fcsResp.WrappedKey)
	if err != nil {
		return nil, err
	}

	pkmap, err := md.GetPrivateKey(pemData)
	if err != nil {
		return nil, err
	}
	var privKey []byte
	for _, pk := range pkmap {
		privKey, err = pk.UnmarshalBinaryPrivateKey()
		if err != nil {
			return nil, err
		}
	}

	// TODO: write my own HPKE implementation
	if len(privKey) > 32 {
		return nil, fmt.Errorf("private key must be 32 bytes")
	} else if len(privKey) < 32 {
		delta := 32 - len(privKey)
		// prepend zeros to make 32 bytes
		privKey = append(bytes.Repeat([]byte{0}, delta), privKey...)
	}

	kemID := hpke.DHKEM(ecdh.P256())
	kdfID := hpke.HKDFSHA256()
	aeadID := hpke.AES256GCM()

	privateKey, err := kemID.NewPrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	recv, err := hpke.NewRecipient(encRequestData, privateKey, kdfID, aeadID, nil)
	if err != nil {
		return nil, err
	}
	return recv.Open(nil, wrappedKeyData)
}

// SymmetricKey resolves the archive key from metadata: an embedded key if
// present, otherwise the HPKE-wrapped FCS key.
func (md Metadata) SymmetricKey(pemData []byte) ([]byte, error) {
	if encKey, ok := md["encryption_key"]; ok {
		key, err := hex.DecodeString(string(encKey))
		if err != nil {
			return nil, fmt.Errorf("failed to decode hex sym key: %w", err)
		}
		return key, nil
	}
	key, err := md.DecryptFCS(pemData)
	if err != nil {
		return nil, fmt.Errorf("failed to HPKE decrypt fcs-key: %w", err)
	}
	return key, nil
}

func Info(in string) (Metadata, error) {
	f, err := os.Open(in)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return ReadMetadata(f, info.Size())
}

// ReadMetadata reads bounded AEA metadata without reading the encrypted payload.
func ReadMetadata(source io.ReaderAt, size int64) (Metadata, error) {
	// Structured metadata is small. Opaque auth data can be larger and is
	// streamed by decryption when an explicit symmetric key is provided.
	const maxMetadataSize = 16 << 20
	f := io.NewSectionReader(source, 0, size)

	var hdr Header
	if err := binary.Read(f, binary.LittleEndian, &hdr); err != nil {
		return nil, err
	}

	if string(hdr.Magic[:]) != "AEA1" {
		return nil, fmt.Errorf("invalid AEA header: found '%s' expected 'AEA1'", string(hdr.Magic[:]))
	}

	if hdr.AuthDataLength > maxMetadataSize {
		return nil, fmt.Errorf("AEA metadata exceeds %d bytes", maxMetadataSize)
	}
	if int64(hdr.AuthDataLength) > size-int64(binary.Size(hdr)) {
		return nil, fmt.Errorf("truncated AEA metadata: %w", io.ErrUnexpectedEOF)
	}
	metadata := make(Metadata)
	mdr := io.NewSectionReader(f, int64(binary.Size(hdr)), int64(hdr.AuthDataLength))

	// parse key-value pairs
	for remaining := hdr.AuthDataLength; remaining > 0; {
		if remaining < 4 {
			return nil, fmt.Errorf("truncated AEA metadata length: %w", io.ErrUnexpectedEOF)
		}
		var length uint32
		if err := binary.Read(mdr, binary.LittleEndian, &length); err != nil {
			return nil, err
		}
		remaining -= 4
		if length < 5 || length-4 > remaining {
			return nil, fmt.Errorf("invalid AEA metadata entry length %d", length)
		}
		keyval := make([]byte, length-4)
		if _, err := io.ReadFull(mdr, keyval); err != nil {
			return nil, err
		}
		remaining -= length - 4
		k, v, found := bytes.Cut(keyval, []byte{0x00})
		if !found {
			return nil, fmt.Errorf("invalid AEA metadata entry: missing key separator")
		}
		metadata[string(k)] = v
	}

	return metadata, nil
}
