// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

package aplane

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
	"gopkg.in/yaml.v3"
)

type liveSignerConfig struct {
	Endpoint struct {
		SignerPort int `yaml:"signer_port"`
	} `yaml:"endpoint"`
}

func liveSignerClient(t *testing.T) *SignerClient {
	t.Helper()

	if os.Getenv("APLANE_SDK_INTEGRATION") != "1" {
		t.Skip("set APLANE_SDK_INTEGRATION=1 to run live signer integration tests")
	}

	if host := strings.TrimSpace(os.Getenv("APLANE_SDK_SSH_HOST")); host != "" {
		client, err := ConnectSSH(host, liveRequiredEnv(t, "APLANE_SDK_SSH_KEY_PATH"), &SSHConnectOptions{
			SSHPort:        liveRequiredPort(t, "APLANE_SDK_SSH_PORT"),
			KnownHostsPath: liveRequiredEnv(t, "APLANE_SDK_KNOWN_HOSTS_PATH"),
		})
		if err != nil {
			t.Fatalf("connect to live signer over SSH: %v", err)
		}
		return client
	}

	baseURL := strings.TrimRight(os.Getenv("APLANE_SDK_SIGNER_URL"), "/")
	if baseURL == "" {
		port := liveSignerPort(t)
		baseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	}
	// A base URL names a caller-owned tunnel; the loopback REST port of a
	// signer answers only /health.
	return NewSignerClient(baseURL)
}

func liveRequiredEnv(t *testing.T, name string) string {
	t.Helper()
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		t.Fatalf("%s must be set when APLANE_SDK_SSH_HOST is set", name)
	}
	return value
}

func liveRequiredPort(t *testing.T, name string) int {
	t.Helper()
	value := liveRequiredEnv(t, name)
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		t.Fatalf("%s must be a valid TCP port, got %q", name, value)
	}
	return port
}

func liveSignerPort(t *testing.T) int {
	t.Helper()

	dataDir := os.Getenv("APSIGNER_DATA")
	if dataDir == "" {
		t.Fatal("APLANE_SDK_SIGNER_URL or APSIGNER_DATA must be set")
	}

	data, err := os.ReadFile(filepath.Join(dataDir, "config.yaml"))
	if err != nil {
		t.Fatalf("failed to read signer config: %v", err)
	}

	var cfg liveSignerConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("failed to parse signer config: %v", err)
	}
	if cfg.Endpoint.SignerPort == 0 {
		t.Fatal("endpoint.signer_port not set in signer config")
	}
	return cfg.Endpoint.SignerPort
}

func TestIntegrationLiveSignerEd25519Workflow(t *testing.T) {
	const keyType = "native.ed25519"
	client := liveSignerClient(t)
	defer client.Close()

	healthy, err := client.Health()
	if err != nil {
		t.Fatalf("health check failed: %v", err)
	}
	if !healthy {
		t.Fatal("signer is not healthy")
	}

	before, err := client.GetStatus()
	if err != nil {
		t.Fatalf("get identity before generate: %v", err)
	}
	if before.SignerLocked {
		t.Fatalf("signer is not ready: state=%s locked=%v", before.State, before.SignerLocked)
	}

	keyTypes, err := client.ListKeyTypes()
	if err != nil {
		t.Fatalf("list key types: %v", err)
	}
	if !hasKeyType(keyTypes, keyType) {
		t.Fatalf("key type %q not advertised by signer", keyType)
	}

	generated, err := client.GenerateKey(keyType, map[string]string{}, "")
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	address := generated.Address
	if address == "" {
		t.Fatal("generated key returned empty address")
	}

	cleanup := true
	defer func() {
		if cleanup {
			if err := client.DeleteKey(address); err != nil {
				t.Logf("cleanup delete key %s failed: %v", address, err)
			}
		}
	}()

	afterGenerate := waitForKeysetRevision(t, client, before.KeysetRevision, "generate")

	keys, err := client.ListKeys(true)
	if err != nil {
		t.Fatalf("list keys after generate: %v", err)
	}
	if !hasKey(keys, address) {
		t.Fatalf("generated key %s was not returned by list keys", address)
	}

	txn, err := selfPaymentTxn(address)
	if err != nil {
		t.Fatalf("build self-payment txn: %v", err)
	}
	signed, err := client.SignTransaction(txn, address, nil)
	if err != nil {
		t.Fatalf("sign transaction: %v", err)
	}
	if len(signed) == 0 || len(signed[0]) == 0 {
		t.Fatal("signed transaction is empty")
	}

	if err := client.DeleteKey(address); err != nil {
		t.Fatalf("delete key: %v", err)
	}
	cleanup = false

	waitForKeysetRevision(t, client, afterGenerate.KeysetRevision, "delete")

	keys, err = client.ListKeys(true)
	if err != nil {
		t.Fatalf("list keys after delete: %v", err)
	}
	if hasKey(keys, address) {
		t.Fatalf("deleted key %s was still returned by list keys", address)
	}
}

// The signer deletes a key only over the connection that created it. A second
// client with the same SSH key is another connection, and is refused.
func TestIntegrationDeleteNeedsTheCreatingConnection(t *testing.T) {
	creator := liveSignerClient(t)
	defer creator.Close()
	if strings.TrimSpace(os.Getenv("APLANE_SDK_SSH_HOST")) == "" {
		t.Skip("needs APLANE_SDK_SSH_HOST: two clients of one tunnel share its connection")
	}
	other := liveSignerClient(t)
	defer other.Close()

	generated, err := creator.GenerateKey("native.ed25519", nil, "")
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	address := generated.Address
	deleted := false
	defer func() {
		if !deleted {
			if err := creator.DeleteKey(address); err != nil {
				t.Logf("cleanup delete key %s failed: %v", address, err)
			}
		}
	}()

	err = other.DeleteKey(address)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || apiErr.Code != ErrCodeKeyDeleteRefused {
		t.Fatalf("delete over a second connection = %v, want %s", err, ErrCodeKeyDeleteRefused)
	}
	keys, err := creator.ListKeys(true)
	if err != nil {
		t.Fatalf("list keys after the refusal: %v", err)
	}
	if !hasKey(keys, address) {
		t.Fatalf("key %s is gone after a refused deletion", address)
	}

	if err := creator.DeleteKey(address); err != nil {
		t.Fatalf("delete over the creating connection: %v", err)
	}
	deleted = true
	keys, err = creator.ListKeys(true)
	if err != nil {
		t.Fatalf("list keys after delete: %v", err)
	}
	if hasKey(keys, address) {
		t.Fatalf("deleted key %s was still returned by list keys", address)
	}
}

func TestIntegrationNativeFalconSigning(t *testing.T) {
	const keyType = "native.falcon1024"
	client := liveSignerClient(t)
	defer client.Close()

	keyTypes, err := client.ListKeyTypes()
	if err != nil {
		t.Fatalf("list key types: %v", err)
	}
	if !hasKeyType(keyTypes, keyType) {
		t.Fatalf("key type %q not advertised by signer", keyType)
	}

	before, err := client.GetStatus()
	if err != nil {
		t.Fatalf("get identity before native Falcon generate: %v", err)
	}
	generated, err := client.GenerateKey(keyType, map[string]string{}, "")
	if err != nil {
		t.Fatalf("generate native Falcon key: %v", err)
	}
	address := generated.Address
	if address == "" {
		t.Fatal("generated native Falcon key returned empty address")
	}
	cleanup := true
	defer func() {
		if cleanup {
			if err := client.DeleteKey(address); err != nil {
				t.Logf("cleanup delete native Falcon key %s failed: %v", address, err)
			}
		}
	}()

	afterGenerate := waitForKeysetRevision(t, client, before.KeysetRevision, "native Falcon generate")
	txn, err := selfPaymentTxn(address)
	if err != nil {
		t.Fatalf("build native Falcon self-payment: %v", err)
	}
	signed, err := client.SignTransaction(txn, address, nil)
	if err != nil {
		t.Fatalf("sign native Falcon transaction: %v", err)
	}
	// A native Falcon account needs no resource dummies, so the signed group
	// is the transaction alone.
	if len(signed) != 1 {
		t.Fatalf("signer returned %d transaction(s) for a native Falcon spend, want 1", len(signed))
	}
	assertNativeFalconEnvelope(t, signed[0])

	if err := client.DeleteKey(address); err != nil {
		t.Fatalf("delete native Falcon key: %v", err)
	}
	cleanup = false
	waitForKeysetRevision(t, client, afterGenerate.KeysetRevision, "native Falcon delete")
}

// A LogicSig account's real response passes the SDK's checks. The signer
// raises the fee, appends resource dummies and groups them, and signs with
// the account's program; the SDK verifies all of that, so this is the live
// check that its rules accept what the signer really returns.
func TestIntegrationLogicSigAccountSigning(t *testing.T) {
	const keyType = "aplane.falcon1024.v1"
	client := liveSignerClient(t)
	defer client.Close()

	keyTypes, err := client.ListKeyTypes()
	if err != nil {
		t.Fatalf("list key types: %v", err)
	}
	if !hasKeyType(keyTypes, keyType) {
		t.Skipf("the signer does not offer %s", keyType)
	}
	before, err := client.GetStatus()
	if err != nil {
		t.Fatalf("get identity before LogicSig generate: %v", err)
	}
	generated, err := client.GenerateKey(keyType, map[string]string{"rekey_authority": "spending_key"}, "")
	if err != nil {
		t.Fatalf("generate LogicSig account: %v", err)
	}
	address := generated.Address
	defer func() {
		if err := client.DeleteKey(address); err != nil {
			t.Logf("cleanup delete LogicSig account %s failed: %v", address, err)
		}
	}()
	waitForKeysetRevision(t, client, before.KeysetRevision, "LogicSig generate")

	txn, err := selfPaymentTxn(address)
	if err != nil {
		t.Fatalf("build self-payment: %v", err)
	}
	single, err := client.SignTransactions([]types.Transaction{txn}, []string{address}, nil)
	if err != nil {
		t.Fatalf("sign one LogicSig transaction: %v", err)
	}
	if len(single) < 2 {
		t.Fatalf("signer returned %d transaction(s); a Falcon LogicSig account needs resource dummies", len(single))
	}
	var first types.SignedTxn
	if err := msgpack.Decode(single[0], &first); err != nil {
		t.Fatalf("decode signed transaction: %v", err)
	}
	if len(first.Lsig.Logic) == 0 {
		t.Fatal("the position is not signed by a LogicSig")
	}

	second := txn
	second.Note = []byte("second")
	pair, err := client.SignTransactions([]types.Transaction{txn, second}, []string{address, address}, nil)
	if err != nil {
		t.Fatalf("sign two LogicSig transactions: %v", err)
	}
	if len(pair) < 3 {
		t.Fatalf("signer returned %d transaction(s) for two, want dummies as well", len(pair))
	}
}

func assertNativeFalconEnvelope(t *testing.T, signed []byte) {
	t.Helper()
	var envelope struct {
		PQsig struct {
			Scheme    [2]byte `codec:"sch"`
			Salt      uint8   `codec:"slt"`
			PublicKey []byte  `codec:"pk"`
			Signature []byte  `codec:"sig"`
		} `codec:"pqsig"`
		Txn types.Transaction `codec:"txn"`
	}
	if err := msgpack.NewLenientDecoder(bytes.NewReader(signed)).Decode(&envelope); err != nil {
		t.Fatalf("decode native Falcon signed envelope: %v", err)
	}
	if envelope.PQsig.Scheme != [2]byte{'f', '1'} {
		t.Fatalf("native Falcon PQ scheme = %q, want f1", envelope.PQsig.Scheme[:])
	}
	if len(envelope.PQsig.PublicKey) == 0 {
		t.Fatal("native Falcon envelope has empty public key")
	}
	if len(envelope.PQsig.Signature) == 0 {
		t.Fatal("native Falcon envelope has empty signature")
	}
}

func TestAssertNativeFalconEnvelopeAllowsAdditionalEnvelopeMembers(t *testing.T) {
	var envelope struct {
		PQsig struct {
			Scheme    [2]byte `codec:"sch"`
			Salt      uint8   `codec:"slt"`
			PublicKey []byte  `codec:"pk"`
			Signature []byte  `codec:"sig"`
		} `codec:"pqsig"`
		Txn      types.Transaction `codec:"txn"`
		AuthAddr types.Address     `codec:"sgnr"`
	}
	envelope.PQsig.Scheme = [2]byte{'f', '1'}
	envelope.PQsig.PublicKey = []byte{1}
	envelope.PQsig.Signature = []byte{2}
	envelope.Txn.Type = types.PaymentTx
	envelope.AuthAddr[31] = 3

	assertNativeFalconEnvelope(t, msgpack.Encode(envelope))
}

func TestIntegrationEndpointRegistryConnection(t *testing.T) {
	if os.Getenv("APLANE_SDK_INTEGRATION") != "1" {
		t.Skip("set APLANE_SDK_INTEGRATION=1 to run live signer integration tests")
	}
	dataDir := os.Getenv("APCLIENT_DATA")
	if dataDir == "" {
		t.Skip("APCLIENT_DATA is not set")
	}
	if _, err := os.Stat(filepath.Join(dataDir, ClientEndpointsFile)); err != nil {
		t.Skip("APCLIENT_DATA/endpoints.yaml is not available")
	}
	client, err := FromEnv(&FromEnvOptions{DataDir: dataDir})
	if err != nil {
		t.Fatalf("connect through endpoints.yaml: %v", err)
	}
	defer client.Close()
	healthy, err := client.Health()
	if err != nil || !healthy {
		t.Fatalf("endpoint-routed health check: healthy=%v err=%v", healthy, err)
	}
}

func selfPaymentTxn(address string) (types.Transaction, error) {
	genesisHashText := strings.TrimSpace(os.Getenv("APLANE_INTEGRATION_GENESIS_HASH"))
	if genesisHashText == "" {
		genesisHashText = "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI="
	}
	genesisID := strings.TrimSpace(os.Getenv("APLANE_INTEGRATION_GENESIS_ID"))
	if genesisID == "" {
		genesisID = "testnet-v1.0"
	}
	genesisHash, err := base64.StdEncoding.DecodeString(genesisHashText)
	if err != nil {
		return types.Transaction{}, fmt.Errorf("decode APLANE_INTEGRATION_GENESIS_HASH: %w", err)
	}
	if len(genesisHash) != len(types.Digest{}) {
		return types.Transaction{}, fmt.Errorf("APLANE_INTEGRATION_GENESIS_HASH decodes to %d bytes, want %d", len(genesisHash), len(types.Digest{}))
	}
	params := types.SuggestedParams{
		Fee:             1000,
		GenesisID:       genesisID,
		GenesisHash:     genesisHash,
		FirstRoundValid: 1,
		LastRoundValid:  1000,
		FlatFee:         true,
	}
	return transaction.MakePaymentTxn(address, address, 0, nil, "", params)
}

func TestIntegrationSelfPaymentTxnUsesConfiguredNetwork(t *testing.T) {
	t.Setenv("APLANE_INTEGRATION_GENESIS_ID", "fnet-v1")
	t.Setenv("APLANE_INTEGRATION_GENESIS_HASH", "kUt08LxeVAAGHnh4JoAoAMM9ql/hBwSoiFtlnKNeOxA=")
	address := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
	txn, err := selfPaymentTxn(address)
	if err != nil {
		t.Fatal(err)
	}
	if txn.GenesisID != "fnet-v1" || base64.StdEncoding.EncodeToString(txn.GenesisHash[:]) != "kUt08LxeVAAGHnh4JoAoAMM9ql/hBwSoiFtlnKNeOxA=" {
		t.Fatalf("configured network = %q/%q", txn.GenesisID, base64.StdEncoding.EncodeToString(txn.GenesisHash[:]))
	}
}

func hasKeyType(keyTypes []KeyTypeInfo, keyType string) bool {
	for _, item := range keyTypes {
		if item.KeyType == keyType {
			return true
		}
	}
	return false
}

func hasKey(keys []KeyInfo, address string) bool {
	for _, key := range keys {
		if key.Address == address {
			return true
		}
	}
	return false
}

func waitForKeysetRevision(t *testing.T, client *SignerClient, previous uint64, action string) *StatusResponse {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	var last *StatusResponse
	var lastErr error
	for time.Now().Before(deadline) {
		identity, err := client.GetStatus()
		if err == nil {
			last = identity
			if identity.KeysetRevision > previous {
				return identity
			}
		} else {
			lastErr = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("get identity after %s: %v", action, lastErr)
	}
	if last == nil {
		t.Fatalf("identity was unavailable after %s", action)
	}
	t.Fatalf("keyset revision did not advance after %s: before=%d after=%d", action, previous, last.KeysetRevision)
	return nil
}
