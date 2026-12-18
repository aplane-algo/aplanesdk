// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

package aplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

func writeCodedError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorResponse{Error: message, Code: code})
}

func TestListKeys_ForbiddenCodeIsNotLocked(t *testing.T) {
	client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		writeCodedError(w, 403, ErrCodeForbidden, "identity decommissioned: default")
	})
	defer server.Close()

	_, err := client.ListKeys(true)
	if err == ErrSignerLocked {
		t.Fatal("403 with forbidden code misclassified as locked")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got: %v", err)
	}
	if apiErr.Code != ErrCodeForbidden || apiErr.StatusCode != 403 {
		t.Fatalf("APIError = %+v, want forbidden 403", apiErr)
	}
}

func TestListKeys_LockedCodeIsLocked(t *testing.T) {
	client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		writeCodedError(w, 403, ErrCodeLocked, "signer is locked")
	})
	defer server.Close()

	_, err := client.ListKeys(true)
	if err != ErrSignerLocked {
		t.Fatalf("expected ErrSignerLocked, got: %v", err)
	}
}

func TestGenerateKey_ForbiddenCodeIsNotLocked(t *testing.T) {
	client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		writeCodedError(w, 403, ErrCodeForbidden, "key generation not allowed for node role")
	})
	defer server.Close()

	_, err := client.GenerateKey("native.ed25519", nil, "")
	if err == ErrSignerLocked {
		t.Fatal("403 with forbidden code misclassified as locked")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got: %v", err)
	}
	if apiErr.Code != ErrCodeForbidden {
		t.Fatalf("APIError code = %q, want forbidden", apiErr.Code)
	}
}

func TestSign_LockedCodeIsLocked(t *testing.T) {
	client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		writeCodedError(w, 403, ErrCodeLocked, "signer is locked")
	})
	defer server.Close()

	txn := types.Transaction{Type: types.PaymentTx}
	_, err := client.SignTransaction(txn, sdkTestAddress(0xA0), nil)
	if err != ErrSignerLocked {
		t.Fatalf("expected ErrSignerLocked, got: %v", err)
	}
}

func TestSign_ForbiddenCodeIsRejected(t *testing.T) {
	client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		writeCodedError(w, 403, ErrCodeForbidden, "policy engine rejected request")
	})
	defer server.Close()

	txn := types.Transaction{Type: types.PaymentTx}
	_, err := client.SignTransaction(txn, sdkTestAddress(0xA0), nil)
	if err != ErrSigningRejected {
		t.Fatalf("expected ErrSigningRejected, got: %v", err)
	}
}

// rekey_target_not_valid is a 403 the SDK knows by its code. Like every 403
// code but locked and forbidden, it is returned as an *APIError that keeps the
// code, so a caller can branch on it; it is not an operator rejection.
func TestRekeyTargetNotValidCodeIsKeptOnAPIError(t *testing.T) {
	const message = "transaction 0: rekey_target_not_valid: cannot rekey to ADDR: this signer holds its aplane key (aplane.htlc.v1), which is not a valid rekey target (valid_rekey_target: false)"
	handler := func(w http.ResponseWriter, r *http.Request) {
		writeCodedError(w, http.StatusForbidden, ErrCodeRekeyTargetNotValid, message)
	}
	check := func(t *testing.T, err error) {
		t.Helper()
		if errors.Is(err, ErrSigningRejected) || errors.Is(err, ErrSignerLocked) || errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("rekey_target_not_valid misclassified as a sentinel: %v", err)
		}
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *APIError, got: %v", err)
		}
		if apiErr.Code != ErrCodeRekeyTargetNotValid || apiErr.StatusCode != http.StatusForbidden || apiErr.Message != message {
			t.Fatalf("APIError = %+v, want rekey_target_not_valid 403 with the signer's message", apiErr)
		}
	}
	t.Run("sign", func(t *testing.T) {
		client, server := newTestClient(handler)
		defer server.Close()
		_, err := client.SignTransaction(types.Transaction{Type: types.PaymentTx}, sdkTestAddress(0xA0), nil)
		check(t, err)
	})
	t.Run("components", func(t *testing.T) {
		client, server := newTestClient(handler)
		defer server.Close()
		_, err := client.RequestComponents(ComponentRequest{
			GroupBytesHex: []string{"5458aa"},
			Targets:       []ComponentTarget{{TargetIndex: 0, Kind: ComponentTargetKindCosigner}},
		})
		check(t, err)
	})
}

// label_in_use is a 409 the SDK knows by its code, from a generation and from
// its preparation alike. It is returned as an *APIError that keeps the code,
// so a caller can list the keys before choosing another label.
func TestLabelInUseCodeIsKeptOnAPIError(t *testing.T) {
	const message = `label "treasury" is in use by another aplane key`
	handler := func(w http.ResponseWriter, r *http.Request) {
		writeCodedError(w, http.StatusConflict, ErrCodeLabelInUse, message)
	}
	check := func(t *testing.T, err error) {
		t.Helper()
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *APIError, got: %v", err)
		}
		if apiErr.Code != ErrCodeLabelInUse || apiErr.StatusCode != http.StatusConflict || apiErr.Message != message {
			t.Fatalf("APIError = %+v, want label_in_use 409 with the signer's message", apiErr)
		}
	}
	t.Run("generate", func(t *testing.T) {
		client, server := newTestClient(handler)
		defer server.Close()
		_, err := client.GenerateKey("native.ed25519", nil, "treasury")
		check(t, err)
	})
	t.Run("prepare", func(t *testing.T) {
		client, server := newTestClient(handler)
		defer server.Close()
		_, err := client.PrepareGenerateKey("native.ed25519", nil, "treasury")
		check(t, err)
	})
}

// policy_snapshot_changed, asset_in_set and rate_limited are codes the SDK
// knows: each is returned as an *APIError that keeps the code and the
// signer's message, so a caller can read the context again, skip an asset
// the set already has, or retry a lookup later.
func TestPolicyAndLookupCodesAreKeptOnAPIError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		code   string
		call   func(*SignerClient) error
	}{
		{"policy snapshot changed", http.StatusConflict, ErrCodePolicySnapshotChanged, func(c *SignerClient) error {
			_, err := c.GetDefaultPolicy(strings.Repeat("3", 64))
			return err
		}},
		{"asset in set", http.StatusConflict, ErrCodeAssetInSet, func(c *SignerClient) error {
			_, err := c.LookupAsset("mainnet", 31566704)
			return err
		}},
		{"rate limited", http.StatusTooManyRequests, ErrCodeRateLimited, func(c *SignerClient) error {
			_, err := c.LookupAsset("testnet", 12345)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const message = "refused by the signer"
			client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
				writeCodedError(w, tc.status, tc.code, message)
			})
			defer server.Close()
			var apiErr *APIError
			if err := tc.call(client); !errors.As(err, &apiErr) {
				t.Fatalf("expected *APIError, got: %v", err)
			}
			if apiErr.Code != tc.code || apiErr.StatusCode != tc.status || apiErr.Message != message {
				t.Fatalf("APIError = %+v, want %s %d with the signer's message", apiErr, tc.code, tc.status)
			}
		})
	}
}

func TestRequestComponents_CosignerKeyOnDenyAllDefaultIsRejected(t *testing.T) {
	witnessKeyID := strings.Repeat("A", 52)
	calls := 0
	client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/sign/component" {
			t.Errorf("request = %s %s, want POST /sign/component", r.Method, r.URL.Path)
		}
		writeCodedError(w, http.StatusForbidden, ErrCodeForbidden,
			"cosigner policy rejected request: txn 1: [transaction_type:pay] pay transactions are rejected by policy")
	})
	defer server.Close()

	response, err := client.RequestComponents(ComponentRequest{
		GroupBytesHex: []string{"5458aa"},
		Targets: []ComponentTarget{{
			TargetIndex:  0,
			Kind:         ComponentTargetKindCosigner,
			ComponentKey: witnessKeyID,
		}},
	})
	if !errors.Is(err, ErrSigningRejected) {
		t.Fatalf("expected ErrSigningRejected for missing cosigner policy, got: %v", err)
	}
	if response != nil {
		t.Fatalf("expected no component response, got: %+v", response)
	}
	if calls != 1 {
		t.Fatalf("requests = %d, want one component request without retry", calls)
	}
}

func TestGenericErrorCarriesAPIErrorCode(t *testing.T) {
	client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		writeCodedError(w, 500, ErrCodeCacheRefresh, "failed to refresh signer key cache")
	})
	defer server.Close()

	txn := types.Transaction{Type: types.PaymentTx}
	_, err := client.PlanGroup([]types.Transaction{txn}, []string{sdkTestAddress(0xA0)}, nil, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got: %v", err)
	}
	if apiErr.Code != ErrCodeCacheRefresh || apiErr.StatusCode != 500 {
		t.Fatalf("APIError = %+v, want cache_refresh 500", apiErr)
	}
	want := "plan failed (500): failed to refresh signer key cache"
	if apiErr.Error() != want {
		t.Fatalf("Error() = %q, want %q", apiErr.Error(), want)
	}
}

func requireUncodedAPIError(t *testing.T, err error, status int) {
	t.Helper()
	if errors.Is(err, ErrSignerLocked) || errors.Is(err, ErrSigningRejected) || errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("uncoded %d error misclassified as a sentinel: %v", status, err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got: %v", err)
	}
	if apiErr.Code != "" || apiErr.StatusCode != status {
		t.Fatalf("APIError = %+v, want empty code with status %d", apiErr, status)
	}
}

func TestForbiddenWithoutCodeIsGenericAPIError(t *testing.T) {
	for _, body := range []string{"", "forbidden"} {
		handler := func(w http.ResponseWriter, r *http.Request) {
			if body == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			writeCodedError(w, http.StatusForbidden, "", body)
		}
		t.Run("keys/"+body, func(t *testing.T) {
			client, server := newTestClient(handler)
			defer server.Close()
			result, err := client.GetKeysResponseWithContext(context.Background())
			if result != nil {
				t.Fatalf("result = %+v, want nil", result)
			}
			requireUncodedAPIError(t, err, http.StatusForbidden)
		})
		t.Run("generate/"+body, func(t *testing.T) {
			client, server := newTestClient(handler)
			defer server.Close()
			_, err := client.GenerateKey("native.ed25519", nil, "")
			requireUncodedAPIError(t, err, http.StatusForbidden)
		})
		t.Run("sign/"+body, func(t *testing.T) {
			client, server := newTestClient(handler)
			defer server.Close()
			_, err := client.SignTransaction(types.Transaction{Type: types.PaymentTx}, sdkTestAddress(0xA0), nil)
			requireUncodedAPIError(t, err, http.StatusForbidden)
		})
		t.Run("components/"+body, func(t *testing.T) {
			client, server := newTestClient(handler)
			defer server.Close()
			_, err := client.RequestComponents(ComponentRequest{
				GroupBytesHex: []string{"5458aa"},
				Targets:       []ComponentTarget{{TargetIndex: 0, Kind: ComponentTargetKindCosigner}},
			})
			requireUncodedAPIError(t, err, http.StatusForbidden)
		})
	}
}

func TestNotFoundMessageWithoutCodeIsNotKeyNotFound(t *testing.T) {
	uncoded := &APIError{StatusCode: http.StatusNotFound, Message: "key not found"}
	if errors.Is(uncoded, ErrKeyNotFound) {
		t.Fatal("empty-code not-found message must not map to ErrKeyNotFound")
	}
	coded := &APIError{StatusCode: http.StatusNotFound, Code: ErrCodeNotFound, Message: "key not found"}
	if !errors.Is(coded, ErrKeyNotFound) {
		t.Fatal("not_found code must map to ErrKeyNotFound")
	}

	client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		writeCodedError(w, http.StatusNotFound, "", "key not found")
	})
	defer server.Close()
	_, err := client.PlanGroup([]types.Transaction{{Type: types.PaymentTx}}, []string{sdkTestAddress(0xA0)}, nil, nil)
	requireUncodedAPIError(t, err, http.StatusNotFound)
}

// A code is kept only beside a message that is not blank: a locked code with
// a whitespace message is not a locked signer. A JSON error body that is not
// an object has no code either.
func TestErrorCodeNeedsAMessage(t *testing.T) {
	for name, body := range map[string]string{
		"blank message":   `{"error":"   ","code":"locked"}`,
		"newline message": `{"error":"\n","code":"locked"}`,
		"empty message":   `{"error":"","code":"locked"}`,
		"array body":      `["locked"]`,
		"string body":     `"locked"`,
	} {
		t.Run(name, func(t *testing.T) {
			client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(body))
			})
			defer server.Close()
			result, err := client.GetKeysResponseWithContext(context.Background())
			if result != nil {
				t.Fatalf("result = %+v, want nil", result)
			}
			requireUncodedAPIError(t, err, http.StatusForbidden)
		})
	}
	client, server := newTestClient(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":" signer is locked ","code":"locked"}`))
	})
	defer server.Close()
	if result, err := client.GetKeysResponseWithContext(context.Background()); err != nil || !result.Locked {
		t.Fatalf("GetKeysResponseWithContext() = %+v, %v; want the locked code kept beside a padded message", result, err)
	}
}
