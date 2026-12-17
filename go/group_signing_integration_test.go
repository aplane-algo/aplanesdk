// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

package aplane

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// liveGroupSigningKeyTypes sign once per group per account: the account's
// first transaction in a group carries the signature, and its later ones the
// bare program.
var liveGroupSigningKeyTypes = []string{"aplane.leansphincs-beta.v2", "aplane.slhdsa128s.v2"}

// A group-signing account on a real node: SendPayment sends a lone spend, and
// three of the account's transactions signed in one request pass the SDK's
// response checks with only the first carrying the signature, and confirm. A
// key type the signer does not list is skipped by name.
func TestIntegrationGroupSigningOnLocalNet(t *testing.T) {
	algodClient := liveLocalNet(t)
	client := liveSignerClient(t)
	defer client.Close()

	keyTypes, err := client.ListKeyTypes()
	if err != nil {
		t.Fatalf("list key types: %v", err)
	}
	for _, keyType := range liveGroupSigningKeyTypes {
		t.Run(keyType, func(t *testing.T) {
			if !hasKeyType(keyTypes, keyType) {
				t.Skipf("key type %s is not enabled at the signer (apadmin keytype enable %s)", keyType, keyType)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			before, err := client.GetStatus()
			if err != nil {
				t.Fatalf("get status: %v", err)
			}
			generated, err := client.GenerateKey(keyType, nil, "")
			if err != nil {
				t.Fatalf("generate %s: %v", keyType, err)
			}
			account := generated.Address
			t.Cleanup(func() {
				if err := client.DeleteKey(account); err != nil {
					t.Logf("cleanup delete %s failed: %v", account, err)
				}
			})
			waitForKeysetRevision(t, client, before.KeysetRevision, "group-signing generate")
			fundFromLocalNetKMD(t, algodClient, account, 1_000_000)

			result, err := client.SendPayment(ctx, algodClient, PaymentPrepParams{Sender: account, Receiver: account, Amount: 0}, nil)
			if err != nil {
				t.Fatalf("SendPayment() error = %v", err)
			}
			if result.Outcome != SendOutcomeConfirmed || result.OriginalCount != 1 || len(result.SignedGroup) != 8 {
				t.Fatalf("lone spend: outcome %v, %d of %d transactions the caller's", result.Outcome, result.OriginalCount, len(result.SignedGroup))
			}

			params, err := algodClient.SuggestedParams().Do(ctx)
			if err != nil {
				t.Fatalf("suggested params: %v", err)
			}
			txns := make([]types.Transaction, 3)
			for i := range txns {
				if txns[i], err = transaction.MakePaymentTxn(account, account, 0, []byte{'g', byte(i)}, "", params); err != nil {
					t.Fatal(err)
				}
			}
			signed, err := client.SignTransactions(txns, []string{account, account, account}, nil)
			if err != nil {
				t.Fatalf("sign three: %v", err)
			}
			if len(signed) != 8 {
				t.Fatalf("signed %d transactions for three of the account's, want 8 with the dummies", len(signed))
			}
			var raw bytes.Buffer
			var leader types.SignedTxn
			for i, blob := range signed {
				raw.Write(blob)
				if i >= len(txns) {
					continue
				}
				var stxn types.SignedTxn
				if err := msgpack.Decode(blob, &stxn); err != nil {
					t.Fatalf("decode transaction %d: %v", i+1, err)
				}
				if first := i == 0; first != (len(stxn.Lsig.Args) > 0) {
					t.Fatalf("transaction %d carries %d arguments; only the first should carry the signature", i+1, len(stxn.Lsig.Args))
				}
				if i == 0 {
					leader = stxn
				} else if !bytes.Equal(stxn.Lsig.Logic, leader.Lsig.Logic) {
					t.Fatalf("transaction %d carries another program", i+1)
				}
			}
			txID, err := algodClient.SendRawTransaction(raw.Bytes()).Do(ctx)
			if err != nil {
				t.Fatalf("submit three: %v", err)
			}
			if _, err := transaction.WaitForConfirmation(algodClient, txID, 10, ctx); err != nil {
				t.Fatalf("confirm three: %v", err)
			}
		})
	}
}
