# APlane Go SDK

Go SDK for signing Algorand transactions via apsigner.

SDK package versions are tracked independently across languages. Use the compatibility notes in each release rather than assuming Go, Python, and TypeScript package versions will match exactly.

The native-Falcon SDK release line requires an APlane signer release after
`v0.35.0`; see [`docs/COMPATIBILITY.md`](../docs/COMPATIBILITY.md).

## Installation

```bash
go get github.com/aplane-algo/aplanesdk/go
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/aplane-algo/aplanesdk/go"
)

func main() {
	dataDir, err := aplane.ResolveDataDir("")
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := aplane.LoadConfig(dataDir)
	if err != nil {
		log.Fatal(err)
	}

	// Connect to signer
	client, err := aplane.FromEnv(&aplane.FromEnvOptions{DataDir: dataDir})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	// Build transaction with go-algorand-sdk
	algodClient, err := cfg.NewAlgodClient(cfg.Network)
	if err != nil {
		log.Fatal(err)
	}
	params, _ := algodClient.SuggestedParams().Do(context.Background())

	txn, _ := transaction.MakePaymentTxn(
		"SENDER_ADDRESS",
		"RECEIVER_ADDRESS",
		1000000, // 1 ALGO
		nil, "", params,
	)

	// Sign via apsigner (waits for operator approval). The result is the
	// signed group: this transaction first, then any resource dummies the
	// signer appended.
	signed, err := client.SignTransaction(txn, "", nil)
	if err != nil {
		log.Fatal(err)
	}

	// Submit the whole group and wait for confirmation with the SDK: a
	// SendResult, or a *SubmissionError that keeps the signed group.
	result, err := client.SubmitSignedGroup(context.Background(), algodClient, signed, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Confirmed %s in round %d\n", result.TxIDs[0], result.ConfirmedRound)

	// Or submit and wait with go-algorand-sdk's own calls instead:
	//   txid, err := algodClient.SendRawTransaction(bytes.Join(signed, nil)).Do(ctx)
	//   info, err := transaction.WaitForConfirmation(algodClient, txid, 10, ctx)
}
```

## Connection Methods

The Go SDK supports two connection styles:

- managed signer connections through `ConnectSSH(...)` or `FromEnv(...)`
- caller-owned transport via `NewSignerClient(...)`, optionally combined with `SetHTTPClient(...)`

The client's enrolled SSH key is its only credential. There is no API token:
the signer authenticates the SSH connection and attributes every request on
it to that key.

### Remote Connection via SSH

Connect to apsigner on a remote machine through an SSH tunnel:

```go
client, err := aplane.ConnectSSH(
	"signer.example.com",
	"~/aplane/apclient/.ssh/id_ed25519",
	&aplane.SSHConnectOptions{
		SSHPort:         1127,   // default
		Timeout:         30,     // optional explicit shorter request timeout
		SSHSetupTimeout: 60 * time.Second,
		KnownHostsPath:  "~/aplane/apclient/.ssh/known_hosts",
	},
)
if err != nil {
	log.Fatal(err)
}
defer client.Close()
```

TCP dialing and SSH authentication share a separate 60-second setup deadline.
Override it with `SSHSetupTimeout`; use `ConnectSSHWithContext` or
`FromEnvWithContext` for caller cancellation. Established tunnels detach from
the setup deadline and remain active until `Close`.

**Note**: SSH uses the fixed non-secret username `aplane` and public-key
authentication only. A key the signer has not enrolled (or has revoked) fails
the handshake with `aplane.ErrNotEnrolled`.

### Enrolling the Client Key

A new client key must be enrolled once. `RequestEnrollment` opens a
`enroll` SSH session and returns at once with an
`EnrollmentResult`: `Pending` is true when the request was queued for the
operator to approve later in `apadmin` (the normal outcome), false when the
key was already enrolled. `Fingerprint` is the key's SHA256 fingerprint, which
the operator sees. Nothing is stored on the client; connect once the operator
has approved (until then the handshake fails with `aplane.ErrNotEnrolled`):

```go
result, err := aplane.RequestEnrollment(
	"signer.example.com",
	"~/aplane/apclient/.ssh/id_ed25519",
	"ci-runner", // optional display label shown to the operator
	&aplane.EnrollmentOptions{KnownHostsPath: "~/aplane/apclient/.ssh/known_hosts"},
)
if err == nil && result.Pending {
	fmt.Printf("key %s queued; have the operator approve it in apadmin\n", result.Fingerprint)
}
```

`RequestEnrollmentFromEnv` does the same for an endpoint selected from
`endpoints.yaml` (the default signer, or `FromEnvOptions.Endpoint`). A refused
request (for example, a full enrollment queue) returns an error wrapping
`aplane.ErrEnrollment`. The same enrollment can be done from `apshell` with
`enroll`.

### Environment-Based Connection

Load configuration from a data directory:

```go
// Reads APCLIENT_DATA from the environment (errors if unset)
client, err := aplane.FromEnv(nil)

// Or specify the data directory explicitly
client, err := aplane.FromEnv(&aplane.FromEnvOptions{
	DataDir: "~/aplane/apclient",
})
```

Data directory structure (installer default: `~/aplane/apclient`):
```
<data_dir>/
  config.yaml          # Network and algod settings
  endpoints.yaml       # Signer and cosigner routing
  .ssh/
    id_ed25519         # SSH key: the client's credential
    known_hosts        # Trusted signer host keys
```

Example `endpoints.yaml`:
```yaml
schema_version: 2
endpoints:
  primary:
    role: signer
    url: ssh://signer.example.com:1127
    identity_file: .ssh/id_ed25519
    known_hosts_path: .ssh/known_hosts
```

Select a named endpoint or explicitly allow first-use trust for one call:

```go
client, err := aplane.FromEnv(&aplane.FromEnvOptions{
	Endpoint:        "cosigner.qa",
	TrustOnFirstUse: true,
})
```

### Caller-Owned Transport

If your application already owns the SSH tunnel to the signer, build the
signer client directly from its local base URL. The signer attributes the
requests to the key that opened the tunnel; the loopback REST port of a
signer answers only `/health`:

```go
client := aplane.NewSignerClient("http://localhost:11270")
client.SetHTTPClient(&http.Client{Timeout: 30 * time.Second})
defer client.Close()
```

This mode is intended for advanced callers that already control the connection
path to `apsigner`. If you set `http.Client.Timeout`, it is a hard cap on
every request, including approval-backed signing; the SDK cannot extend a
caller-owned transport timeout. On a `ConnectSSH` or `FromEnv` client,
`SetHTTPClient` keeps the tunnel's transport and ignores your client's
`Transport`.

## API Reference

### SignerClient

#### `Health() (bool, error)`

Check if signer is reachable.

```go
healthy, err := client.Health()
```

#### `GetStatus() (*StatusResponse, error)`

Fetch authenticated signer status. This endpoint works while the signer is
locked and exposes `KeysetRevision`, `ApprovalWaitSeconds`, and persistent
operator-facing `Warnings`.

```go
status, err := client.GetStatus()
if err != nil {
	log.Fatal(err)
}
fmt.Println(status.State, status.KeysetRevision, status.Warnings)
```

`KeysetRevision` is process-local and useful for deciding when to refresh
`/keys`; it is not a durable storage version. `ApprovalWaitSeconds` is used by
the SDK to size `/sign` deadlines. Display non-empty `Warnings` to operators;
they report persistent health conditions that require attention.

#### `ListKeys(refresh bool) ([]KeyInfo, error)`

List available signing keys.

`KeyInfo.LogicSigResources` publishes independent program-byte,
argument-byte, and maximum-opcode-cost demand by authorization path.

```go
keys, err := client.ListKeys(false)
for _, key := range keys {
	fmt.Printf("%s [%s]\n", key.Address, key.KeyType)
}
```

#### `SignTransaction(txn, authAddress, lsigArgs) ([][]byte, error)`

Sign a single transaction. Returns the signed group, as `SignTransactions`
does: the first entry is your transaction, and any further entries are
resource dummies the signer appended. The whole list is what must be
submitted; see [Submitting a signed group](#submitting-a-signed-group).

```go
// Basic signing
signed, err := client.SignTransaction(txn, "", nil)

// Rekeyed account
signed, err := client.SignTransaction(txn, "AUTH_KEY_ADDRESS", nil)

// Generic LogicSig with runtime args
signed, err := client.SignTransaction(
	txn,
	hashlockAddress,
	aplane.LsigArgs{"preimage": preimageBytes},
)
```

#### `SignTransactions(txns, authAddresses, lsigArgsMap) ([][]byte, error)`

Sign multiple transactions as a group. Returns the signed group: one
canonical msgpack-encoded signed transaction per entry, in group order, the
resource dummies the signer appended included. These are the bytes
go-algorand-sdk's own signers return.

**Important**: Do NOT pre-assign group IDs. The server computes the group ID.

```go
signed, err := client.SignTransactions(
	[]types.Transaction{txn1, txn2},
	[]string{authAddr1, authAddr2},
	nil,
)
```

`SignTransactionsWithOptions` returns the same, with passthrough positions
from `SignOptions.Passthrough` (signed transaction bytes) included.

#### Submitting a signed group

Submit what a `Sign*` call returned in either of two ways. `SubmitSignedGroup`
submits and waits, and returns a `SendResult` or a `*SubmissionError` that
keeps the signed group. Or use go-algorand-sdk's own calls, with the entries
joined in order into the bytes `SendRawTransaction` takes:

```go
// With the SDK.
result, err := client.SubmitSignedGroup(ctx, algodClient, signed, nil)

// With go-algorand-sdk.
txid, err := algodClient.SendRawTransaction(bytes.Join(signed, nil)).Do(ctx)
info, err := transaction.WaitForConfirmation(algodClient, txid, 10, ctx)
```

#### `GetKeysResponseWithContext(ctx) (*KeysResult, error)`

Fetch the raw `/keys` response plus local locked-state reporting. `Locked` is
derived from a locked-signer HTTP response and is not part of the `/keys` JSON
payload.

Each key's `address` is kept exactly as the signer sent it and is matched by
its exact text. A witness key's row carries its Witness Key ID there, not an
Algorand address. An answer that spells an Algorand address non-canonically
(the same 36 bytes and checksum, other text) is refused whole, since a lookup
by the canonical address would never find that key.

```go
keysResp, err := client.GetKeysResponseWithContext(ctx)
if err != nil {
	log.Fatal(err)
}
if keysResp.Locked {
	log.Fatal("signer is locked")
}
```

#### `PlanRequestsWithContext(ctx, requests) (*PlanGroupResponse, error)`

Post raw `/plan` requests directly without rebuilding them from
`types.Transaction`.

```go
planResp, err := client.PlanRequestsWithContext(ctx, []aplane.SignRequest{
	{TxnBytesHex: txnHex, LsigResources: &aplane.LogicSigResourceUsage{
		ProgramBytes: 1612, ArgumentBytes: 1423, MaxOpcodeCost: 20000,
	}},
})
```

#### `SignRequestsWithContext(ctx, requests) (*GroupSignResponse, error)`

Post raw `/sign` requests directly and receive the server-shaped response.

```go
signResp, err := client.SignRequestsWithContext(ctx, []aplane.SignRequest{
	{AuthAddress: authAddr, TxnBytesHex: txnHex},
})
```

Signing requests discover `/status.approval_wait_seconds` and use that value
plus 30 seconds of slack for the HTTP deadline. If discovery fails or an older
signer omits the field, the SDK falls back to 6 minutes. A shorter caller
context deadline still wins; SDK `/sign` calls include a `request_id` and send
a best-effort `/sign/cancel` when the caller context is canceled before the
signer responds.

#### `CancelSignRequestWithContext(ctx, requestID) (*CancelSignResponse, error)`

Ask apsigner to cancel a live synchronous `/sign` request by request ID.
Successful responses are idempotent for client behavior and return state
`"canceled"` or `"not_found"`.

Go is the reference SDK shape for caller-initiated synchronous cancellation:
pass a cancelable `context.Context` to `SignRequestsWithContext` or
`SignGroupWithContext`. If that context is canceled before apsigner responds,
the SDK sends best-effort `/sign/cancel` for the generated or supplied
`request_id`. That cancel's own failure, or an answer to it the SDK cannot
read, never fails the call or replaces its error; only
`CancelSignRequestWithContext` reports a cancel's outcome. A context that has
already ended when a call starts sends nothing, so it is a plain error, not
an unknown outcome.

#### `SendPrepared(ctx, algodClient, group, opts) (*SendResult, error)`

Sign a prepared transaction or group, check the signed result against what was
prepared, submit exactly those bytes, and wait for confirmation. The SDK picks
the signing flow from the signer's record of each key, so the same call works
for Ed25519, native Falcon, LogicSig, bounded, cosigned and rotating accounts,
and for a rekeyed sender.

```go
prepared, err := client.PreparePayment(ctx, algodClient, aplane.PaymentPrepParams{
	Sender: sender, Receiver: receiver, Amount: 1_000_000, // microAlgos
})
result, err := client.SendPrepared(ctx, algodClient, aplane.NewPreparedGroup(*prepared), nil)
fmt.Println(result.TxIDs[0], result.Outcome, result.ConfirmedRound)
```

`SendPayment(ctx, algodClient, params, opts)` does both steps for an ALGO
payment. `SendTransactions`, below, sends transactions you built with
go-algorand-sdk.

- **Result.** `SignedGroup` is the group as submitted, one canonical
  msgpack-encoded signed transaction per entry; the first
  `OriginalCount` entries are yours and the rest are resource dummies the
  signer appended. `TxIDs`, `Fees` and `GroupID` are computed from the signed
  bytes. A signer may raise a fee or assign a group, so `TxIDs` can differ from
  the IDs of the transactions you prepared. When the outcome is `confirmed`,
  `Confirmation` is what go-algorand-sdk's `transaction.WaitForConfirmation`
  returned for the first transaction, unchanged: read inner transactions,
  logs and created IDs from it as in any go-algorand-sdk program.
- **Options.** `NoWait` returns once go-algorand-sdk's submit call returns
  success, with outcome `submitted`. `WaitRounds` is the round count given to
  go-algorand-sdk's `transaction.WaitForConfirmation` (default 10; a value
  above `1<<62` is given as `1<<62`). A
  cosigned account needs nothing extra when
  the client came from `FromEnv` and `endpoints.yaml` lists its cosigner (see
  [Cosigner discovery](#cosigner-discovery)). Otherwise give
  `CosignerClient` with `CosignerComponentKey`, or a `CosignerResolver`; the
  SDK does not close a cosigner client you pass.
- **Refused before signing:** an unknown signing flow
  (`ErrUnsupportedSigningFlow`), and a pre-signed or foreign position
  (`ErrUnsupportedGroup`). Use the lower-level signing calls for those groups.
- **No replacement spends.** The call never builds a second transaction for
  one whose outcome is unknown. A rotating send may prepare and seek approval
  again when the signer says an attempt released no signature.

What go-algorand-sdk's wait does: `transaction.WaitForConfirmation` reads
the current round L and looks the transaction up. Then, until it has looked
`WaitRounds` times, it waits for the block after round L+1, then L+2, and so
on, and looks again. A wait of N rounds is N lookups: one now, and one after
each of rounds L+2 to L+N. It then waits for the block after round L+N
without looking and times out, so a wait of 1 can miss a confirmation in the
next round. A pool error or a failed status read ends the wait at once; a
failed lookup does not. Your context is passed to every request, so ending
it ends the wait. An algod client built by this SDK's `Config.NewAlgodClient`
gives each request 30 seconds for the node to start answering; a
wait-for-block request held longer than that fails and ends the wait.

Failures:

| Error | Meaning | What to do |
|---|---|---|
| The signing call's own error | The signer refused (policy, operator, locked), or the SDK refused the signer's answer (`verify signer response: ...`, `ErrMaxFeeIncreaseExceeded`). Nothing was submitted. | Read the reason. If the SDK refused a sign answer, the signer did sign and the SDK discarded the result. |
| `*SignOutcomeUnknownError` | A signing exchange ended with no answer, or with a 200 answer that could not be read (not one JSON object of the expected shape). A signature may have been released; nothing was submitted. | See [After an unknown outcome](#after-an-unknown-outcome) before signing again, or check with the operator or the audit log. The error carries the ID of the request whose answer was lost (for a cosigned account, the step's `/sign/component`, `/sign/assemble` or `/sign` request) and `LastValid`, the earliest last valid round of what was sent to be signed; for a rotating account it also carries the prepared group (see below). |
| `*SubmissionError` | The group was signed, and go-algorand-sdk's submit or confirmation wait returned an error, or your context ended before one of them. `Err` is that error, unchanged. `Submitted` is true when the submit call returned success and the failure came later. When it is false, a cause that is go-algorand-sdk's `common.BadRequest` is algod's HTTP 400: the node answered, and its reason decides what to do. Any other cause leaves it open whether the node has the group, because the answer may have been lost. | See [After an unknown outcome](#after-an-unknown-outcome). Do not sign a replacement while it can still execute: both could. `SignedGroup`, `TxIDs` and `LastValid`, the signed group's earliest last valid round, are in the error. |

Every 200 answer from the signer, the key list included, is read as exactly
one non-null JSON value: a `null` body or anything after the value is an
error, never an empty answer. A field left out or `null`, at any depth, reads
as its zero value; an unknown field is ignored. A refusal is always a
non-2xx answer, so an `error` field in a 200 answer is ignored like any other
unknown field. A key generation answer that names no address is refused, and
`DeleteKey` reads the signer's `{}` answer. What `DeleteKey` may delete is in
[Delete A Key](../docs/USER_SDK_GO.md#delete-a-key).

The three SDKs' JSON readers differ in known ways that a real signer never
reaches:

- Go matches answer field names case-insensitively, so of two fields whose
  names differ only in case (`signed` and `Signed`) the later one wins where
  TypeScript and Python read only the exact name. This holds for the `/keys`
  records cosigner discovery reads too: Go reads `IS_WITNESS_KEY` as
  `is_witness_key`.
- Go refuses `-0` for an unsigned field where the others read it as 0.
- Of a field given twice, the later value is read, except that a later `null`
  leaves Go's earlier string, number or boolean in place (a list, object or
  pointer it does empty); the others read that `null` as zero.
- A body that starts with a UTF-8 byte order mark is readable in TypeScript
  only.
- An integer of more than 4300 digits is unreadable in Python only.

The send submits with go-algorand-sdk's `SendRawTransaction` and waits with
its `transaction.WaitForConfirmation` on `TxIDs[0]`, both given your context.
It does not read the node's answers itself: a failure of either call comes
back as `*SubmissionError` with go-algorand-sdk's error unchanged.

A `Simulate*` result is `Failed` unless the node returned exactly one group result, that
result reports no failure (no `failure-message` and no `failed-at`), and it
holds one transaction result per transaction simulated: an answer without
exactly one result, or with the wrong count of transaction results, checked
less than the group. `FailureMessage` says why: the node's `failure-message`
when it gave one, otherwise one of "the node returned no result for the
group", "the node returned N results for one group", "the node reported a
failure without a message" or "the node returned M transaction results for N
transactions". Go's algod client reads a `null` group result as an empty one,
so it fails on its count of transaction results.

#### After an unknown outcome

The SDK does not look an unknown outcome up for you. A node can show that a
transaction confirmed, but not that it never did. What to do depends on the
error:

- **A signed group whose submit or wait failed** (`*SubmissionError`). The
  error carries `SignedGroup`, `TxIDs` and `LastValid`, and go-algorand-sdk's
  error as its cause in `Err` (also reached through `errors.As` and
  `errors.Unwrap`). Read the cause as you would in any go-algorand-sdk
  program.
  - `Submitted` true: follow the group with `transaction.WaitForConfirmation`
    on `TxIDs[0]` (a group confirms as a whole). You may wait up to the last
    valid round: `LastValid` minus the current round, at least 1. The
    examples wait at most 10 rounds. A timeout from the wait means only that
    the wait ended.
  - `Submitted` false, and the cause is algod's HTTP 400, which
    go-algorand-sdk returns as a `common.BadRequest` (package
    `client/v2/common`): the node answered. Read its reason, as in any
    go-algorand-sdk program; the reason decides what to do. If the node says
    the transaction is already in the ledger or in its pool, it has the
    group: follow `TxIDs[0]`. A refusal such as an overspend or a failed
    signature or program is one the same bytes will always get; after
    `LastValid`, "dead" is such an answer too, and it proves nothing about
    whether the group confirmed earlier. A refusal that depends on the
    moment, such as a fee below what the pool currently asks or a node that
    is behind, may not come back: submitting the same group later may work.
  - `Submitted` false with any other cause (no answer, a lost connection, a
    5xx, your context ended): the node may or may not have the group. First
    follow `TxIDs[0]` with `transaction.WaitForConfirmation` for a few
    rounds. If it does not confirm, submit the same `SignedGroup` again with
    `SubmitSignedGroup`. If that comes back as a 400 whose text says the
    transaction is already in the ledger, the node has it: follow the ID.

  Submitting the same signed group again cannot pay twice. After `LastValid`
  the node refuses the group as dead whether or not it confirmed. Once
  `LastValid` has passed, neither a node's "not found" nor a refusal proves
  the group never confirmed: a node only looks back about 1000 rounds from
  its current round. Check an indexer before building a replacement.
- **Nothing was submitted** (`*SignOutcomeUnknownError`, any account that is
  not rotating). A signature may exist that the SDK never received. Once
  `LastValid` has passed, nothing signed by that request can execute, and a
  replacement is safe. No lookup is needed. Before that, do not build a
  replacement with different transaction IDs.
- **Rotating accounts** (`*SignOutcomeUnknownError` whose `Rotating` field
  holds the prepared group). Sign the same prepared group again with
  `SignPreparedRotating`, and submit the result with `SubmitSignedGroup`. It
  produces the same transaction IDs, so it cannot pay twice. See
  [Rotating accounts](#rotating-accounts) for when that retry is refused.

```go
result, err := client.SendPayment(ctx, algodClient, params, nil)
var failure *aplane.SubmissionError
if errors.As(err, &failure) {
	var answered common.BadRequest
	if !failure.Submitted && errors.As(err, &answered) {
		// The node answered with a 400: read the reason.
		return err
	}
	if !failure.Submitted {
		// The node may or may not have the group.
		return fmt.Errorf("%w: follow %s for a few rounds; if it does not confirm, submit the same SignedGroup again with SubmitSignedGroup", err, failure.TxIDs[0])
	}
	status, statusErr := algodClient.Status().Do(ctx)
	if statusErr != nil {
		return fmt.Errorf("%w (read current round: %v)", err, statusErr)
	}
	rounds := uint64(1)
	if failure.LastValid > status.LastRound {
		rounds = failure.LastValid - status.LastRound
	}
	info, waitErr := transaction.WaitForConfirmation(algodClient, failure.TxIDs[0], rounds, ctx)
	if waitErr != nil {
		// Only the wait ended. Do not build a replacement on the strength of it.
		return fmt.Errorf("%w (wait: %v)", err, waitErr)
	}
	fmt.Println(failure.TxIDs[0], info.ConfirmedRound)
	return nil
}
if err != nil {
	return err
}
fmt.Println(result.TxIDs[0], result.ConfirmedRound)
```

#### Rotating accounts

A rotating account (`signing_flow` `rotating1`) hands itself to a fresh stage
on every spend, so the signer adds a rekey to the transaction. `SendPrepared`
and `SendPayment` run the whole sequence:

1. **Prepare.** The signer returns the exact group it will sign: your
   transaction with the rekey to the next stage, its fee raised, and any
   resource dummies.
2. **Check.** The SDK refuses the group unless the only changes are that
   rekey, a reported fee raise within your max fee increase, the group ID and
   canonical dummies.
3. **Simulate, unsigned,** through your algod. A group that fails returns
   `*RotatingPreflightError`, as does an answer without exactly one result
   for the group, or with the wrong count of transaction results; a
   simulation that cannot be run returns a plain error. Either way no
   one-time key has been used.
4. **Sign,** with operator approval, then check the signed group is exactly
   the prepared one, and that the spend's program names the stage that
   signs.
5. **Submit at once** and wait for confirmation. `SendResult.Rotating` reports
   the stage that signed and the stage that now controls the account.

What to know:

- **One transaction, alone.** A rotating account's transaction must be
  ungrouped, set no `RekeyTo`, not close the account, and take no LogicSig
  arguments. It cannot share a group with other transactions.
- **Short validity window.** The window is at most 100 rounds, and the signer
  signs only while `FirstValid` is at most 2 rounds ahead and at least 10
  rounds remain. Every `Prepare*` helper builds such a window when the sender
  is a rotating account. A transaction whose rounds are not current is
  refused before the operator is asked, and that includes one a helper built
  that has since gone stale: only `SendPayment` rebuilds rounds without the
  option. For a transaction you built yourself,
  set `SendOptions.RefreshValidity` to let the SDK rebuild the rounds; that
  changes the transaction ID, so leave it off if anything outside the
  transaction binds its rounds.
- **App calls carry the rekey.** A contract that requires a zero `RekeyTo`
  fails the simulation in step 3.
- **Bounded retries.** When the signer says an attempt released no signature
  (`rotating_stage_unproven`, `rotating_stage_changed`,
  `rotating_window_not_current`), the send prepares again, up to three
  attempts. Each attempt needs approval again. A timing refusal is retried
  only when the rounds may be rebuilt, and the retry uses the longest window
  to give the operator time.
- **`ResolveAuthAddress` returns the account itself** as the `AuthAddress` of
  a rotating account at every stage; the stage address the chain reports is
  in `ChainAuthAddress`. The `Prepare*` helpers use it.
- **The SDK cannot derive stage addresses.** It binds the next stage's
  address the signer reports to the prepared transaction; the signer derives
  it again from the seed before it signs.
- **The spend's program names its stage.** Every stage program begins with
  its stage number. The SDK refuses a signed spend whose program carries
  none, or names a stage other than the one that signs. It reads only the
  number; the network checks the program's keys.
- **Unsigned simulation checks effects, not signatures.** The node runs the
  stage program only on the signed group.
- **Two sends in a row** work once the first has confirmed, which the default
  wait ensures. Two spends prepared from the same stage cannot both land; the
  SDK does not serialize other clients or processes.

The steps are also available one at a time. None of them submits:

```go
prepared, err := client.PrepareRotating(ctx, txn, nil)              // nothing signed
simulation, err := client.SimulatePreparedRotating(ctx, algodClient, prepared) // never signs
signed, err := client.SignPreparedRotating(ctx, prepared, nil)       // waits for approval
result, err := client.SubmitSignedGroup(ctx, algodClient, signed.SignedGroup, nil)
```

Submit a signed rotating group promptly: the stage's one-time keys are
revealed until that transaction or a later rotation confirms.

**If a sign answer is lost** (`*SignOutcomeUnknownError`, whose `Rotating`
field holds the prepared group), call `SignPreparedRotating` again with that
same prepared group. It asks for the same transaction with the same IDs and
builds no second spend. It needs approval again and succeeds only while the
stage is still live and the window still acceptable. If the retry is refused,
do not prepare a replacement until the first attempt's outcome is known:
`rotating_stage_changed` means a transaction from that stage has confirmed.

`SubmitSignedGroup` also submits again the `SignedGroup` kept by a
`*SubmissionError`; the same bytes can execute only once.

A rotating account that was rekeyed to an ordinary key the signer holds has
left rotation. The `Prepare*` helpers name that key as its `AuthAddress`, and
it is then signed like any rekeyed account. `SendPrepared` confirms the rekey
on the chain first, so an ordinary key is never asked to sign for an account
that is still rotating. Recovery of an unknown stage is the
operator's, with `apadmin rotate recover` on the signer's machine.

#### `SendTransactions(ctx, algodClient, txns, opts) (*SendResult, error)`

Sign and send transactions built with go-algorand-sdk, such as those its
`transaction.Make*` constructors return. It takes the same options as
`SendPrepared` and returns the same result and errors.

```go
params, err := algodClient.SuggestedParams().Do(ctx)
if err != nil {
	log.Fatal(err)
}
payment, err := transaction.MakePaymentTxn(sender, receiver, 1_000_000, nil, "", params)
if err != nil {
	log.Fatal(err)
}
result, err := client.SendTransactions(ctx, algodClient, []types.Transaction{payment}, nil)
```

`SendTransactions` itself reads each distinct sender's account once, and the
signer's key list once, before it hands the group to `SendPrepared`, which
makes its own reads as documented there. It resolves each signing address as
the `Prepare*` helpers do: the sender, or its on-chain auth address when the
account is rekeyed. It names that address in a prepared slot, sets nothing
else, and calls `SendPrepared` with the slots in the order given. It runs none
of the `Prepare*` preflight checks, such as balances and opt-ins.

The call does not modify the transaction objects you pass in. It validates
and submits the signer's returned group using the existing prepared-send
flow. Use the transaction IDs in the result (`SendResult.TxIDs`). That flow
is described under `SendPrepared`, above.

Two rules apply to what you pass. A rotating account accepts a validity
window of at most 100 rounds (`RotatingMaxValidityWindow`), and
go-algorand-sdk's suggested parameters give 1000, so a rotating sender's
transaction built with the defaults is refused unless you set
`SendOptions.RefreshValidity` or build it with a window of 100 rounds or less.
A group ID you set is kept, and the SDK then refuses an answer in which the
signer raised a fee, appended a transaction or changed the group ID, so
transactions whose accounts need a fee raise or resource dummies cannot be
sent with one: leave the group ID unset and let the signer group them.
A rotating account's transaction that carries a group ID is refused
before anything is signed.

An empty list is refused. A failed account lookup is a plain error, and
nothing is signed. A sender whose key the signer does not hold is refused with
`ErrKeyNotFound` before anything is signed, as the `Prepare*` helpers refuse
it.

### Config Helpers

#### `LoadConfig(dataDir) (*Config, error)`

Load client configuration from `config.yaml`, applying SDK defaults where the
file omits network or algod values. Routing is loaded separately with
`LoadClientEndpointRegistry`.

#### `(*Config).NewAlgodClient(network) (*algod.Client, error)`

Construct an algod client from the configured network entry.

```go
dataDir, err := aplane.ResolveDataDir("")
if err != nil {
	log.Fatal(err)
}
cfg, err := aplane.LoadConfig(dataDir)
if err != nil {
	log.Fatal(err)
}

algodClient, err := cfg.NewAlgodClient(cfg.Network)
if err != nil {
	log.Fatal(err)
}
```

## Supported Key Types

| Key Type | Description | Notes |
|----------|-------------|-------|
| `native.ed25519` | Native Algorand keys | Standard signing |
| `native.falcon1024` | Native post-quantum keys | Protocol-native Falcon-1024 signature (`PQsig`) |
| `aplane.falcon1024.v1` | Post-quantum plain host | Enabled by default. With bounds (transfer kinds, a recipient list, or limits only) a `bounded2` account, or `bounded3` when the transfer kinds include key registrations; without, `plain1`, with no host rules or fee ceiling. `cosigned2` signing flow with a cosigner, none without one |
| `aplane.ed25519.v1` | Ed25519 plain host | Library-visible; the same bounds and overlays as `aplane.falcon1024.v1`, and the spending key is classical |
| `aplane.slhdsa128s.v1` | SLH-DSA-SHA2-128s plain host, deprecated | Deprecated for new accounts: use `aplane.slhdsa128s.v2`; existing accounts still sign. Hash-based post-quantum signature (FIPS 205, 7,856 bytes); the same bounds and overlays as `aplane.falcon1024.v1`. A plain spend is an 8-transaction group, so two fit in one group of 16 |
| `aplane.leansphincs-beta.v1` | leanSPHINCS plain host, beta, deprecated | Deprecated for new accounts: use `aplane.leansphincs-beta.v2`; existing accounts still sign. Ethereum's Keccak-256 hash-based signature (7,740 bytes) on a pinned, not yet final parameter set; the same bounds, overlays and 8-transaction plain spend as `aplane.slhdsa128s.v1` |
| `aplane.slhdsa128s.v2` | SLH-DSA-SHA2-128s plain host, group signing | v1's key and signature, signed once per group per account: the account's first transaction in a group carries it, so up to 16 of its transactions fit one group. The same bounds, overlays and cosigner as v1 |
| `aplane.leansphincs-beta.v2` | leanSPHINCS plain host, beta, group signing | As `aplane.slhdsa128s.v2`, on leanSPHINCS |
| `aplane.witness-falcon1024.v1` | Witness key | Cosigner-custodied Falcon-1024 policy signature key; not a spending account |
| `aplane.witness-ed25519.v1` | Witness key | Cosigner-custodied Ed25519 policy signature key; not a spending account |
| `aplane.htlc.v1` | Hash-locked funds | Requires a 32-byte `preimage` arg |

Only the protocol-native types, `native.ed25519` and `native.falcon1024`, and the Falcon plain
host, `aplane.falcon1024.v1`, are enabled by default. The operator must enable any other type on the node (`apadmin keytype
enable <type>` or the apadmin KeyType Library) before key generation accepts
it; until then generation fails with "key type ... is not enabled on this
node". Enablement gates only creating keys: existing keys of a disabled type
keep signing.

## Cosigner And Cosigned Accounts

Witness keys enrolled as cosigners use 52-character public selectors for policy-signature
keys. They are not Algorand spending accounts and must not be used as senders,
receivers, auth addresses, or rekey targets. A cosigned account (signing flow
`cosigned2`) embeds the cosigner public key and assembles paths listed in
`host.cosigner.required_on` through `/sign/assemble`; ordinary `/sign` is not
sufficient for cosigned paths (paths outside `required_on`, such as rekey-only
spends and Corridor listed rekeys, route directly through `/sign` when none of the account's transactions in the group needs the cosigner, with
`SendResult.Flow == ""`). Send with `SendPrepared`, or sign groups that have at
least one cosigned path with `SignPreparedCosignedGroup`, below.
`RequestComponents` and `RequestAssemble` are the low-level calls that helper
makes, for applications that own the orchestration.

### Bounded Cosigner Accounts

Corridor uses the bounded contract `bounded2`, a bounded account that registers keys
`bounded3`, and a cosigned plain host
`plain1`, with the distinct `cosigned2` online signing flow, which carries spends and rekeys
(and, on `bounded3`, key registrations, each under the account's `keyreg_max_fee` when it has one). A rekey to
an address on the account's rekey-to list needs no cosigner: the signer's base
component names its `path`, and the helper skips the cosigner for it. The contract identifies the LogicSig
rules; the flow identifies the user-first multi-endpoint choreography. The
prepared helper detects that flow from signer inventory and routes it
automatically:

```go
result, err := aplane.SignPreparedCosignedGroup(aplane.PreparedCosignedGroupOptions{
	UserClient:    userClient, // from FromEnv: the cosigner is found in endpoints.yaml
	PreparedGroup: preparedGroup,
})
if err != nil {
	log.Fatal(err)
}
// One signed transaction's msgpack bytes per entry, in group order.
submitted, err := userClient.SubmitSignedGroup(ctx, algodClient, result.SignedGroup, nil)
// Or: algodClient.SendRawTransaction(bytes.Join(result.SignedGroup, nil)).Do(ctx)
```

The SDK first freezes the complete canonical group through `/plan`; the user
signer then approves those bytes through `RequestComponents` with
`kind: "base"`. It then signs ordinary positions, and only after
the user side is complete does it request cosigner signatures over the same
bytes and call `RequestAssemble`. Before
signing anything, the SDK compares the
signer-produced plan with the caller's prepared group: only reported fee
pooling and group-ID assignment are accepted, and appended positions must be
canonical budget dummies. The returned group must use canonical transaction
encoding and a group ID recomputed from the presented membership. The SDK also
verifies ordinary signed positions and every assembled transaction against the
frozen transaction bytes.

`RequestComponentsWithContext` sends best-effort `/sign/cancel` when its
approval-bearing request is canceled or times out. `RequestAssemble`
does not open an approval request and is not a cancellation handle.

The signer planner owns fee selection, authorization-resource sizing, and any
reported group mutations for the cosigned flow.

Applications that own orchestration can call `RequestComponents` and
`RequestAssemble` directly. The cosigner signs spends and
cosigned rekeys, never a rekey to a listed address.

#### Cosigner discovery

A cosigned account needs nothing extra when the signer client came from
`FromEnv` and `endpoints.yaml` lists the account's cosigner as an endpoint
with role `cosigner`. With no `CosignerClient` and no `CosignerResolver`,
`SendPrepared` and `SignPreparedCosignedGroup` then use an
`EndpointCosignerResolver` for that data directory, made on first use, kept
on the client and closed by its `Close`; after `Close` it is not made again,
so a closed client opens no new connections. A client from `NewSignerClient` or
`ConnectSSH` has none, and a cosigned send without a cosigner is refused
("cosigner client or resolver is required"). An explicit client or resolver
always wins.

Build one yourself with `NewEndpointCosignerResolver(dataDir, opts)` or
`NewEndpointCosignerResolverFromRegistry(registry, opts)`; it is a
`CosignedCosignerResolver`, owns the connections it opens, and has its own
`Close`. On first use it connects to every cosigner endpoint (at most 12),
each with its own identity file and known hosts file, as a signer endpoint is
connected, and reads its `/keys`: 10 seconds per endpoint, 30 for the whole
sweep, at most 4 at once. A record counts when `is_witness_key` is true and
`key_type` is set; its `public_key_hex` must be hex and its `address` the
Witness Key ID of its key type and public key (`WitnessKeyID`), or the whole
listing is invalid. The witness key must be listed by exactly one live
endpoint, whose client and record address are used. Otherwise the call fails
with an error matching `ErrCosignerDiscovery`, naming the endpoints that list
it, or, when none does, every cosigner endpoint with its state (`ok`,
`unreachable`, `locked`, `authentication failed`, `invalid cosigner
metadata`, `configuration invalid`). An SSH host key that differs from the
pinned one on any cosigner endpoint ends the discovery with that error. The
sweep is kept; a key it does not hold makes one fresh sweep per call, and so
does a key whose endpoint's kept connection has been closed or whose SSH link
is down (a local check; no request is made for it). The
default resolver connects with the trust-on-first-use, SSH setup timeout and
request timeout the client was created with.

Every cosigner a position is sure to need is resolved before anything is
asked to sign, so a cosigner that cannot be found fails with nothing signed,
and a resolver's failure is never an unknown outcome. A rekey of an account
with a rekey-to list may take the listed path, which needs no cosigner: its
cosigner is resolved only if the signer's base component names a path that
needs one, so a listed rekey works with no cosigner configured and with the
cosigner down. Both at the start and after the base component, cosigners are
resolved in order of key type, then public key in lowercase hex, then
position, so of several missing the first in that order is the one reported;
they are asked to sign in the order of their first position.

## Error Handling

```go
import "errors"

signed, err := client.SignTransaction(txn, "", nil)
if err != nil {
	if errors.Is(err, aplane.ErrAuthentication) {
		log.Println("Connection is not authenticated by an enrolled SSH key")
	} else if errors.Is(err, aplane.ErrSigningRejected) {
		log.Println("Operator rejected")
	} else if errors.Is(err, aplane.ErrSignerUnavailable) {
		log.Println("Signer not reachable")
	} else if errors.Is(err, aplane.ErrKeyNotFound) {
		log.Println("Key not in signer")
	} else {
		log.Printf("Error: %v", err)
	}
}
```

## LogicSig Resource Planning

The signer plans LogicSig program bytes, argument bytes, and opcode cost as
independent consensus resources. Under v42, excess program bytes are paid by
the group fee; dummies are added only when argument or opcode capacity
requires them. The SDK submits transactions and lets the signer finalize fees,
membership, and the group ID before signing:

```go
signed, err := client.SignTransaction(txn, "", nil)
// A LogicSig account's signed group holds its dummies too: submit all of it.
result, err := client.SubmitSignedGroup(ctx, algodClient, signed, nil)
// Or: algodClient.SendRawTransaction(bytes.Join(signed, nil)).Do(ctx)
```

### Fee Impact

| Key Type | Dummies Added | Signer's Charge |
|----------|---------------|-----------------|
| `native.ed25519` | 0 | 0 |
| `native.falcon1024` (native) | 0 | 2,000 µAlgo native-PQ contribution |
| `aplane.falcon1024.v1` (LogicSig) | 1 | 1,000 µAlgo (the dummy's base fee) |
| `aplane.slhdsa128s.v1` (LogicSig) | 7 | 7,000 µAlgo (the dummies' base fees) |
| `aplane.leansphincs-beta.v1` (LogicSig) | 7 | 7,000 µAlgo (the dummies' base fees) |
| `aplane.slhdsa128s.v2`, `aplane.leansphincs-beta.v2` (LogicSig) | 7 for a lone spend; fewer as the account's own transactions fill the group | 7,000 µAlgo for a lone spend |

Figures assume a 1,000 µAlgo minimum fee. The `aplane.falcon1024.v1` row is a
program of about 1,800 bytes with a signature argument of at most 1,423 bytes:
the argument exceeds the 1,000-byte per-transaction allowance, so the signer
adds one dummy, and the two-transaction group's 2,000 free program bytes cover
the program. The hash-based rows' signatures, 7,856 and 7,740 bytes, need eight
transactions' allowance, so a plain spend is an 8-transaction group whose free
program bytes cover the program. Other transactions of the group count toward
that budget in place of dummies; a pre-grouped group must already carry it.

Build transactions with ordinary suggested fees, plus whatever your own
execution needs (for example, fee credit for an app's inner transactions). The
signer adds its charge on top and never counts a fee surplus toward it, because
it cannot tell a spare fee from one reserved for inner transactions, so
prepaying the charge pays it twice. Pre-grouped groups are immutable: their
fees must already include the charge, as `/plan` output does.

## License

MIT

## Project

This SDK is part of the APlane project:

- Repository: https://github.com/aplane-algo/aplanesdk
- SDK path: `go`

APlane is an open-source project stewarded by the APlane Project.

See the repository [README](https://github.com/aplane-algo/aplanesdk/blob/main/README.md) for project overview and alpha-status guidance, and [DISCLAIMER.md](https://github.com/aplane-algo/aplanesdk/blob/main/DISCLAIMER.md) for risk, liability, and usage information.
