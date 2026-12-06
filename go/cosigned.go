// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

package aplane

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

var cosignedDummyProgram = []byte{0x03, 0x31, 0x20, 0x32, 0x03, 0x12}

// cosignedDummyOpcodeCost is the opcode cost of one run of cosignedDummyProgram:
// txn RekeyTo, global ZeroAddress and ==, three opcodes costing 1 each, with no
// branch. It matches apsigner's signing.DummyOpcodeCost. A test derives it from
// the program bytes.
const cosignedDummyOpcodeCost uint64 = 3

// cosignedDummyLogicSigResources must exactly mirror apsigner's canonical
// dummy lsigresource.Usage. /plan and /sign must see the same declaration to
// keep fee planning idempotent across cosigned assembly.
func cosignedDummyLogicSigResources() *LogicSigResourceUsage {
	return &LogicSigResourceUsage{
		ProgramBytes:  uint64(len(cosignedDummyProgram)),
		MaxOpcodeCost: cosignedDummyOpcodeCost,
	}
}

// CosignedCosignerResolver resolves a cosigned target to the cosigner client that
// should provide the cosigner component signature.
type CosignedCosignerResolver interface {
	ResolveCosigner(ctx context.Context, cosignerPublicKeyHex string, componentKeyType string) (*SignerClient, string, error)
}

// StaticCosignerResolver routes every cosigned target to one cosigner client.
type StaticCosignerResolver struct {
	Client       *SignerClient
	ComponentKey string
}

// ResolveCosigner implements CosignedCosignerResolver.
func (r StaticCosignerResolver) ResolveCosigner(ctx context.Context, cosignerPublicKeyHex string, componentKeyType string) (*SignerClient, string, error) {
	if r.Client == nil {
		return nil, "", fmt.Errorf("cosigner client is required")
	}
	return r.Client, r.ComponentKey, nil
}

// cosignedSignTarget describes one cosigned-account group position.
type cosignedSignTarget struct {
	TargetIndex              int
	CosignedAccount          string
	CosignerPublicKeyHex     string
	CosignerComponentKeyType string
	CosignerRequiredOn       []string
	AppCallInfo              *AppCallInfo
	// MaySkipCosigner says the position may take a path without a cosigner:
	// one outside required_on (a target only because another transaction
	// from its sender needs the cosigner), or the listed rekey path (a rekey
	// of an account with a rekey-to list). Only its base component says
	// whether the cosigner is needed.
	MaySkipCosigner bool
}

// cosignedPrimarySignTarget describes one non-cosigned group position that the
// primary/user signer should sign before cosigned assembly.
type cosignedPrimarySignTarget struct {
	TargetIndex int
	AuthAddress string
	LsigArgs    map[string]string
	AppCallInfo *AppCallInfo
}

// cosignerRequestOptions configures the cosigner component request of a
// prepared cosigned group: where the cosigner is, the frozen group it signs
// over, and the app call description of every original position.
type cosignerRequestOptions struct {
	// Resolver finds the cosigner of a target not in Resolved, the
	// cosigners found before anything was asked to sign.
	Resolver       CosignedCosignerResolver
	Resolved       map[int]resolvedCosigner
	GroupBytesHex  []string
	AppCallInfo    map[int]*AppCallInfo
	DummyPositions []int
}

// resolvedCosigner is the cosigner of one target: the client that signs its
// cosigner component, and the Witness Key ID it signs under.
type resolvedCosigner struct {
	client       *SignerClient
	componentKey string
}

// CosignedSignResult contains the final assembled group and intermediate
// component-sign responses for audit and UI correlation.
type CosignedSignResult struct {
	// SignedGroup is the assembled group, one canonical msgpack-encoded
	// signed transaction per entry, in order. The responses below are the
	// signer's answers as sent, in hex.
	SignedGroup                [][]byte
	CosignerComponentResponses []*ComponentResponse
	PrimarySignResponse        *GroupSignResponse
	BoundedComponentResponse   *ComponentResponse
	BoundedAssemblyResponse    *AssemblyResponse
	// PlanMutations is the plan's mutation report, checked against the
	// prepared group: what the signer added to it (fees, group ID, dummies).
	// Nil when it changed nothing.
	PlanMutations *MutationReport
}

// PreparedCosignedGroupOptions configures SignPreparedCosignedGroup.
//
// The cosigner is CosignerResolver when set, otherwise CosignerClient with
// CosignerComponentKey. With neither, a UserClient created from a data
// directory (FromEnv) finds it among the cosigner endpoints of that
// directory's endpoints.yaml, with an EndpointCosignerResolver it keeps and
// closes on Close; any other client has no cosigner.
type PreparedCosignedGroupOptions struct {
	UserClient           *SignerClient
	CosignerClient       *SignerClient
	CosignerResolver     CosignedCosignerResolver
	CosignerComponentKey string
	PreparedGroup        PreparedGroup
	AssemblyRequestID    string
}

type cosignedComponentSignature struct {
	signature string
	requestID string
}

// cosignerWitness is the witness key a target's account names for its
// cosigner: the key type and the public key in lowercase hex.
type cosignerWitness struct {
	keyType      string
	publicKeyHex string
}

// cosignerRequest is one cosigner component request: every target whose
// account names one witness key, sent to the cosigner resolved for the first
// of them.
type cosignerRequest struct {
	cosigner resolvedCosigner
	indices  []int
}

// verifyAssembledGroup cross-checks the assembler's signed group against the
// frozen canonical bytes the caller submitted. AssemblyResponse.Validate
// only confirms each slot is non-empty; this additionally pins the length and
// the per-position transaction identity, so a wrong-length or substituted
// assembled group cannot reach submission. Each signed transaction's inner Txn
// must re-encode to exactly the canonical bytes at the same index.
func verifyAssembledGroup(groupBytesHex []string, signedGroup []string) error {
	if len(signedGroup) != len(groupBytesHex) {
		return fmt.Errorf("assembled group has %d transaction(s), want %d", len(signedGroup), len(groupBytesHex))
	}
	for i, signedHex := range signedGroup {
		if err := signedTxnMatchesCanonical("assembled transaction", i, signedHex, groupBytesHex[i]); err != nil {
			return err
		}
	}
	return nil
}

// signedTxnMatchesCanonical decodes a hex-encoded SignedTxn and checks that its
// inner transaction re-encodes to exactly the canonical TX-prefixed bytes
// expected at this position, and that the signed bytes are themselves
// canonical, with nothing after the signed transaction. A signer must return
// a signature over the transaction we asked it to sign, not a substituted one.
func signedTxnMatchesCanonical(label string, index int, signedHex, canonicalHex string) error {
	canonical, err := hex.DecodeString(canonicalHex)
	if err != nil {
		return fmt.Errorf("%s %d: canonical bytes invalid hex: %w", label, index, err)
	}
	signedBytes, err := hex.DecodeString(signedHex)
	if err != nil {
		return fmt.Errorf("%s %d: invalid hex: %w", label, index, err)
	}
	stxn, err := decodeCanonicalSignedTxn(signedBytes)
	if err != nil {
		return fmt.Errorf("%s %d: %w", label, index, err)
	}
	if reencoded := encodeTxn(stxn.Txn); !bytes.Equal(reencoded, canonical) {
		return fmt.Errorf("%s %d does not match the submitted canonical bytes", label, index)
	}
	return nil
}

// SignPreparedCosignedGroup canonicalizes a prepared group locally, classifies
// cosigned and primary slots, then signs and assembles it through component
// signing endpoints. The signer /plan endpoint owns canonical group sizing and
// fee mutation before component signatures are collected.
func SignPreparedCosignedGroup(opts PreparedCosignedGroupOptions) (*CosignedSignResult, error) {
	return SignPreparedCosignedGroupWithContext(context.Background(), opts)
}

// SignPreparedCosignedGroupWithContext is the context-aware form of
// SignPreparedCosignedGroup.
func SignPreparedCosignedGroupWithContext(ctx context.Context, opts PreparedCosignedGroupOptions) (*CosignedSignResult, error) {
	return signPreparedCosignedGroup(ctx, opts)
}

func selectedPreparedResources(key *KeyInfo, txn *types.Transaction) (*LogicSigResourceUsage, error) {
	if key == nil || key.LogicSigResources == nil {
		return nil, nil
	}
	profile := key.LogicSigResources
	selected := profile.Default
	if profile.Spend != nil {
		selected = profile.Spend
	}
	if key.Host != nil && txn != nil && !txn.RekeyTo.IsZero() {
		switch {
		case key.Host.RekeyList != nil && key.Host.Rekey == "refused":
			// Only these addresses: the signer checks the target and adds the proof.
			selected = profile.ListedRekey
		case key.Host.Rekey == "spending_key":
			// With a list too (plus cosigned) the signer moves a listed target to
			// the listed path, and its base component says so.
			selected = profile.SpendingRekey
		case key.Host.Rekey == "refused":
			return nil, fmt.Errorf("the account refuses rekeys")
		default:
			return nil, fmt.Errorf("rekey authorization metadata is unavailable")
		}
	}
	if selected == nil {
		return nil, nil
	}
	copy := *selected
	return &copy, nil
}

func encodeCosignedLsigArgs(args LsigArgs) map[string]string {
	if len(args) == 0 {
		return nil
	}
	out := make(map[string]string, len(args))
	for name, value := range args {
		out[name] = hex.EncodeToString(value)
	}
	return out
}

// signCosignedDummies signs the resource dummies a plan appended, after
// checking each is the canonical dummy for the group.
func signCosignedDummies(firstOriginal types.Transaction, groupID types.Digest, dummies []types.Transaction, startIndex int) ([]AssemblyPassthroughItem, error) {
	if len(dummies) == 0 {
		return nil, nil
	}
	if err := validateCanonicalDummies(firstOriginal, groupID, dummies); err != nil {
		return nil, err
	}
	passthrough := make([]AssemblyPassthroughItem, len(dummies))
	for i, txn := range dummies {
		signedBytes, err := signCanonicalDummy(txn)
		if err != nil {
			return nil, fmt.Errorf("failed to sign dummy transaction %d: %w", i+1, err)
		}
		passthrough[i] = AssemblyPassthroughItem{
			TargetIndex:  startIndex + i,
			SignedTxnHex: hex.EncodeToString(signedBytes),
			Authorization: &CosignedPassthroughAuthorization{
				LogicSigResources: cosignedDummyLogicSigResources(),
			},
		}
	}
	return passthrough, nil
}

func requestCosignerComponentSignatures(ctx context.Context, opts cosignerRequestOptions, targets []cosignedSignTarget, result *CosignedSignResult) (map[int]cosignedComponentSignature, error) {
	// One request per witness key the accounts name, whatever the resolver
	// returns for each target: the cosigner node refuses a request that leaves
	// out an account's first transaction in the group, so an account's targets
	// must travel together, and a resolver may return a new client per call.
	requests := make(map[cosignerWitness]*cosignerRequest)
	schemes := make(map[int]string, len(targets))
	for _, target := range inResolveOrder(targets) {
		schemes[target.TargetIndex] = target.CosignerComponentKeyType
		cosigner, ok := opts.Resolved[target.TargetIndex]
		if !ok {
			// A target that might have needed no cosigner (MaySkipCosigner),
			// and does.
			var err error
			if cosigner, err = resolveCosigner(ctx, opts.Resolver, target); err != nil {
				return nil, err
			}
		}
		witness := cosignerWitness{keyType: target.CosignerComponentKeyType, publicKeyHex: strings.ToLower(target.CosignerPublicKeyHex)}
		request, ok := requests[witness]
		if !ok {
			request = &cosignerRequest{cosigner: cosigner}
			requests[witness] = request
		}
		request.indices = append(request.indices, target.TargetIndex)
	}

	signatures := make(map[int]cosignedComponentSignature)
	for _, request := range sortedCosignerRequests(requests) {
		resp, err := request.cosigner.client.RequestComponentsWithContext(ctx, componentRequestForIndices(opts.GroupBytesHex, request.indices, opts.DummyPositions, request.cosigner.componentKey, opts.AppCallInfo))
		if err != nil {
			return nil, err
		}
		result.CosignerComponentResponses = append(result.CosignerComponentResponses, resp)
		// RequestComponents has checked the response covers exactly these
		// targets, as cosigner components. Each signature must also be in the
		// scheme the account names for its cosigner.
		for _, component := range resp.Components {
			if want := schemes[component.TargetIndex]; want != "" && component.SignatureScheme != want {
				return nil, fmt.Errorf("cosigner signature for target %d used scheme %q, want %q", component.TargetIndex, component.SignatureScheme, want)
			}
			signatures[component.TargetIndex] = cosignedComponentSignature{
				signature: component.Signature,
				requestID: resp.RequestID,
			}
		}
	}
	return signatures, nil
}

// componentRequestForIndices is the cosigner component request for the frozen
// group's targets at indices, under one Witness Key ID.
func componentRequestForIndices(groupBytesHex []string, indices, dummyPositions []int, componentKey string, appCallInfo map[int]*AppCallInfo) ComponentRequest {
	targetSet := make(map[int]bool, len(indices))
	request := ComponentRequest{GroupBytesHex: groupBytesHex}
	for _, index := range indices {
		targetSet[index] = true
		target := ComponentTarget{TargetIndex: index, Kind: ComponentTargetKindCosigner, ComponentKey: componentKey}
		target.AppCallInfo = appCallInfo[index]
		request.Targets = append(request.Targets, target)
	}
	for index := 0; index < len(groupBytesHex)-len(dummyPositions); index++ {
		if !targetSet[index] {
			request.ContextualPositions = append(request.ContextualPositions, ComponentContextPosition{TargetIndex: index, AppCallInfo: appCallInfo[index]})
		}
	}
	for _, index := range dummyPositions {
		request.DummyPositions = append(request.DummyPositions, ComponentDummyPosition{TargetIndex: index})
	}
	return request
}

func contiguousIndices(start, end int) []int {
	indices := make([]int, 0, end-start)
	for index := start; index < end; index++ {
		indices = append(indices, index)
	}
	return indices
}

// sortedCosignerRequests sorts each request's targets and orders the requests
// by their first target, so the cosigners are asked in group order.
func sortedCosignerRequests(requests map[cosignerWitness]*cosignerRequest) []*cosignerRequest {
	ordered := make([]*cosignerRequest, 0, len(requests))
	for _, request := range requests {
		sort.Ints(request.indices)
		ordered = append(ordered, request)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].indices[0] < ordered[j].indices[0] })
	return ordered
}

// cosignerResolverFor is the resolver a cosigned sign uses: the caller's
// resolver, else the caller's client, else the user client's own endpoint
// resolver when it was created from a data directory. With none of them, it
// is a resolver that refuses.
func cosignerResolverFor(opts PreparedCosignedGroupOptions) CosignedCosignerResolver {
	switch {
	case opts.CosignerResolver != nil:
		return opts.CosignerResolver
	case opts.CosignerClient != nil:
		return StaticCosignerResolver{Client: opts.CosignerClient, ComponentKey: opts.CosignerComponentKey}
	}
	if resolver := opts.UserClient.defaultCosignerResolver(); resolver != nil {
		return resolver
	}
	return noCosignerResolver{}
}

// noCosignerResolver is the resolver of a sign given no cosigner.
type noCosignerResolver struct{}

func (noCosignerResolver) ResolveCosigner(context.Context, string, string) (*SignerClient, string, error) {
	return nil, "", fmt.Errorf("cosigner client or resolver is required")
}

// cosignerResolveError is a resolver's failure. Nothing was asked of the
// cosigner it did not find, so it is never an unknown outcome, whatever it
// wraps. It reads as the resolver's error.
type cosignerResolveError struct{ err error }

func (e *cosignerResolveError) Error() string { return e.err.Error() }
func (e *cosignerResolveError) Unwrap() error { return e.err }

// inResolveOrder returns targets in the order their cosigners are resolved:
// by component key type, then public key in lowercase hex, then position, so
// the first cosigner found missing is the same in every SDK. The cosigners
// are still asked to sign in the order of their first position.
func inResolveOrder(targets []cosignedSignTarget) []cosignedSignTarget {
	ordered := append([]cosignedSignTarget(nil), targets...)
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.CosignerComponentKeyType != b.CosignerComponentKeyType {
			return a.CosignerComponentKeyType < b.CosignerComponentKeyType
		}
		if aKey, bKey := strings.ToLower(a.CosignerPublicKeyHex), strings.ToLower(b.CosignerPublicKeyHex); aKey != bKey {
			return aKey < bKey
		}
		return a.TargetIndex < b.TargetIndex
	})
	return ordered
}

// resolveCosigner asks the resolver for a target's cosigner.
func resolveCosigner(ctx context.Context, resolver CosignedCosignerResolver, target cosignedSignTarget) (resolvedCosigner, error) {
	client, componentKey, err := resolver.ResolveCosigner(ctx, target.CosignerPublicKeyHex, target.CosignerComponentKeyType)
	if err != nil {
		return resolvedCosigner{}, &cosignerResolveError{err: err}
	}
	if client == nil {
		return resolvedCosigner{}, &cosignerResolveError{err: fmt.Errorf("cosigner resolver returned no client for prepared transaction %d", target.TargetIndex)}
	}
	return resolvedCosigner{client: client, componentKey: componentKey}, nil
}

type primaryCosignedPassthrough struct {
	response    *GroupSignResponse
	passthrough []AssemblyPassthroughItem
}
