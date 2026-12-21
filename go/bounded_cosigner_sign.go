// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

package aplane

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// cosignedPositionNeedsCosignedFlow reports whether a cosigned2 key's
// transaction requires the cosigned2 component flow. Paths outside
// host.cosigner.required_on (rekey-only spends and Corridor listed rekeys)
// sign directly through /sign unless another transaction from the same sender
// needs the flow (cosignedFlowSenders); missing required_on fails closed into
// cosigned2.
func cosignedPositionNeedsCosignedFlow(key *KeyInfo, txn *types.Transaction) bool {
	if key.Host == nil || key.Host.Cosigner == nil || len(key.Host.Cosigner.RequiredOn) == 0 {
		return true
	}
	if txn.RekeyTo.IsZero() {
		return slices.Contains(key.Host.Cosigner.RequiredOn, ComponentPathSpend)
	}
	return slices.Contains(key.Host.Cosigner.RequiredOn, ComponentPathSpendingRekey)
}

// cosignedFlowSenders are the senders with a transaction that needs the
// cosigned2 flow. Each of their transactions is a base target, a path without
// a cosigner (a listed rekey) included: the sender's first transaction carries
// the cosigner's one signature for them all, so the signer takes them only
// together, where the cosigner judges each.
func cosignedFlowSenders(prepared []PreparedTransaction, signerKeys []KeyInfo) map[types.Address]bool {
	senders := make(map[types.Address]bool)
	for _, item := range prepared {
		if item.Transaction == nil {
			continue
		}
		if key, ok := findSpendableKey(signerKeys, item.AuthAddress); ok && key.SigningFlow == SigningFlowCosigned2 && cosignedPositionNeedsCosignedFlow(&key, item.Transaction) {
			senders[item.Transaction.Sender] = true
		}
	}
	return senders
}

// signPreparedCosignedGroup is the cosigned2 choreography behind
// SignPreparedCosignedGroup, for a prepared group with one or more cosigned
// targets.
func signPreparedCosignedGroup(ctx context.Context, opts PreparedCosignedGroupOptions) (*CosignedSignResult, error) {
	if opts.UserClient == nil {
		return nil, fmt.Errorf("user client is required")
	}
	resolver := cosignerResolverFor(opts)
	prepared := opts.PreparedGroup.Transactions
	if len(prepared) == 0 {
		return nil, fmt.Errorf("prepared group is empty")
	}

	requests := make([]SignRequest, len(prepared))
	targets := make([]cosignedSignTarget, 0, len(prepared))
	primaryTargets := make([]cosignedPrimarySignTarget, 0, len(prepared))
	appCallInfo := make(map[int]*AppCallInfo, len(prepared))
	targetResources := make(map[int]*LogicSigResourceUsage)
	targetMaxFees := make(map[int]hostFeeCeiling)
	// One read of the signer's keys for the whole group, refreshed when its
	// keyset revision has changed since the list was cached.
	signerKeys, err := opts.UserClient.ListKeysIfKeysetChangedWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve signer keys: %w", err)
	}
	cosignedSenders := cosignedFlowSenders(prepared, signerKeys)
	for i, item := range prepared {
		if len(item.SignedTransaction) != 0 {
			return nil, fmt.Errorf("prepared transaction %d: passthrough entries are not supported in prepared cosigned groups", i)
		}
		if item.Transaction == nil {
			return nil, fmt.Errorf("prepared transaction %d: transaction is required", i)
		}
		if item.AuthAddress == "" {
			return nil, fmt.Errorf("prepared transaction %d: auth address is required", i)
		}
		// The key's flow, resources and fee ceiling decide how the position
		// is signed, so they come from the signer's own record of the key,
		// never from the caller: the spendable key for the position's auth
		// address, the same selection the prepare helpers make.
		found, ok := findSpendableKey(signerKeys, item.AuthAddress)
		if !ok {
			return nil, fmt.Errorf("prepared transaction %d: %w: %s is not available for signing", i, ErrKeyNotFound, item.AuthAddress)
		}
		key := &found
		appCallInfo[i] = item.AppCallInfo

		switch {
		case key.SigningFlow == SigningFlowCosigned2 && cosignedSenders[item.Transaction.Sender]:
			// The key must publish resources for the position's path, and a
			// rekey must be one it authorizes. The signer plans the group, and
			// its base component reports what it planned for the target.
			if resources, err := selectedPreparedResources(key, item.Transaction); err != nil {
				return nil, fmt.Errorf("prepared transaction %d: %w", i, err)
			} else if resources == nil {
				return nil, fmt.Errorf("prepared transaction %d: host LogicSig resources are unavailable", i)
			}
			req, err := item.SignRequest()
			if err != nil {
				return nil, fmt.Errorf("prepared transaction %d: %w", i, err)
			}
			requests[i] = req
			if key.Host == nil {
				return nil, fmt.Errorf("prepared transaction %d: host metadata is required", i)
			}
			if key.Host.Cosigner == nil || len(key.Host.Cosigner.RequiredOn) == 0 {
				return nil, fmt.Errorf("prepared transaction %d: host cosigner required_on metadata is required", i)
			}
			requiredOn := slices.Clone(key.Host.Cosigner.RequiredOn)
			ceiling, hasCeiling, err := boundedFeeCeiling(key.Host, item.Transaction.Type)
			if err != nil {
				return nil, fmt.Errorf("prepared transaction %d: %w", i, err)
			}
			if hasCeiling {
				targetMaxFees[i] = ceiling
			}
			maySkipCosigner := !cosignedPositionNeedsCosignedFlow(key, item.Transaction) ||
				(!item.Transaction.RekeyTo.IsZero() && key.Host.RekeyList != nil)
			targets = append(targets, cosignedSignTarget{
				TargetIndex:              i,
				CosignedAccount:          item.AuthAddress,
				CosignerPublicKeyHex:     boundedCosignerPublicKey(key),
				CosignerComponentKeyType: boundedCosignerComponentKeyType(key),
				CosignerRequiredOn:       requiredOn,
				AppCallInfo:              item.AppCallInfo,
				MaySkipCosigner:          maySkipCosigner,
			})
		default:
			if key.SigningFlow != "" && key.SigningFlow != SigningFlowCosigned2 {
				return nil, fmt.Errorf("prepared transaction %d: signer key requires signing flow %q, which this SDK does not support; upgrade the SDK", i, key.SigningFlow)
			}
			// The signer holds this position's key, so it is sent as the
			// signer's own: in sign mode on /plan, and as a contextual
			// position with auth_address on /sign/component. The signer sizes
			// it from its records in both and can put the group's
			// authorization charge on it. Sent as foreign with a size hint,
			// it was immutable, and the cosigned targets paid its charge.
			req, err := item.SignRequest()
			if err != nil {
				return nil, fmt.Errorf("prepared transaction %d: %w", i, err)
			}
			requests[i] = req
			primaryTargets = append(primaryTargets, cosignedPrimarySignTarget{
				TargetIndex: i,
				AuthAddress: item.AuthAddress,
				LsigArgs:    encodeCosignedLsigArgs(item.LsigArgs),
				AppCallInfo: item.AppCallInfo,
			})
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("prepared group has no position that needs the cosigned flow; use SendPrepared or /sign")
	}
	// Every cosigner a target is sure to need is found before anything is
	// asked to sign, so a cosigner that cannot be found fails the call with
	// nothing signed. A target whose path is outside required_on, or a rekey
	// on an account with a rekey-to list, which may take the listed path, may
	// need no cosigner, so its cosigner is found only once its base component
	// says it needs one.
	resolved := make(map[int]resolvedCosigner, len(targets))
	for _, target := range inResolveOrder(targets) {
		if target.MaySkipCosigner {
			continue
		}
		cosigner, err := resolveCosigner(ctx, resolver, target)
		if err != nil {
			return nil, err
		}
		resolved[target.TargetIndex] = cosigner
	}

	planResp, err := opts.UserClient.PlanRequestsWithContext(ctx, requests)
	if err != nil {
		return nil, fmt.Errorf("cosigned group planning failed: %w", err)
	}
	planned, err := decodeCanonicalGroup(planResp.Transactions)
	if err != nil {
		return nil, fmt.Errorf("signer returned invalid cosigned canonical group: %w", err)
	}
	// PlanRequestsWithContext has already checked the plan against the
	// requests: only reported fee raises and group assignment on original
	// positions, and canonical resource dummies after them.
	if err := validateBoundedTargetFees(planned, targetMaxFees); err != nil {
		return nil, err
	}
	componentReq := ComponentRequest{GroupBytesHex: append([]string(nil), planResp.Transactions...)}
	targetSet := make(map[int]bool, len(targets))
	for _, target := range targets {
		targetSet[target.TargetIndex] = true
	}
	for i, request := range requests {
		if targetSet[i] {
			componentReq.Targets = append(componentReq.Targets, ComponentTarget{TargetIndex: i, Kind: ComponentTargetKindBase, AuthAddress: request.AuthAddress, LsigArgs: request.LsigArgs, AppCallInfo: request.AppCallInfo})
		} else {
			// The user signer's approval shows the other positions' app calls.
			componentReq.ContextualPositions = append(componentReq.ContextualPositions, ComponentContextPosition{TargetIndex: i, AuthAddress: request.AuthAddress, LsigArgs: request.LsigArgs, AppCallInfo: appCallInfo[i]})
		}
	}
	for i := len(prepared); i < len(planResp.Transactions); i++ {
		componentReq.DummyPositions = append(componentReq.DummyPositions, ComponentDummyPosition{TargetIndex: i})
	}
	componentResp, err := opts.UserClient.RequestComponentsWithContext(ctx, componentReq)
	if err != nil {
		return nil, fmt.Errorf("base component signing failed: %w", err)
	}
	components := make(map[int]Component, len(componentResp.Components))
	targetsByIndex := make(map[int]cosignedSignTarget, len(targets))
	for _, target := range targets {
		targetsByIndex[target.TargetIndex] = target
	}
	for _, component := range componentResp.Components {
		target, ok := targetsByIndex[component.TargetIndex]
		if !ok || component.Kind != ComponentTargetKindBase || component.AuthAddress != target.CosignedAccount {
			return nil, fmt.Errorf("signer returned unexpected base component target %d", component.TargetIndex)
		}
		if _, duplicate := components[component.TargetIndex]; duplicate {
			return nil, fmt.Errorf("signer returned duplicate base component target %d", component.TargetIndex)
		}
		components[component.TargetIndex] = component
	}
	for _, target := range targets {
		component, ok := components[target.TargetIndex]
		if !ok {
			return nil, fmt.Errorf("signer returned no base component for target index %d", target.TargetIndex)
		}
		// Budget the position as the signer planned it, which only the
		// signer can: whether a rekey target is listed is not public, and the
		// account's later transactions in the group leave the cosigner's
		// signature to its first.
		if component.LsigResources != nil {
			resources := *component.LsigResources
			targetResources[target.TargetIndex] = &resources
		}
	}

	result := &CosignedSignResult{BoundedComponentResponse: componentResp, PlanMutations: planResp.Mutations}
	primary, err := requestBoundedPrimaryPassthrough(
		ctx, opts.UserClient, planResp.Transactions, len(prepared),
		targetsByIndex, targetResources, primaryTargets,
	)
	if err != nil {
		return nil, err
	}
	if primary != nil {
		result.PrimarySignResponse = primary.response
	}

	// The user side is complete, including ordinary primary positions. Only
	// now may the SDK disclose the frozen group to the cosigner endpoint.
	cosignerOpts := cosignerRequestOptions{
		Resolver:       resolver,
		Resolved:       resolved,
		GroupBytesHex:  planResp.Transactions,
		AppCallInfo:    appCallInfo,
		DummyPositions: contiguousIndices(len(prepared), len(planResp.Transactions)),
	}
	// Only paths listed in host.cosigner.required_on take a cosigner component,
	// so the cosigner sees only the targets that need it, and none when none do.
	cosigned := make([]cosignedSignTarget, 0, len(targets))
	for _, target := range targets {
		if components[target.TargetIndex].NeedsCosignerFor(target.CosignerRequiredOn) {
			cosigned = append(cosigned, target)
		}
	}
	cosignerSignatures := map[int]cosignedComponentSignature{}
	if len(cosigned) > 0 {
		cosignerSignatures, err = requestCosignerComponentSignatures(ctx, cosignerOpts, cosigned, result)
		if err != nil {
			return nil, err
		}
	}
	passthrough := make([]AssemblyPassthroughItem, 0, len(planned)-len(targets))
	if primary != nil {
		passthrough = append(passthrough, primary.passthrough...)
	}
	dummies, err := signCosignedDummies(*prepared[0].Transaction, planned[0].Group, planned[len(prepared):], len(prepared))
	if err != nil {
		return nil, err
	}
	passthrough = append(passthrough, dummies...)

	assemblyTargets := make([]AssemblyTarget, 0, len(targets))
	for _, target := range targets {
		component := components[target.TargetIndex]
		assemblyTarget := AssemblyTarget{
			TargetIndex:         target.TargetIndex,
			AuthAddress:         target.CosignedAccount,
			BaseSignatures:      append([]string(nil), component.BaseSignatures...),
			RuntimeArgs:         cloneStringMap(component.RuntimeArgs),
			AssemblyReceipt:     component.AssemblyReceipt,
			BaseSourceRequestID: componentResp.RequestID,
		}
		if component.NeedsCosignerFor(target.CosignerRequiredOn) {
			cosigner, ok := cosignerSignatures[target.TargetIndex]
			if !ok {
				return nil, fmt.Errorf("missing cosigner component signature for target %d", target.TargetIndex)
			}
			assemblyTarget.CosignerSignature = cosigner.signature
			assemblyTarget.CosignerSourceRequestID = cosigner.requestID
		}
		assemblyTargets = append(assemblyTargets, assemblyTarget)
	}
	assemblyResp, err := opts.UserClient.RequestAssembleWithContext(ctx, AssemblyRequest{
		RequestID:     opts.AssemblyRequestID,
		GroupBytesHex: append([]string(nil), planResp.Transactions...),
		Targets:       assemblyTargets,
		Passthrough:   passthrough,
	})
	if err != nil {
		return nil, fmt.Errorf("cosigned assembly failed: %w", err)
	}
	if err := verifyAssembledGroup(planResp.Transactions, assemblyResp.SignedGroup); err != nil {
		return nil, err
	}
	signedGroup, err := signedGroupFromHex(assemblyResp.SignedGroup)
	if err != nil {
		return nil, err
	}
	result.BoundedAssemblyResponse = assemblyResp
	result.SignedGroup = signedGroup
	return result, nil
}

func requestBoundedPrimaryPassthrough(
	ctx context.Context,
	client *SignerClient,
	groupBytesHex []string,
	originalCount int,
	targets map[int]cosignedSignTarget,
	targetResources map[int]*LogicSigResourceUsage,
	primaryTargets []cosignedPrimarySignTarget,
) (*primaryCosignedPassthrough, error) {
	if len(primaryTargets) == 0 {
		return nil, nil
	}
	primaryByIndex := make(map[int]cosignedPrimarySignTarget, len(primaryTargets))
	for _, target := range primaryTargets {
		if target.TargetIndex < 0 || target.TargetIndex >= originalCount {
			return nil, fmt.Errorf("primary target %d out of range", target.TargetIndex)
		}
		if _, duplicate := primaryByIndex[target.TargetIndex]; duplicate {
			return nil, fmt.Errorf("duplicate primary target index %d", target.TargetIndex)
		}
		primaryByIndex[target.TargetIndex] = target
	}
	requests := make([]SignRequest, len(groupBytesHex))
	for i, txnHex := range groupBytesHex {
		switch {
		case i >= originalCount:
			requests[i] = SignRequest{
				TxnBytesHex: txnHex, LsigResources: cosignedDummyLogicSigResources(),
			}
		case targets[i].CosignedAccount != "":
			if targetResources[i] == nil {
				return nil, fmt.Errorf("signer returned no lsig_resources for the base component of target %d", i)
			}
			requests[i] = SignRequest{TxnBytesHex: txnHex, LsigResources: targetResources[i]}
		default:
			target, ok := primaryByIndex[i]
			if !ok {
				return nil, fmt.Errorf("group position %d has no cosigned or primary target", i)
			}
			requests[i] = SignRequest{
				AuthAddress: target.AuthAddress,
				TxnBytesHex: txnHex,
				LsigArgs:    cloneStringMap(target.LsigArgs),
				AppCallInfo: target.AppCallInfo,
			}
		}
	}
	response, err := client.SignGroupWithContext(ctx, GroupSignRequest{Requests: requests})
	if err != nil {
		return nil, fmt.Errorf("signing non-cosigned group positions failed: %w", err)
	}
	passthrough := make([]AssemblyPassthroughItem, 0, len(primaryByIndex))
	for index := range primaryByIndex {
		if index >= len(response.Signed) || response.Signed[index] == "" {
			return nil, fmt.Errorf("primary signer returned no signed transaction for target %d", index)
		}
		// SignGroupWithContext checks the response against the request under
		// the reported mutations. This group is frozen, so no mutation is
		// acceptable: the signed position must be the planned bytes exactly.
		if err := signedTxnMatchesCanonical("primary passthrough", index, response.Signed[index], groupBytesHex[index]); err != nil {
			return nil, err
		}
		passthrough = append(passthrough, AssemblyPassthroughItem{
			TargetIndex: index, SignedTxnHex: response.Signed[index],
		})
	}
	sort.Slice(passthrough, func(i, j int) bool {
		return passthrough[i].TargetIndex < passthrough[j].TargetIndex
	})
	return &primaryCosignedPassthrough{response: response, passthrough: passthrough}, nil
}

// decodeCanonicalGroup decodes a frozen cosigned group. Beyond the shared
// canonical-bytes and canonical-group-ID checks, a single transaction must
// carry no group ID.
func decodeCanonicalGroup(groupHex []string) ([]types.Transaction, error) {
	if len(groupHex) == 0 {
		return nil, fmt.Errorf("canonical group is empty")
	}
	if len(groupHex) > types.MaxTxGroupSize {
		return nil, fmt.Errorf("canonical group size %d exceeds max %d", len(groupHex), types.MaxTxGroupSize)
	}
	txns := make([]types.Transaction, len(groupHex))
	for i, encoded := range groupHex {
		raw, err := hex.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("transaction %d is invalid hex: %w", i, err)
		}
		txns[i], err = decodeCanonicalTxn(raw)
		if err != nil {
			return nil, fmt.Errorf("transaction %d: %w", i, err)
		}
	}
	if len(txns) == 1 {
		if txns[0].Group != (types.Digest{}) {
			return nil, fmt.Errorf("singleton transaction must not have a group ID")
		}
		return txns, nil
	}
	if _, err := validateCanonicalGroupID(txns); err != nil {
		return nil, err
	}
	return txns, nil
}

// Host contracts this SDK signs for.
const (
	HostContractBounded2 = "bounded2"
	HostContractBounded3 = "bounded3"
	HostContractPlain1   = "plain1"
)

// hostFeeCeiling is the on-chain fee ceiling on one transaction, with the name of
// the bounds field it came from.
type hostFeeCeiling struct {
	field string
	max   uint64
}

// boundedFeeCeiling returns the on-chain fee ceiling on a transaction of
// txType from the account, and whether there is one. A bounded2 host caps
// every transaction with max_fee, which it always has. A bounded3 host caps a
// key registration with keyreg_max_fee and every other transaction with
// max_fee; an absent one is no ceiling, never zero. A plain host has no
// bounds. A contract this SDK doesn't know, or bounds that contradict the
// contract, fail closed.
func boundedFeeCeiling(info *HostInfo, txType types.TxType) (hostFeeCeiling, bool, error) {
	switch info.Contract {
	case HostContractBounded2:
		if info.Bounds == nil {
			return hostFeeCeiling{}, false, fmt.Errorf("host contract %s has no bounds", info.Contract)
		}
		if info.Bounds.MaxFee == nil {
			return hostFeeCeiling{}, false, fmt.Errorf("host contract %s has no max_fee, which a bounded2 host always has", info.Contract)
		}
		if info.Bounds.KeyregMaxFee != nil {
			return hostFeeCeiling{}, false, fmt.Errorf("host contract %s has keyreg_max_fee, which a bounded2 host never has", info.Contract)
		}
		return hostFeeCeiling{field: "max_fee", max: *info.Bounds.MaxFee}, true, nil
	case HostContractBounded3:
		if info.Bounds == nil {
			return hostFeeCeiling{}, false, fmt.Errorf("host contract %s has no bounds", info.Contract)
		}
		field, ceiling := "max_fee", info.Bounds.MaxFee
		if txType == types.KeyRegistrationTx {
			field, ceiling = "keyreg_max_fee", info.Bounds.KeyregMaxFee
		}
		if ceiling == nil {
			return hostFeeCeiling{}, false, nil
		}
		return hostFeeCeiling{field: field, max: *ceiling}, true, nil
	case HostContractPlain1:
		if info.Bounds != nil {
			return hostFeeCeiling{}, false, fmt.Errorf("host contract %s has bounds, which a plain host never has", info.Contract)
		}
		return hostFeeCeiling{}, false, nil
	default:
		return hostFeeCeiling{}, false, fmt.Errorf("host contract %q is not supported by this SDK; upgrade it", info.Contract)
	}
}

func validateBoundedTargetFees(planned []types.Transaction, ceilings map[int]hostFeeCeiling) error {
	for index, ceiling := range ceilings {
		if index < 0 || index >= len(planned) {
			return fmt.Errorf("cosigned target index %d is outside planned group", index)
		}
		if fee := uint64(planned[index].Fee); fee > ceiling.max {
			return fmt.Errorf("bounded target %d fee %d exceeds advertised %s %d", index, fee, ceiling.field, ceiling.max)
		}
	}
	return nil
}

func boundedCosignerPublicKey(key *KeyInfo) string {
	if key != nil && key.Host != nil && key.Host.Cosigner != nil &&
		key.Host.Cosigner.PublicKeyHex != "" {
		return key.Host.Cosigner.PublicKeyHex
	}
	if key == nil || key.Parameters == nil {
		return ""
	}
	return key.Parameters["cosigner_public_key"]
}

func boundedCosignerComponentKeyType(key *KeyInfo) string {
	if key == nil {
		return ""
	}
	if key.CosignerComponentKeyType != "" {
		return key.CosignerComponentKeyType
	}
	if key.Host != nil && key.Host.Cosigner != nil {
		return key.Host.Cosigner.ComponentKeyType
	}
	return ""
}

func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	cloned := make(map[string]string, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}
