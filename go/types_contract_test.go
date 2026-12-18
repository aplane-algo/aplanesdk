// SPDX-License-Identifier: MIT
// Copyright (C) 2026 APlane Project LLC

package aplane

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

const (
	contractFixtureManifestName          = "fixture_manifest.json"
	contractFixtureHashManifestName      = "SHA256SUMS"
	contractErrorCodesFixtureName        = "error_codes.json"
	contractErrorClassificationsFileName = "error_code_classifications.json"
	contractFixtureSchemaVersion         = 1
)

type contractFixtureManifest struct {
	SchemaVersion int      `json:"schema_version"`
	Fixtures      []string `json:"fixtures"`
}

type contractErrorCodesFixture struct {
	SchemaVersion int      `json:"schema_version"`
	Codes         []string `json:"codes"`
}

type contractErrorClassificationsFixture struct {
	SchemaVersion   int               `json:"schema_version"`
	Classifications map[string]string `json:"classifications"`
}

func sdkContractFixturePath(t *testing.T, name string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve test file path")
	}
	return filepath.Join(filepath.Dir(file), "..", "contracts", "signerapi", name)
}

func sdkContractFixtureDir(t *testing.T) string {
	t.Helper()
	return filepath.Dir(sdkContractFixturePath(t, "README.md"))
}

func committedSDKContractFixtureNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(sdkContractFixtureDir(t))
	if err != nil {
		t.Fatalf("read contract fixture dir: %v", err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") && !isContractMetadataFile(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names
}

func expectedSDKContractFixtureNames(t *testing.T) []string {
	t.Helper()
	var manifest contractFixtureManifest
	readContractMetadata(t, contractFixtureManifestName, &manifest)
	if manifest.SchemaVersion != contractFixtureSchemaVersion {
		t.Fatalf("%s schema_version = %d, want %d", contractFixtureManifestName, manifest.SchemaVersion, contractFixtureSchemaVersion)
	}
	names := sortedUniqueStrings(t, contractFixtureManifestName, manifest.Fixtures)
	for _, name := range names {
		if !strings.HasSuffix(name, ".json") {
			t.Fatalf("%s contains non-json fixture %q", contractFixtureManifestName, name)
		}
		if isContractMetadataFile(name) {
			t.Fatalf("%s must list API payload fixtures only, not metadata file %q", contractFixtureManifestName, name)
		}
	}
	return names
}

func isContractMetadataFile(name string) bool {
	switch name {
	case contractFixtureManifestName, contractErrorCodesFixtureName, contractErrorClassificationsFileName:
		return true
	default:
		return false
	}
}

func readContractMetadata(t *testing.T, name string, out any) {
	t.Helper()
	raw, err := os.ReadFile(sdkContractFixturePath(t, name))
	if err != nil {
		t.Fatalf("read contract metadata %s: %v", name, err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("unmarshal contract metadata %s: %v", name, err)
	}
}

func assertSDKContractRoundTrip[T any](t *testing.T, name string) {
	t.Helper()
	raw, err := os.ReadFile(sdkContractFixturePath(t, name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}

	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("unmarshal %s into SDK type: %v", name, err)
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s from SDK type: %v", name, err)
	}

	var want any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("unmarshal fixture %s as generic JSON: %v", name, err)
	}
	var got any
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatalf("unmarshal round-tripped %s as generic JSON: %v", name, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round-trip mismatch for %s\nwant: %#v\n got: %#v", name, want, got)
	}
}

func TestGoSDKContractFixturesRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		run  func(*testing.T, string)
	}{
		{"group_sign_request_mixed.json", assertSDKContractRoundTrip[GroupSignRequest]},
		{"group_sign_request_native_pq.json", assertSDKContractRoundTrip[GroupSignRequest]},
		{"group_sign_request_passthrough_lsig.json", assertSDKContractRoundTrip[GroupSignRequest]},
		{"group_sign_response_mutated.json", assertSDKContractRoundTrip[GroupSignResponse]},
		{"group_plan_response_mutated.json", assertSDKContractRoundTrip[PlanGroupResponse]},
		{"component_request.json", assertSDKContractRoundTrip[ComponentRequest]},
		{"component_response.json", assertSDKContractRoundTrip[ComponentResponse]},
		{"assembly_request_mixed.json", assertSDKContractRoundTrip[AssemblyRequest]},
		{"assembly_response.json", assertSDKContractRoundTrip[AssemblyResponse]},
		{"keys_response_generic.json", assertSDKContractRoundTrip[KeysResponse]},
		{"keys_response_component.json", assertSDKContractRoundTrip[KeysResponse]},
		{"keys_response_plain_host.json", assertSDKContractRoundTrip[KeysResponse]},
		{"keys_response_bounded.json", assertSDKContractRoundTrip[KeysResponse]},
		{"keys_response_rotating_wotsc.json", assertSDKContractRoundTrip[KeysResponse]},
		{"keys_response_rotating_xmss.json", assertSDKContractRoundTrip[KeysResponse]},
		{"rotating_prepare_request.json", assertSDKContractRoundTrip[RotatingPrepareRequest]},
		{"rotating_prepare_response.json", assertSDKContractRoundTrip[RotatingPrepareResponse]},
		{"rotating_sign_request.json", assertSDKContractRoundTrip[RotatingSignRequest]},
		{"rotating_sign_response.json", assertSDKContractRoundTrip[RotatingSignResponse]},
		{"keytypes_response_full.json", assertSDKContractRoundTrip[KeyTypesResponse]},
		{"keytypes_response_bounded.json", assertSDKContractRoundTrip[KeyTypesResponse]},
		{"keytypes_response_per_key.json", assertSDKContractRoundTrip[KeyTypesResponse]},
		{"admin_generate_request_generic.json", assertSDKContractRoundTrip[generateRequest]},
		{"admin_generate_response_generic.json", assertSDKContractRoundTrip[GenerateResult]},
		{"admin_generate_response_component.json", assertSDKContractRoundTrip[GenerateResult]},
		{"admin_generate_prepare_response_plain_host.json", assertSDKContractRoundTrip[GeneratePreparation]},
		{"cosigners_response.json", assertSDKContractRoundTrip[cosignersResponse]},
		{"policy_context_response.json", assertSDKContractRoundTrip[PolicyContext]},
		{"policy_document_response_default.json", assertSDKContractRoundTrip[PolicyDocument]},
		{"policy_document_response_own.json", assertSDKContractRoundTrip[PolicyDocument]},
		{"asset_lookup_request.json", assertSDKContractRoundTrip[assetLookupRequest]},
		{"asset_lookup_response.json", assertSDKContractRoundTrip[assetLookupResponse]},
		{"admin_delete_response_success.json", assertSDKContractRoundTrip[deleteKeyResponse]},
		{"cancel_sign_request.json", assertSDKContractRoundTrip[CancelSignRequest]},
		{"cancel_sign_response_not_found.json", assertSDKContractRoundTrip[CancelSignResponse]},
		{"cancel_sign_response_success.json", assertSDKContractRoundTrip[CancelSignResponse]},
		{"error_response.json", assertSDKContractRoundTrip[ErrorResponse]},
		{"health_response_ready.json", assertSDKContractRoundTrip[HealthResponse]},
		{"status_response_ready.json", assertSDKContractRoundTrip[StatusResponse]},
		{"status_response_rotating.json", assertSDKContractRoundTrip[StatusResponse]},
		{"rotating_recover_request.json", assertSDKContractRoundTrip[RotatingRecoverRequest]},
		{"rotating_recover_response.json", assertSDKContractRoundTrip[RotatingRecoverResponse]},
		{"rotating_recover_response_lookup.json", assertSDKContractRoundTrip[RotatingRecoverResponse]},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.run(t, tt.name)
		})
	}
}

func TestGoSDKContractRotatingStageLookup(t *testing.T) {
	var status StatusResponse
	readContractMetadata(t, "status_response_rotating.json", &status)
	if len(status.Rotating) != 3 {
		t.Fatalf("rotating entries = %d, want 3", len(status.Rotating))
	}
	stopped := status.Rotating[0].Recovery
	if stopped == nil || stopped.Lookup == nil || stopped.Lookup.Outcome != "candidate" ||
		stopped.Lookup.Stage == nil || *stopped.Lookup.Stage != 418 || stopped.Lookup.Probe != "missed" ||
		stopped.Lookup.TxID == "" || stopped.Lookup.Round != 123400 {
		t.Fatalf("stopped grant's lookup = %+v", stopped)
	}
	if status.Rotating[1].Recovery != nil {
		t.Fatalf("a live stage reports recovery %+v", status.Rotating[1].Recovery)
	}
	active := status.Rotating[2].Recovery
	if active == nil || !active.Active || active.Lookup == nil || active.Lookup.Outcome != "unavailable" ||
		active.Lookup.Stage != nil || active.Lookup.Probe != "" || active.Lookup.TxID != "" || active.Lookup.Round != 0 {
		t.Fatalf("active grant's lookup = %+v", active)
	}

	var cancelled RotatingRecoverResponse
	readContractMetadata(t, "rotating_recover_response_lookup.json", &cancelled)
	if cancelled.Action != "cancel" || cancelled.Recovery.Lookup == nil ||
		cancelled.Recovery.Lookup.Probe != "already_cached" || cancelled.Recovery.Lookup.Stage == nil ||
		*cancelled.Recovery.Lookup.Stage != 418 {
		t.Fatalf("cancelled grant = %+v", cancelled)
	}
}

func TestGoSDKComponentRequestFixtureValidates(t *testing.T) {
	var request ComponentRequest
	readContractMetadata(t, "component_request.json", &request)
	if err := request.Validate(); err != nil {
		t.Fatalf("component_request.json does not satisfy its wire validator: %v", err)
	}
}

func TestBoundedInventoryUsesStructuredResources(t *testing.T) {
	raw, err := os.ReadFile(sdkContractFixturePath(t, "keys_response_bounded.json"))
	if err != nil {
		t.Fatalf("read bounded keys fixture: %v", err)
	}
	var response KeysResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatalf("decode bounded keys fixture: %v", err)
	}
	if len(response.Keys) != 3 {
		t.Fatalf("bounded key count = %d, want 3", len(response.Keys))
	}
	key := response.Keys[0]
	if key.SigningFlow != "" {
		t.Fatalf("signing flow = %q, want none: an account without a cosigner signs on /sign", key.SigningFlow)
	}
	if key.LogicSigResources == nil || key.LogicSigResources.Spend == nil || key.LogicSigResources.Spend.ProgramBytes != 5169 || key.LogicSigResources.Spend.ArgumentBytes != 1423 {
		t.Fatalf("spend resources = %#v", key.LogicSigResources)
	}
	if key.Host == nil {
		t.Fatal("host is missing")
	}
	if key.Host.Bounds == nil || len(key.Host.Bounds.SpendEffects) != 3 || key.Host.Bounds.MaxFee != 10_000 ||
		key.Host.Bounds.Layer3Policy != "fixed_allowlist" || len(key.Host.ArgumentLayout) != 1 {
		t.Fatalf("host = %+v, want bounds and static slots", key.Host)
	}
	if key.Host.Contract != "bounded2" {
		t.Fatalf("bounded contract = %q, want bounded2", key.Host.Contract)
	}
	if key.Host.Rekey != "refused" {
		t.Fatalf("bounded rekey = %q, want refused", key.Host.Rekey)
	}
	if key.LogicSigResources.SpendingRekey == nil {
		t.Fatalf("spending_rekey resources = %#v, want them decoded", key.LogicSigResources)
	}
	if paths := key.Host.ArgumentLayout[0].Paths; paths.Spend != "required" || paths.SpendingRekey != "required" {
		t.Fatalf("argument path mask = %+v, want spend and spending_rekey required", paths)
	}

	corridor := response.Keys[1]
	if corridor.SigningFlow != SigningFlowCosigned2 ||
		corridor.CosignerComponentKeyType != KeyTypeWitnessFalcon1024 {
		t.Fatalf("Corridor routing = %q/%q, want bounded cosigner flow", corridor.SigningFlow, corridor.CosignerComponentKeyType)
	}
	if corridor.Host == nil || corridor.Host.Cosigner == nil {
		t.Fatalf("Corridor host = %+v, want cosigner metadata", corridor.Host)
	}
	if cosigner := corridor.Host.Cosigner; cosigner.PublicKeyHex == "" ||
		cosigner.ComponentKeyID == "" || len(cosigner.RequiredOn) != 1 || cosigner.RequiredOn[0] != "spend" {
		t.Fatalf("Corridor cosigner metadata = %+v, want routable spend authorization", cosigner)
	}
	if corridor.Host.Contract != "bounded2" || corridor.Host.Rekey != "refused" {
		t.Fatalf("Corridor contract/rekey = %q/%q, want bounded2/refused", corridor.Host.Contract, corridor.Host.Rekey)
	}

	rekeyOnly := response.Keys[2]
	if rekeyOnly.SigningFlow != SigningFlowCosigned2 || rekeyOnly.Host == nil || rekeyOnly.Host.Cosigner == nil {
		t.Fatalf("rekey-only key = %+v, want cosigned2 with cosigner metadata", rekeyOnly)
	}
	if !reflect.DeepEqual(rekeyOnly.Host.Cosigner.RequiredOn, []string{ComponentPathSpendingRekey}) || rekeyOnly.Host.Rekey != "spending_key" {
		t.Fatalf("rekey-only required_on/rekey = %v/%q, want [spending_rekey]/spending_key", rekeyOnly.Host.Cosigner.RequiredOn, rekeyOnly.Host.Rekey)
	}
	if rekeyOnly.LogicSigResources == nil || rekeyOnly.LogicSigResources.Spend == nil || rekeyOnly.LogicSigResources.Spend.ArgumentBytes != 1423 ||
		rekeyOnly.LogicSigResources.SpendingRekey == nil || rekeyOnly.LogicSigResources.SpendingRekey.ArgumentBytes != 2846 {
		t.Fatalf("rekey-only resources = %+v", rekeyOnly.LogicSigResources)
	}

	raw, err = os.ReadFile(sdkContractFixturePath(t, "keytypes_response_bounded.json"))
	if err != nil {
		t.Fatalf("read bounded keytypes fixture: %v", err)
	}
	var keyTypes KeyTypesResponse
	if err := json.Unmarshal(raw, &keyTypes); err != nil {
		t.Fatalf("decode bounded keytypes fixture: %v", err)
	}
	if len(keyTypes.KeyTypes) != 2 {
		t.Fatalf("bounded key type count = %d, want 2", len(keyTypes.KeyTypes))
	}
	for _, keyType := range keyTypes.KeyTypes {
		if authorization := keyType.Host; authorization == nil ||
			authorization.Contract != "bounded2" || authorization.Rekey != "refused" {
			t.Fatalf("%s host = %+v, want bounded2 with rekeys refused", keyType.KeyType, authorization)
		}
	}
	corridorType := keyTypes.KeyTypes[1]
	if corridorType.SigningFlow != SigningFlowCosigned2 ||
		!reflect.DeepEqual(corridorType.CosignerComponentKeyTypes, []string{KeyTypeWitnessFalcon1024}) ||
		corridorType.Host == nil || corridorType.Host.Cosigner == nil {
		t.Fatalf("Corridor key type routing = %+v, want bounded cosigner metadata", corridorType)
	}

	raw, err = os.ReadFile(sdkContractFixturePath(t, "keytypes_response_per_key.json"))
	if err != nil {
		t.Fatalf("read per-key keytypes fixture: %v", err)
	}
	var perKeyTypes KeyTypesResponse
	if err := json.Unmarshal(raw, &perKeyTypes); err != nil {
		t.Fatalf("decode per-key keytypes fixture: %v", err)
	}
	if len(perKeyTypes.KeyTypes) == 0 {
		t.Fatal("per-key keytypes fixture is empty")
	}
	perKeyType := perKeyTypes.KeyTypes[0]
	if !perKeyType.PerKeyContract || perKeyType.SigningFlow != "" || perKeyType.Host != nil {
		t.Fatalf("per-key key type = %+v, want per-key contract with no fixed flow or profile", perKeyType)
	}
	if want := []string{KeyTypeWitnessFalcon1024, KeyTypeWitnessEd25519}; !reflect.DeepEqual(perKeyType.CosignerComponentKeyTypes, want) {
		t.Fatalf("per-key cosigner component key types = %#v, want %#v", perKeyType.CosignerComponentKeyTypes, want)
	}
}

func TestSDKProductionSurfaceExcludesCosignerReferenceSync(t *testing.T) {
	roots := []struct {
		path string
		ext  string
	}{
		{path: ".", ext: ".go"},
		{path: "../python/aplanesdk", ext: ".py"},
		{path: "../typescript/src", ext: ".ts"},
	}
	forbidden := []string{
		"AdminSyncCosigner",
		"SyncCosignerReferences",
		"sync_cosigner_references",
		"syncCosignerReferences",
		"/admin/cosigners/sync",
		"cosigners.sync",
	}

	for _, root := range roots {
		err := filepath.WalkDir(root.path, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || filepath.Ext(path) != root.ext || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, token := range forbidden {
				if strings.Contains(string(content), token) {
					t.Errorf("%s exposes retired cosigner-reference sync token %q", path, token)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan SDK production surface %s: %v", root.path, err)
		}
	}
}

func TestGoSDKContractStatusMetadata(t *testing.T) {
	raw, err := os.ReadFile(sdkContractFixturePath(t, "status_response_ready.json"))
	if err != nil {
		t.Fatalf("read status fixture: %v", err)
	}
	var resp StatusResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal status fixture: %v", err)
	}
	if resp.NodeRole != "signer" {
		t.Fatalf("NodeRole = %q, want signer", resp.NodeRole)
	}
	if resp.Role != "agent" {
		t.Fatalf("Role = %q, want agent", resp.Role)
	}
	if resp.AgentChanges != "review" {
		t.Fatalf("AgentChanges = %q, want review", resp.AgentChanges)
	}
	if !strings.Contains(resp.BuildVersion, "v0.30.0") {
		t.Fatalf("BuildVersion = %q, want v0.30.0 fixture", resp.BuildVersion)
	}
	if resp.State != "unlocked" {
		t.Fatalf("State = %q, want unlocked", resp.State)
	}
	if resp.KeysetRevision != 4 {
		t.Fatalf("KeysetRevision = %d, want 4", resp.KeysetRevision)
	}
	if resp.ApprovalWaitSeconds != 60 {
		t.Fatalf("ApprovalWaitSeconds = %d, want 60", resp.ApprovalWaitSeconds)
	}
	if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "authenticated prune") {
		t.Fatalf("Warnings = %q, want persistent archive warning", resp.Warnings)
	}
}

func TestGoSDKContractKeyTypeMetadata(t *testing.T) {
	raw, err := os.ReadFile(sdkContractFixturePath(t, "keytypes_response_full.json"))
	if err != nil {
		t.Fatalf("read keytypes fixture: %v", err)
	}
	var resp KeyTypesResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal keytypes fixture: %v", err)
	}
	if len(resp.KeyTypes) != 3 {
		t.Fatalf("KeyTypes length = %d, want 3", len(resp.KeyTypes))
	}
	if !resp.KeyTypes[0].MnemonicImport || resp.KeyTypes[0].AuthorizationKind != AuthorizationKindEd25519 {
		t.Fatal("ed25519 fixture should allow mnemonic import")
	}
	if resp.KeyTypes[1].KeyType != "native.falcon1024" || resp.KeyTypes[1].AuthorizationKind != AuthorizationKindNativePQ {
		t.Fatalf("native Falcon key type metadata = %#v", resp.KeyTypes[1])
	}
	generic := resp.KeyTypes[2]
	if generic.KeyType != "example.generic-policy.v1" {
		t.Fatalf("generic key type = %q, want example.generic-policy.v1", generic.KeyType)
	}
	if generic.DisplayName != "Generic Policy" || generic.AuthorizationKind != AuthorizationKindLogicSig {
		t.Fatalf("generic key type metadata = %#v", generic)
	}
	if generic.MnemonicImport {
		t.Fatal("generic template fixture should not allow mnemonic import")
	}
	if !resp.KeyTypes[0].ValidRekeyTarget || !resp.KeyTypes[1].ValidRekeyTarget || generic.ValidRekeyTarget {
		t.Fatalf("ValidRekeyTarget = %v, %v, %v; want true, true, false",
			resp.KeyTypes[0].ValidRekeyTarget, resp.KeyTypes[1].ValidRekeyTarget, generic.ValidRekeyTarget)
	}
	modes := generic.CreationParams[3].InputModes
	if len(modes) != 2 {
		t.Fatalf("InputModes length = %d, want 2", len(modes))
	}
	if modes[1].Name != "sha256" {
		t.Fatalf("InputModes[1].Name = %q, want sha256", modes[1].Name)
	}
	if modes[1].Transform != "sha256" {
		t.Fatalf("InputModes[1].Transform = %q, want sha256", modes[1].Transform)
	}
	if modes[1].ByteLength != 32 {
		t.Fatalf("InputModes[1].ByteLength = %d, want 32", modes[1].ByteLength)
	}
	if modes[1].InputType != "bytes" {
		t.Fatalf("InputModes[1].InputType = %q, want bytes", modes[1].InputType)
	}
	cosignerParam := generic.CreationParams[4]
	if cosignerParam.Type != "select" {
		t.Fatalf("cosigner param type = %q, want select", cosignerParam.Type)
	}
	if !reflect.DeepEqual(cosignerParam.Options, []string{"lab-cosigner", "backup-cosigner"}) {
		t.Fatalf("cosigner options = %#v", cosignerParam.Options)
	}
}

func TestGoSDKContractCosignerKeyMetadata(t *testing.T) {
	raw, err := os.ReadFile(sdkContractFixturePath(t, "keys_response_component.json"))
	if err != nil {
		t.Fatalf("read component keys fixture: %v", err)
	}
	var component KeysResponse
	if err := json.Unmarshal(raw, &component); err != nil {
		t.Fatalf("unmarshal component keys fixture: %v", err)
	}
	if !component.Keys[0].IsWitnessKey {
		t.Fatal("witness key should be marked IsWitnessKey")
	}
	if component.Keys[0].ValidRekeyTarget {
		t.Fatal("witness key ValidRekeyTarget = true, want false")
	}
	// Witness rows are not spending accounts, so the signer omits the field.
	if got := component.Keys[0].AuthorizationKind; got != "" {
		t.Fatalf("witness AuthorizationKind = %q, want empty", got)
	}

	raw, err = os.ReadFile(sdkContractFixturePath(t, "keys_response_plain_host.json"))
	if err != nil {
		t.Fatalf("read plain host keys fixture: %v", err)
	}
	var plain KeysResponse
	if err := json.Unmarshal(raw, &plain); err != nil {
		t.Fatalf("unmarshal plain host keys fixture: %v", err)
	}
	key := plain.Keys[0]
	if got := key.Parameters["cosigner_public_key"]; got == "" {
		t.Fatal("plain host key missing cosigner_public_key parameter")
	}
	if got := key.AuthorizationKind; got != AuthorizationKindLogicSig {
		t.Fatalf("plain host AuthorizationKind = %q, want %q", got, AuthorizationKindLogicSig)
	}
	// A plain host has no fee ceiling: max_fee is absent, never zero.
	if key.SigningFlow != SigningFlowCosigned2 || key.Host == nil ||
		key.Host.Contract != HostContractPlain1 || key.Host.Bounds != nil {
		t.Fatalf("plain host key = %+v", key)
	}
}

func TestGoSDKContractKeyAuthorizationKind(t *testing.T) {
	raw, err := os.ReadFile(sdkContractFixturePath(t, "keys_response_generic.json"))
	if err != nil {
		t.Fatalf("read generic keys fixture: %v", err)
	}
	var generic KeysResponse
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("unmarshal generic keys fixture: %v", err)
	}
	want := []string{AuthorizationKindEd25519, AuthorizationKindLogicSig, AuthorizationKindNativePQ}
	if len(generic.Keys) != len(want) {
		t.Fatalf("generic keys = %d, want %d", len(generic.Keys), len(want))
	}
	for i, kind := range want {
		if got := generic.Keys[i].AuthorizationKind; got != kind {
			t.Fatalf("key %d AuthorizationKind = %q, want %q", i, got, kind)
		}
	}
	// A native-PQ spending key carries no LogicSig profile. Callers must use
	// AuthorizationKind, not the absence of resources, to classify it.
	if generic.Keys[2].LogicSigResources != nil {
		t.Fatal("native-PQ key should not report LogicSig resources")
	}
}

// A key's label and the principal that generated it are read from /keys,
// and left out they are empty.
func TestGoSDKContractKeyLabelAndGeneratedBy(t *testing.T) {
	var generic KeysResponse
	readContractMetadata(t, "keys_response_generic.json", &generic)
	want := []struct{ label, generatedBy string }{
		{"", "system:product-admin"},
		{"treasury-timelock", "agent:SHA256:EXAMPLEFINGERPRINT000000000000000000000000000"},
		{"", ""},
	}
	if len(generic.Keys) != len(want) {
		t.Fatalf("generic keys = %d, want %d", len(generic.Keys), len(want))
	}
	for i, w := range want {
		if got := generic.Keys[i]; got.Label != w.label || got.GeneratedBy != w.generatedBy {
			t.Fatalf("key %d label, generated_by = %q, %q; want %q, %q", i, got.Label, got.GeneratedBy, w.label, w.generatedBy)
		}
	}
}

func TestGoSDKContractGenerateRequestLabel(t *testing.T) {
	var request generateRequest
	readContractMetadata(t, "admin_generate_request_generic.json", &request)
	if request.Label != "treasury-timelock" || request.KeyType != "example.generic-policy.v1" {
		t.Fatalf("generate request = %+v, want label treasury-timelock", request)
	}
}

// A preparation names its cosigner by Witness Key ID and has no address or
// public key: the account does not exist yet.
func TestGoSDKContractGeneratePreparation(t *testing.T) {
	var preparation GeneratePreparation
	readContractMetadata(t, "admin_generate_prepare_response_plain_host.json", &preparation)
	if preparation.KeyType != "aplane.falcon1024.v1" || preparation.Parameters["rekey_authority"] != "spending_key" {
		t.Fatalf("preparation = %+v", preparation)
	}
	host := preparation.Host
	if host == nil || host.Contract != HostContractPlain1 || host.Bounds != nil || host.Cosigner == nil {
		t.Fatalf("preparation host = %+v", host)
	}
	if host.Cosigner.ComponentKeyID != "cosigner:falcon1024:EXAMPLE" || host.Cosigner.PublicKeyHex != "" ||
		host.Cosigner.ComponentKeyType != KeyTypeWitnessFalcon1024 {
		t.Fatalf("preparation cosigner = %+v", host.Cosigner)
	}
	if len(preparation.Warnings) != 1 {
		t.Fatalf("preparation warnings = %q, want one", preparation.Warnings)
	}
}

func TestGoSDKContractCosigners(t *testing.T) {
	var resp cosignersResponse
	readContractMetadata(t, "cosigners_response.json", &resp)
	want := []CosignerReference{
		{Name: "corridor-cosigner", ComponentKeyType: KeyTypeWitnessFalcon1024, ComponentKeyID: "cosigner:falcon1024:EXAMPLE"},
		{Name: "lab-ed25519", ComponentKeyType: KeyTypeWitnessEd25519, ComponentKeyID: "cosigner:ed25519:EXAMPLE"},
	}
	if !reflect.DeepEqual(resp.Cosigners, want) {
		t.Fatalf("cosigners = %+v, want %+v", resp.Cosigners, want)
	}
}

// An asset whose chain no token names on the node has no network.
func TestGoSDKContractPolicyContext(t *testing.T) {
	var resp PolicyContext
	readContractMetadata(t, "policy_context_response.json", &resp)
	if resp.NodeRole != "signer" || resp.RulesVersion != 1 {
		t.Fatalf("policy context = %+v", resp)
	}
	wantNetworks := []PolicyNetwork{
		{Network: "mainnet", GenesisHash: "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="},
		{Network: "testnet", GenesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI="},
	}
	if !reflect.DeepEqual(resp.Networks, wantNetworks) {
		t.Fatalf("networks = %+v, want %+v", resp.Networks, wantNetworks)
	}
	wantAssets := []PolicyAsset{
		{Network: "mainnet", GenesisHash: "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=", AssetID: 31566704,
			Name: "USDC", UnitName: "USDC", Decimals: 6, Origin: "builtin"},
		{GenesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=", AssetID: 12345,
			Name: "Widget", UnitName: "WDG", Decimals: 2, Origin: "operator"},
	}
	if !reflect.DeepEqual(resp.Assets, wantAssets) {
		t.Fatalf("assets = %+v, want %+v", resp.Assets, wantAssets)
	}
	if resp.ContextSHA256 != strings.Repeat("1", 64) || resp.PolicySetSHA256 != strings.Repeat("2", 64) ||
		resp.SnapshotSHA256 != strings.Repeat("3", 64) {
		t.Fatalf("digests = %q, %q, %q", resp.ContextSHA256, resp.PolicySetSHA256, resp.SnapshotSHA256)
	}
}

// A policy document is the stored text, whose SHA-256 the answer carries.
func TestGoSDKContractPolicyDocuments(t *testing.T) {
	for _, tc := range []struct {
		fixture, selector, source string
	}{
		{"policy_document_response_default.json", "default", "default"},
		{"policy_document_response_own.json", "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM", "own"},
	} {
		var resp PolicyDocument
		readContractMetadata(t, tc.fixture, &resp)
		if resp.Selector != tc.selector || resp.Source != tc.source || resp.SnapshotSHA256 != strings.Repeat("3", 64) {
			t.Fatalf("%s = %+v", tc.fixture, resp)
		}
		digest := sha256.Sum256([]byte(resp.Document))
		if hex.EncodeToString(digest[:]) != resp.SHA256 {
			t.Fatalf("%s sha256 = %s, want the document's digest", tc.fixture, resp.SHA256)
		}
		if !strings.Contains(resp.Document, `"format": "aplane.policy.v1"`) {
			t.Fatalf("%s document = %q", tc.fixture, resp.Document)
		}
	}
}

func TestGoSDKContractAssetLookup(t *testing.T) {
	var request assetLookupRequest
	readContractMetadata(t, "asset_lookup_request.json", &request)
	if request != (assetLookupRequest{Network: "testnet", AssetID: 12345}) {
		t.Fatalf("asset lookup request = %+v", request)
	}
	var resp assetLookupResponse
	readContractMetadata(t, "asset_lookup_response.json", &resp)
	creator := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
	want := AssetObservation{
		Network: "testnet", GenesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=", AssetID: 12345,
		Name: "Widget", UnitName: "WDG", Decimals: 2, Total: "18446744073709551615",
		URL: "https://example.com/widget", Creator: creator, Manager: creator,
	}
	if resp.Asset != want {
		t.Fatalf("asset = %+v, want %+v", resp.Asset, want)
	}
}

func TestGoSDKMapsTemplateProvenanceFields(t *testing.T) {
	raw := []byte(`{
		"keys": [{
			"address": "ADDR1",
			"public_key_hex": "abcd",
			"key_type": "example.generic-policy.v1",
			"template_provenance_status": "conflict",
			"template_provenance_note": "template fingerprint differs"
		}]
	}`)
	var resp KeysResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal keys response: %v", err)
	}
	if got := resp.Keys[0].TemplateProvenanceStatus; got != "conflict" {
		t.Fatalf("TemplateProvenanceStatus = %q, want conflict", got)
	}
	if got := resp.Keys[0].TemplateProvenanceNote; got != "template fingerprint differs" {
		t.Fatalf("TemplateProvenanceNote = %q, want template fingerprint differs", got)
	}
}

func TestGoSDKIgnoresRetiredTemplateAliases(t *testing.T) {
	raw := []byte(`{
		"keys": [{
			"address": "ADDR1",
			"public_key_hex": "abcd",
			"key_type": "example.generic-policy.v1",
			"template_status": "conflict",
			"template_warning": "template fingerprint differs"
		}]
	}`)
	var resp KeysResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal keys response: %v", err)
	}
	if got := resp.Keys[0].TemplateProvenanceStatus; got != "" {
		t.Fatalf("TemplateProvenanceStatus = %q, want empty", got)
	}
	if got := resp.Keys[0].TemplateProvenanceNote; got != "" {
		t.Fatalf("TemplateProvenanceNote = %q, want empty", got)
	}
}

func TestGoSDKContractFixtureManifest(t *testing.T) {
	expected := expectedSDKContractFixtureNames(t)
	if got := committedSDKContractFixtureNames(t); !reflect.DeepEqual(got, expected) {
		t.Fatalf("contract fixture manifest mismatch\nwant: %#v\n got: %#v", expected, got)
	}
	for _, name := range expected {
		raw, err := os.ReadFile(sdkContractFixturePath(t, name))
		if err != nil {
			t.Fatalf("read fixture %s: %v", name, err)
		}
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatalf("fixture %s is not valid JSON: %v", name, err)
		}
	}
}

func TestGoSDKContractErrorCodes(t *testing.T) {
	var fixture contractErrorCodesFixture
	readContractMetadata(t, contractErrorCodesFixtureName, &fixture)
	if fixture.SchemaVersion != contractFixtureSchemaVersion {
		t.Fatalf("%s schema_version = %d, want %d", contractErrorCodesFixtureName, fixture.SchemaVersion, contractFixtureSchemaVersion)
	}
	assertStringSetEqual(t, "signer API error codes", signerAPIErrorCodes(t), fixture.Codes)
}

func TestGoSDKContractErrorClassifications(t *testing.T) {
	var fixture contractErrorClassificationsFixture
	readContractMetadata(t, contractErrorClassificationsFileName, &fixture)
	if fixture.SchemaVersion != contractFixtureSchemaVersion {
		t.Fatalf("%s schema_version = %d, want %d", contractErrorClassificationsFileName, fixture.SchemaVersion, contractFixtureSchemaVersion)
	}

	var classifiedCodes []string
	for code, class := range fixture.Classifications {
		if strings.TrimSpace(class) == "" {
			t.Fatalf("%s has empty classification for code %q", contractErrorClassificationsFileName, code)
		}
		classifiedCodes = append(classifiedCodes, code)
	}
	assertStringSetEqual(t, "signer API error classifications", signerAPIErrorCodes(t), classifiedCodes)
}

func TestGoSDKContractHashManifest(t *testing.T) {
	want := readContractHashManifest(t)
	got := computeContractHashes(t)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("contract fixture hash manifest mismatch\nwant: %#v\n got: %#v", want, got)
	}
}

func signerAPIErrorCodes(t *testing.T) []string {
	t.Helper()
	return []string{
		ErrCodeBadRequest,
		ErrCodeUnauthorized,
		ErrCodeForbidden,
		ErrCodeLocked,
		ErrCodeNotFound,
		ErrCodeUnavailable,
		ErrCodeCacheRefresh,
		ErrCodeInternal,
		ErrCodeCosignerRequired,
		ErrCodeRekeyTargetNotListed,
		ErrCodeRotatingSigningRequired,
		ErrCodeRotatingStageUnproven,
		ErrCodeRotatingStageChanged,
		ErrCodeRotatingWindowNotCurrent,
		ErrCodeRekeyTargetNotValid,
		ErrCodeLabelInUse,
		ErrCodePolicySnapshotChanged,
		ErrCodeAssetInSet,
		ErrCodeRateLimited,
	}
}

func assertStringSetEqual(t *testing.T, label string, want, got []string) {
	t.Helper()
	wantSorted := sortedUniqueStrings(t, label+" want", want)
	gotSorted := sortedUniqueStrings(t, label+" got", got)
	if !reflect.DeepEqual(gotSorted, wantSorted) {
		t.Fatalf("%s mismatch\nwant: %#v\n got: %#v", label, wantSorted, gotSorted)
	}
}

func sortedUniqueStrings(t *testing.T, label string, values []string) []string {
	t.Helper()
	seen := make(map[string]struct{}, len(values))
	out := append([]string(nil), values...)
	sort.Strings(out)
	for _, value := range out {
		if strings.TrimSpace(value) == "" {
			t.Fatalf("%s contains an empty value", label)
		}
		if _, ok := seen[value]; ok {
			t.Fatalf("%s contains duplicate value %q", label, value)
		}
		seen[value] = struct{}{}
	}
	return out
}

func readContractHashManifest(t *testing.T) map[string]string {
	t.Helper()
	file, err := os.Open(sdkContractFixturePath(t, contractFixtureHashManifestName))
	if err != nil {
		t.Fatalf("open %s: %v", contractFixtureHashManifestName, err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Fatalf("close %s: %v", contractFixtureHashManifestName, err)
		}
	}()

	hashes := map[string]string{}
	scanner := bufio.NewScanner(file)
	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("%s:%d: expected '<sha256>  <filename>', got %q", contractFixtureHashManifestName, lineNo, line)
		}
		hash, name := fields[0], fields[1]
		if len(hash) != sha256.Size*2 {
			t.Fatalf("%s:%d: invalid sha256 length for %q", contractFixtureHashManifestName, lineNo, name)
		}
		if _, err := hex.DecodeString(hash); err != nil {
			t.Fatalf("%s:%d: invalid sha256 for %q: %v", contractFixtureHashManifestName, lineNo, name, err)
		}
		if name == contractFixtureHashManifestName {
			t.Fatalf("%s:%d: hash manifest must not include itself", contractFixtureHashManifestName, lineNo)
		}
		if filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
			t.Fatalf("%s:%d: expected base filename, got %q", contractFixtureHashManifestName, lineNo, name)
		}
		if _, exists := hashes[name]; exists {
			t.Fatalf("%s:%d: duplicate hash entry for %q", contractFixtureHashManifestName, lineNo, name)
		}
		hashes[name] = hash
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan %s: %v", contractFixtureHashManifestName, err)
	}
	return hashes
}

func computeContractHashes(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(sdkContractFixtureDir(t))
	if err != nil {
		t.Fatalf("read contract fixture dir: %v", err)
	}
	hashes := map[string]string{}
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == contractFixtureHashManifestName {
			continue
		}
		raw, err := os.ReadFile(sdkContractFixturePath(t, entry.Name()))
		if err != nil {
			t.Fatalf("read contract fixture file %s: %v", entry.Name(), err)
		}
		sum := sha256.Sum256(raw)
		hashes[entry.Name()] = hex.EncodeToString(sum[:])
	}
	return hashes
}

func TestComponentNeedsCosignerFor(t *testing.T) {
	for _, tc := range []struct {
		name       string
		requiredOn []string
		want       map[string]bool
	}{
		{
			name:       "spend_and_rekey",
			requiredOn: []string{ComponentPathSpend, ComponentPathSpendingRekey},
			want:       map[string]bool{ComponentPathSpend: true, ComponentPathSpendingRekey: true, ComponentPathListedRekey: false},
		},
		{
			name:       "spend_only",
			requiredOn: []string{ComponentPathSpend},
			want:       map[string]bool{ComponentPathSpend: true, ComponentPathSpendingRekey: false, ComponentPathListedRekey: false},
		},
		{
			name:       "rekey_only",
			requiredOn: []string{ComponentPathSpendingRekey},
			want:       map[string]bool{ComponentPathSpend: false, ComponentPathSpendingRekey: true, ComponentPathListedRekey: false},
		},
	} {
		for path, want := range tc.want {
			if got := (Component{Path: path}).NeedsCosignerFor(tc.requiredOn); got != want {
				t.Fatalf("%s path %s: NeedsCosignerFor(%v) = %v, want %v", tc.name, path, tc.requiredOn, got, want)
			}
		}
	}
}
