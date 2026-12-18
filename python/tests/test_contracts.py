# SPDX-License-Identifier: MIT
# Copyright (C) 2026 APlane Project LLC

"""Signer API contract fixture tests for the Python SDK."""

import json
import hashlib
import aplanesdk
from dataclasses import asdict
from pathlib import Path
from tests import fake_signer
from unittest.mock import MagicMock, patch

import pytest

from aplanesdk.signer import (
    AUTHORIZATION_KIND_ED25519,
    AUTHORIZATION_KIND_LOGIC_SIG,
    AUTHORIZATION_KIND_NATIVE_PQ,
    CancelSignResponse,
    ComponentRequest,
    ComponentResponse,
    AssemblyRequest,
    AssemblyResponse,
    HostArgumentPathMask,
    ERR_CODE_BAD_REQUEST,
    ERR_CODE_CACHE_REFRESH,
    ERR_CODE_FORBIDDEN,
    ERR_CODE_INTERNAL,
    ERR_CODE_COSIGNER_REQUIRED,
    ERR_CODE_REKEY_TARGET_NOT_LISTED,
    ERR_CODE_ROTATING_SIGNING_REQUIRED,
    ERR_CODE_ROTATING_STAGE_UNPROVEN,
    ERR_CODE_ROTATING_STAGE_CHANGED,
    ERR_CODE_ROTATING_WINDOW_NOT_CURRENT,
    ERR_CODE_REKEY_TARGET_NOT_VALID,
    ERR_CODE_LABEL_IN_USE,
    ERR_CODE_POLICY_SNAPSHOT_CHANGED,
    ERR_CODE_ASSET_IN_SET,
    ERR_CODE_RATE_LIMITED,
    ERR_CODE_LOCKED,
    ERR_CODE_NOT_FOUND,
    ERR_CODE_UNAUTHORIZED,
    ERR_CODE_UNAVAILABLE,
    LogicSigResourceUsage,
    RotatingPrepareRequest,
    RotatingPrepareResponse,
    RotatingSignRequest,
    RotatingSignResponse,
    RotatingRecoverRequest,
    RotatingRecoverResponse,
    RotatingStageLookupStatus,
    SignerClient,
    SignerError,
    StatusResponse,
    _validate_component_request,
)

FIXTURE_DIR = Path(__file__).resolve().parents[2] / "contracts" / "signerapi"
CONTRACT_SCHEMA_VERSION = 1
HASH_MANIFEST_NAME = "SHA256SUMS"
CONTRACT_METADATA_FILES = {
    "fixture_manifest.json",
    "error_codes.json",
    "error_code_classifications.json",
}


def fixture(name: str) -> dict:
    with open(FIXTURE_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def make_client(base_url="http://localhost:11270"):
    return SignerClient(base_url, timeout=10)


def mock_response(status_code=200, json_data=None, text=""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.content = json.dumps(json_data).encode() if json_data else b""
    resp.json.return_value = json_data if json_data else {}
    return resp


def committed_fixture_names() -> list[str]:
    return sorted(
        path.name for path in FIXTURE_DIR.glob("*.json") if path.name not in CONTRACT_METADATA_FILES
    )


def expected_fixture_names() -> list[str]:
    manifest = fixture("fixture_manifest.json")
    assert manifest["schema_version"] == CONTRACT_SCHEMA_VERSION
    names = sorted(manifest["fixtures"])
    assert len(names) == len(set(names))
    assert all(name.endswith(".json") for name in names)
    assert all(name not in CONTRACT_METADATA_FILES for name in names)
    return names


def sdk_error_codes() -> list[str]:
    return [
        ERR_CODE_BAD_REQUEST,
        ERR_CODE_UNAUTHORIZED,
        ERR_CODE_FORBIDDEN,
        ERR_CODE_LOCKED,
        ERR_CODE_NOT_FOUND,
        ERR_CODE_UNAVAILABLE,
        ERR_CODE_CACHE_REFRESH,
        ERR_CODE_INTERNAL,
        ERR_CODE_COSIGNER_REQUIRED,
        ERR_CODE_REKEY_TARGET_NOT_LISTED,
        ERR_CODE_ROTATING_SIGNING_REQUIRED,
        ERR_CODE_ROTATING_STAGE_UNPROVEN,
        ERR_CODE_ROTATING_STAGE_CHANGED,
        ERR_CODE_ROTATING_WINDOW_NOT_CURRENT,
        ERR_CODE_REKEY_TARGET_NOT_VALID,
        ERR_CODE_LABEL_IN_USE,
        ERR_CODE_POLICY_SNAPSHOT_CHANGED,
        ERR_CODE_ASSET_IN_SET,
        ERR_CODE_RATE_LIMITED,
    ]


def hash_manifest() -> dict[str, str]:
    hashes: dict[str, str] = {}
    with open(FIXTURE_DIR / HASH_MANIFEST_NAME, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            assert len(fields) == 2, f"{HASH_MANIFEST_NAME}:{line_no}"
            digest, name = fields
            assert len(digest) == 64, f"{HASH_MANIFEST_NAME}:{line_no}"
            int(digest, 16)
            assert name != HASH_MANIFEST_NAME
            assert Path(name).name == name
            assert name not in hashes
            hashes[name] = digest
    return hashes


def computed_hashes() -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in FIXTURE_DIR.iterdir():
        if path.is_file() and path.name != HASH_MANIFEST_NAME:
            hashes[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def test_accounts_for_every_committed_fixture():
    expected = expected_fixture_names()
    assert committed_fixture_names() == expected
    for name in expected:
        assert isinstance(fixture(name), dict)


def test_error_code_fixture_matches_sdk_constants():
    data = fixture("error_codes.json")
    assert data["schema_version"] == CONTRACT_SCHEMA_VERSION
    assert sorted(data["codes"]) == sorted(sdk_error_codes())


def test_error_code_classifications_cover_sdk_constants():
    data = fixture("error_code_classifications.json")
    assert data["schema_version"] == CONTRACT_SCHEMA_VERSION
    classifications = data["classifications"]
    assert sorted(classifications.keys()) == sorted(sdk_error_codes())
    assert all(str(value).strip() for value in classifications.values())


def test_hash_manifest_matches_contract_files():
    assert computed_hashes() == hash_manifest()


def test_encodes_mixed_group_sign_request_wire_fields():
    # The fixture's addresses and bytes are placeholders, and the client only
    # builds requests it could verify the answer to, so this builds the same
    # shape from real values and compares field for field.
    client = make_client()
    sign_txn = fake_signer.payment(41, 42)
    foreign_txn = fake_signer.payment(43, 44)
    presigned = fake_signer.signed_hex(fake_signer.payment(45, 46))
    lsig_args = {"preimage": b"secret", "recipient": bytes.fromhex("aabbccdd")}

    body = client._build_sign_requests(
        [sign_txn, None, foreign_txn],
        [sign_txn.sender, None, None],
        {sign_txn.sender: lsig_args},
        {1: bytes.fromhex(presigned)},
        {2: LogicSigResourceUsage(1600, 1423, 20000)},
    )

    expected = fixture("group_sign_request_mixed.json")
    del expected["requests"][0]["app_call_info"]
    del expected["batch"]
    assert set(expected) == {"requests"}
    assert [set(request) for request in body] == [
        set(request) for request in expected["requests"]
    ]
    sign, passthrough, foreign = body
    assert sign["auth_address"] == sign_txn.sender
    assert sign["txn_bytes_hex"].startswith("5458")
    assert sign["lsig_args"] == expected["requests"][0]["lsig_args"]
    assert passthrough == {"signed_txn_hex": presigned}
    assert foreign["txn_bytes_hex"].startswith("5458")
    assert foreign["lsig_resources"] == expected["requests"][2]["lsig_resources"]


def test_list_keys_maps_generic_lsig_metadata():
    client = make_client()
    resp = mock_response(200, fixture("keys_response_generic.json"))

    with patch.object(client.session, "get", return_value=resp):
        keys = client.list_keys(refresh=True)

    assert len(keys) == 3
    assert keys[0].authorization_kind == AUTHORIZATION_KIND_ED25519
    generic = keys[1]
    assert generic.public_key_hex == "ffeeddccbbaa99887766554433221100"
    assert generic.key_type == "example.generic-policy.v1"
    assert generic.authorization_kind == AUTHORIZATION_KIND_LOGIC_SIG
    assert generic.logic_sig_resources.default == LogicSigResourceUsage(512, 32, 20000)
    assert generic.is_generic_lsig is True
    assert generic.signing_args is not None
    assert generic.signing_args[0].name == "preimage"
    assert generic.signing_args[0].label == "Preimage"
    assert generic.signing_args[0].required is True
    assert generic.signing_args[0].byte_length == 32
    assert [key.valid_rekey_target for key in keys] == [True, False, True]
    assert [key.label for key in keys] == ["", "treasury-timelock", ""]
    assert [key.generated_by for key in keys] == [
        "system:product-admin",
        "agent:SHA256:EXAMPLEFINGERPRINT000000000000000000000000000",
        "",
    ]


def test_list_keys_maps_authorization_kind_for_native_pq_and_witness():
    client = make_client()
    resp = mock_response(200, fixture("keys_response_generic.json"))

    with patch.object(client.session, "get", return_value=resp):
        keys = client.list_keys(refresh=True)

    native_pq = keys[2]
    assert native_pq.key_type == "native.falcon1024"
    assert native_pq.authorization_kind == AUTHORIZATION_KIND_NATIVE_PQ
    # A native-PQ spending key carries no LogicSig profile. Callers must use
    # authorization_kind, not the absence of resources, to classify it.
    assert native_pq.logic_sig_resources is None

    client = make_client()
    resp = mock_response(200, fixture("keys_response_component.json"))

    with patch.object(client.session, "get", return_value=resp):
        witness_keys = client.list_keys(refresh=True)

    # Witness rows are not spending accounts, so the signer omits the field.
    assert witness_keys[0].is_witness_key is True
    assert witness_keys[0].authorization_kind == ""


def test_list_key_types_maps_creation_and_runtime_metadata():
    client = make_client()
    resp = mock_response(200, fixture("keytypes_response_full.json"))

    with patch.object(client.session, "get", return_value=resp):
        key_types = client.list_key_types()

    native_falcon = key_types[1]
    assert native_falcon.key_type == "native.falcon1024"
    assert native_falcon.authorization_kind == "native_pq"

    generic_policy = key_types[2]
    assert generic_policy.key_type == "example.generic-policy.v1"
    assert generic_policy.display_name == "Generic Policy"
    assert generic_policy.authorization_kind == "logic_sig"
    assert generic_policy.mnemonic_import is False
    assert [key_type.valid_rekey_target for key_type in key_types] == [True, True, False]
    assert generic_policy.creation_params is not None
    assert generic_policy.creation_params[1].param_type == "address[]"
    assert generic_policy.creation_params[1].min_items == 1
    assert generic_policy.creation_params[1].max_items == 8
    assert generic_policy.creation_params[2].min == 1
    assert generic_policy.creation_params[2].max == 999999999
    assert generic_policy.creation_params[3].max_length == 32
    assert generic_policy.creation_params[3].input_modes is not None
    assert generic_policy.creation_params[3].input_modes[1].name == "sha256"
    assert generic_policy.creation_params[3].input_modes[1].transform == "sha256"
    assert generic_policy.creation_params[3].input_modes[1].byte_length == 32
    assert generic_policy.creation_params[3].input_modes[1].input_type == "bytes"
    assert generic_policy.creation_params[4].param_type == "select"
    assert generic_policy.creation_params[4].options == ["lab-cosigner", "backup-cosigner"]
    assert generic_policy.runtime_args is not None
    assert generic_policy.runtime_args[0].label == "Preimage"
    assert generic_policy.runtime_args[0].required is True
    assert generic_policy.runtime_args[0].byte_length == 32


def test_status_rotating_fixture_round_trips():
    data = fixture("status_response_rotating.json")
    status = StatusResponse(**data)
    assert len(status.rotating) == 3
    unresolved, live, locating = status.rotating
    assert unresolved.classification == "unknown"
    assert unresolved.cached_entries == 5120
    assert unresolved.preparation == "unresolved"
    assert live.preparation == "ready"
    assert unresolved.recovery is not None
    assert unresolved.recovery.stopped == "allowance exhausted"
    assert unresolved.recovery.allowance_spent == 1024
    assert live.classification == "stage"
    assert live.stage == 0
    assert live.recovery is None
    assert unresolved.recovery.lookup == RotatingStageLookupStatus(
        outcome="candidate",
        stage=418,
        probe="missed",
        tx_id="SPENDTXID0000000000000000000000000000000000000000000",
        round=123400,
    )
    assert locating.preparation == "locating"
    assert locating.recovery is not None and locating.recovery.active is True
    assert locating.recovery.lookup == RotatingStageLookupStatus(outcome="unavailable")

    recover_req = RotatingRecoverRequest(**fixture("rotating_recover_request.json"))
    assert asdict(recover_req) == fixture("rotating_recover_request.json")
    recover_resp = RotatingRecoverResponse(**fixture("rotating_recover_response.json"))
    assert recover_resp.grant_id == 3
    assert recover_resp.recovery.active is True
    assert recover_resp.recovery.hint == 10000
    assert recover_resp.recovery.lookup is None

    data = fixture("rotating_recover_response_lookup.json")
    cancel_resp = RotatingRecoverResponse(**data)
    assert cancel_resp.action == "cancel" and cancel_resp.grant_id == 4
    assert cancel_resp.recovery.active is False
    assert cancel_resp.recovery.lookup == RotatingStageLookupStatus(
        outcome="candidate",
        stage=418,
        probe="already_cached",
        tx_id="SPENDTXID0000000000000000000000000000000000000000000",
        round=123400,
    )
    # Every field the fixture holds is read back.
    assert asdict(cancel_resp.recovery.lookup) == data["recovery"]["lookup"]


def test_get_status_reads_the_rotating_lookup():
    client = make_client()
    with patch.object(
        client.session,
        "get",
        return_value=mock_response(200, fixture("status_response_rotating.json")),
    ):
        status = client.get_status()
    assert status.rotating[0].recovery.lookup.stage == 418
    assert status.rotating[0].recovery.lookup.probe == "missed"
    assert status.rotating[1].recovery is None
    assert status.rotating[2].recovery.lookup == RotatingStageLookupStatus(outcome="unavailable")

    body = fixture("status_response_rotating.json")
    body["rotating"][0]["recovery"]["lookup"]["stage"] = "418"
    with patch.object(client.session, "get", return_value=mock_response(200, body)):
        with pytest.raises(
            SignerError, match="lookup field stage is not an unsigned 64-bit integer"
        ):
            client.get_status()


def test_status_fixture_maps_metadata():
    data = fixture("status_response_ready.json")
    status = StatusResponse(**data)

    assert status.node_role == "signer"
    assert status.role == "agent"
    assert status.agent_changes == "review"
    assert status.build_version.startswith("v0.30.0 ")
    assert status.state == "unlocked"
    assert status.signer_locked is False
    assert status.key_count == 37
    assert status.keyset_revision == 4
    assert status.approval_wait_seconds == 60
    assert status.warnings == [
        "deleted archive emergency reserve is consumed; authenticated prune is required"
    ]


def test_cancel_response_fixture_maps_state():
    data = fixture("cancel_sign_response_success.json")
    result = CancelSignResponse(**data)

    assert result.state == "canceled"


def test_list_keys_maps_template_provenance_fields():
    client = make_client()
    resp = mock_response(
        200,
        {
            "keys": [
                {
                    "address": "ADDR1",
                    "public_key_hex": "abcd",
                    "key_type": "example.generic-policy.v1",
                    "template_provenance_status": "conflict",
                    "template_provenance_note": "template fingerprint differs",
                }
            ],
        },
    )

    with patch.object(client.session, "get", return_value=resp):
        keys = client.list_keys(refresh=True)

    assert keys[0].template_provenance_status == "conflict"
    assert keys[0].template_provenance_note == "template fingerprint differs"


def test_list_keys_ignores_retired_template_aliases():
    client = make_client()
    resp = mock_response(
        200,
        {
            "keys": [
                {
                    "address": "ADDR1",
                    "public_key_hex": "abcd",
                    "key_type": "example.generic-policy.v1",
                    "template_status": "conflict",
                    "template_warning": "template fingerprint differs",
                }
            ],
        },
    )

    with patch.object(client.session, "get", return_value=resp):
        keys = client.list_keys(refresh=True)

    assert keys[0].template_provenance_status == ""
    assert keys[0].template_provenance_note == ""
    assert not hasattr(keys[0], "template_status")


def test_list_keys_maps_component_and_cosigned_metadata():
    client = make_client()
    with patch.object(
        client.session,
        "get",
        return_value=mock_response(200, fixture("keys_response_component.json")),
    ):
        component = client.list_keys(refresh=True)[0]
    assert component.key_type == "aplane.witness-falcon1024.v1"
    assert component.is_witness_key is True

    with patch.object(
        client.session,
        "get",
        return_value=mock_response(200, fixture("keys_response_plain_host.json")),
    ):
        plain = client.list_keys(refresh=True)[0]
    assert plain.key_type == "aplane.falcon1024.v1"
    assert plain.parameters is not None
    assert plain.parameters["cosigner_public_key"]
    # A plain host has no bounds, and so no fee ceiling: never a zero one.
    assert plain.host is not None
    assert plain.host.contract == "plain1"
    assert plain.host.bounds is None


def test_plan_group_returns_wire_mutation_report():
    # The fixture's transactions are placeholders, and the client checks a
    # plan against its request, so the response here is one a signer could
    # return for this request. Its report must use the fixture's wire fields.
    client = make_client()
    wire = fixture("group_plan_response_mutated.json")["mutations"]
    signed_txn = fake_signer.payment(41, 42)
    foreign_txn = fake_signer.payment(43, 44)

    with patch.object(
        client.session, "post", side_effect=fake_signer.signer_post(fee_raise={0: 1000}, dummies=1)
    ):
        plan = client.plan_group([signed_txn, foreign_txn], auth_addresses=[signed_txn.sender, None])

    assert len(plan["transactions"]) == 3
    # Every field the fixture names is reported under its wire name; the
    # others, which the signer leaves out when zero, read as zero.
    assert set(wire) <= set(plan["mutations"])
    assert not any(plan["mutations"][name] for name in set(plan["mutations"]) - set(wire))
    assert plan["mutations"]["dummies_added"] == wire["dummies_added"] == 1
    assert plan["mutations"]["group_id_changed"] is wire["group_id_changed"] is True
    assert plan["mutations"]["fees_modified"] == [0]
    assert plan["mutations"]["total_fees_delta"] == wire["total_fees_delta"] == 1000
    assert plan["mutations"]["original_count"] == wire["original_count"] == 2
    assert plan["mutations"]["final_count"] == wire["final_count"] == 3
    assert plan["mutations"]["foreign_count"] == wire["foreign_count"] == 1


def test_generate_key_maps_admin_generate_response():
    client = make_client()
    resp = mock_response(200, fixture("admin_generate_response_generic.json"))

    with patch.object(client.session, "post", return_value=resp):
        generated = client.generate_key("example.generic-policy.v1", {"unlock_round": "123456"})

    assert generated.address == "GENERATEDADDR0000000000000000000000000000000000000000000"
    assert generated.key_type == "example.generic-policy.v1"
    assert generated.parameters is not None
    assert generated.parameters["unlock_round"] == "123456"
    assert generated.warnings == ["example.generic-policy.v1 is deprecated."]


def test_get_status_maps_the_caller_role():
    client = make_client()
    resp = mock_response(200, fixture("status_response_ready.json"))

    with patch.object(client.session, "get", return_value=resp):
        status = client.get_status()

    assert status.role == "agent"
    assert status.agent_changes == "review"


def test_generate_and_prepare_send_the_admin_generate_request_fixture():
    request = fixture("admin_generate_request_generic.json")
    client = make_client()
    answers = [
        mock_response(200, fixture("admin_generate_response_generic.json")),
        mock_response(200, fixture("admin_generate_prepare_response_plain_host.json")),
    ]

    with patch.object(client.session, "post", side_effect=answers) as post:
        client.generate_key(request["key_type"], request["parameters"], request["label"])
        client.prepare_generate_key(request["key_type"], request["parameters"], request["label"])

    generate, prepare = post.call_args_list
    assert generate.args[0] == "http://localhost:11270/admin/generate"
    assert prepare.args[0] == "http://localhost:11270/admin/generate/prepare"
    assert generate.kwargs["json"] == request
    assert prepare.kwargs["json"] == request


def test_prepare_generate_key_maps_admin_generate_prepare_response():
    wire = fixture("admin_generate_prepare_response_plain_host.json")
    client = make_client()
    resp = mock_response(200, wire)

    with patch.object(client.session, "post", return_value=resp):
        preparation = client.prepare_generate_key(
            "aplane.falcon1024.v1",
            {"cosigner": "cosigner:falcon1024:EXAMPLE", "rekey_authority": "spending_key"},
        )

    assert preparation.key_type == "aplane.falcon1024.v1"
    assert preparation.parameters == wire["parameters"]
    assert preparation.host is not None
    assert preparation.host.contract == aplanesdk.HOST_CONTRACT_PLAIN1
    assert preparation.host.rekey == "spending_key"
    assert preparation.host.bounds is None
    assert len(preparation.host.argument_layout) == 2
    # A preparation names its cosigner by Witness Key ID: the account and its
    # program do not exist yet.
    cosigner = preparation.host.cosigner
    assert cosigner is not None
    assert cosigner.component_key_type == aplanesdk.KEY_TYPE_WITNESS_FALCON1024
    assert cosigner.component_key_id == "cosigner:falcon1024:EXAMPLE"
    assert cosigner.public_key_hex == ""
    assert cosigner.required_on == ["spend", "spending_rekey"]
    assert preparation.warnings == wire["warnings"]
    assert not hasattr(preparation, "address")


def test_list_cosigners_maps_cosigners_response():
    client = make_client()
    resp = mock_response(200, fixture("cosigners_response.json"))

    with patch.object(client.session, "get", return_value=resp):
        cosigners = client.list_cosigners()

    assert cosigners == [
        aplanesdk.CosignerReference(
            name="corridor-cosigner",
            component_key_type=aplanesdk.KEY_TYPE_WITNESS_FALCON1024,
            component_key_id="cosigner:falcon1024:EXAMPLE",
        ),
        aplanesdk.CosignerReference(
            name="lab-ed25519",
            component_key_type=aplanesdk.KEY_TYPE_WITNESS_ED25519,
            component_key_id="cosigner:ed25519:EXAMPLE",
        ),
    ]


def test_get_policy_context_maps_policy_context_response():
    client = make_client()
    resp = mock_response(200, fixture("policy_context_response.json"))

    with patch.object(client.session, "get", return_value=resp):
        policy_context = client.get_policy_context()

    assert policy_context == aplanesdk.PolicyContext(
        node_role="signer",
        rules_version=1,
        networks=[
            aplanesdk.PolicyNetwork(
                network="mainnet", genesis_hash="wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="
            ),
            aplanesdk.PolicyNetwork(
                network="testnet", genesis_hash="SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI="
            ),
        ],
        assets=[
            aplanesdk.PolicyAsset(
                network="mainnet",
                genesis_hash="wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=",
                asset_id=31566704,
                name="USDC",
                unit_name="USDC",
                decimals=6,
                origin="builtin",
            ),
            # No token names this asset's chain on the node.
            aplanesdk.PolicyAsset(
                genesis_hash="SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=",
                asset_id=12345,
                name="Widget",
                unit_name="WDG",
                decimals=2,
                origin="operator",
            ),
        ],
        context_sha256="1" * 64,
        policy_set_sha256="2" * 64,
        snapshot_sha256="3" * 64,
    )


@pytest.mark.parametrize(
    "name", ["policy_document_response_default.json", "policy_document_response_own.json"]
)
def test_policy_reads_map_policy_document_responses_keeping_the_text(name):
    wire = fixture(name)
    client = make_client()
    resp = mock_response(200, wire)

    with patch.object(client.session, "get", return_value=resp) as get:
        if wire["selector"] == "default":
            document = client.get_default_policy()
            path = "/policy/default"
        else:
            document = client.get_key_policy(wire["selector"])
            path = f"/policy/keys/{wire['selector']}"

    assert get.call_args.args[0] == f"http://localhost:11270{path}"
    assert document == aplanesdk.PolicyDocument(
        selector=wire["selector"],
        source=wire["source"],
        document=wire["document"],
        sha256=wire["sha256"],
        snapshot_sha256="3" * 64,
    )
    assert isinstance(document.document, str)
    assert hashlib.sha256(document.document.encode()).hexdigest() == document.sha256


def test_lookup_asset_sends_the_request_fixture_and_maps_the_response():
    request = fixture("asset_lookup_request.json")
    client = make_client()
    resp = mock_response(200, fixture("asset_lookup_response.json"))

    with patch.object(client.session, "post", return_value=resp) as post:
        asset = client.lookup_asset(request["network"], request["asset_id"])

    assert post.call_args.args[0] == "http://localhost:11270/assets/lookup"
    assert post.call_args.kwargs["json"] == request
    creator = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
    assert asset == aplanesdk.AssetObservation(
        network="testnet",
        genesis_hash="SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=",
        asset_id=12345,
        name="Widget",
        unit_name="WDG",
        decimals=2,
        # 2^64-1 stays the exact decimal string.
        total="18446744073709551615",
        default_frozen=False,
        url="https://example.com/widget",
        creator=creator,
        manager=creator,
    )


def test_generate_key_maps_component_response():
    client = make_client()
    resp = mock_response(200, fixture("admin_generate_response_component.json"))

    with patch.object(client.session, "post", return_value=resp):
        generated = client.generate_key("aplane.witness-falcon1024.v1")

    assert generated.address == "ROGAFDACF7ASC3EMZRWNKVM73NXHO4P6O4EB7ZXWER37SM63BMFQ"
    assert len(generated.public_key_hex) == 3586
    assert set(generated.public_key_hex) == {"0"}
    assert generated.key_type == "aplane.witness-falcon1024.v1"
    assert generated.is_witness_key is True
    assert generated.warnings == []


def test_rotating_dtos_round_trip_fixtures():
    prepare_req = RotatingPrepareRequest(**fixture("rotating_prepare_request.json"))
    assert asdict(prepare_req) == fixture("rotating_prepare_request.json")
    prepare_resp = RotatingPrepareResponse(**fixture("rotating_prepare_response.json"))
    assert asdict(prepare_resp) == fixture("rotating_prepare_response.json")
    assert prepare_resp.target == prepare_resp.stage + 1
    assert prepare_resp.mutations is not None
    assert prepare_resp.mutations["dummies_added"] == 1
    sign_req = RotatingSignRequest(**fixture("rotating_sign_request.json"))
    assert asdict(sign_req) == fixture("rotating_sign_request.json")
    assert sign_req.transactions == prepare_resp.transactions
    assert sign_req.app_call_info == {"mode": "abi", "method": "withdraw(uint64)void"}
    assert sign_req.batch == {"position": 3, "count": 3}
    assert RotatingSignRequest(account="A", transactions=[]).app_call_info is None
    assert RotatingSignRequest(account="A", transactions=[]).batch is None
    sign_resp = RotatingSignResponse(**fixture("rotating_sign_response.json"))
    assert asdict(sign_resp) == fixture("rotating_sign_response.json")
    assert sign_resp.target == sign_resp.stage + 1


def test_cosigner_dtos_round_trip_fixtures():
    unified_component_req = ComponentRequest(**fixture("component_request.json"))
    _validate_component_request(asdict(unified_component_req))
    assert unified_component_req.batch == {"position": 1, "count": 2}
    for batch in ({"position": 0, "count": 2}, {"position": 3, "count": 2},
                  {"position": 1, "count": 0}, {"position": 1, "count": 100001},
                  {"position": True, "count": 2}, [1, 2], (1, 2),
                  {"position": 1, "count": 2, "total": 2},
                  {"position": 1, "count": 2, 3: 4, "total": 2}):
        bad = fixture("component_request.json")
        bad["batch"] = batch
        with pytest.raises(ValueError, match="batch"):
            _validate_component_request(bad)
    assert unified_component_req.targets[0]["kind"] == "base"
    unified_component_resp = ComponentResponse(**fixture("component_response.json"))
    assert unified_component_resp.components[0]["assembly_receipt"]

    unified_req = AssemblyRequest(**fixture("assembly_request_mixed.json"))
    assert "kind" not in unified_req.targets[0]
    # A listed rekey assembles without a cosigner signature.
    assert "cosigner_signature" not in unified_req.targets[0]
    unified_resp = AssemblyResponse(**fixture("assembly_response.json"))
    assert len(unified_resp.signed_group) == 3

    assert aplanesdk.ComponentRequest is ComponentRequest
    assert aplanesdk.ComponentResponse is ComponentResponse
    assert aplanesdk.COMPONENT_TARGET_KIND_BASE == "base"


def test_bounded_inventory_projects_layer3_policy():
    client = make_client()
    with patch.object(
        client.session,
        "get",
        return_value=mock_response(200, fixture("keys_response_bounded.json")),
    ):
        keys = client.list_keys(refresh=True)
        key = keys[0]
    assert key.signing_flow == ""
    assert key.logic_sig_resources.spend == LogicSigResourceUsage(5169, 1423, 20000)
    assert key.host.bounds is not None
    assert key.host.bounds.layer3_policy == "fixed_allowlist"
    assert key.host.bounds.spend_effects == ["pay", "axfer", "asset_opt_in"]
    assert key.host.bounds.max_fee == 10_000
    assert key.host.contract == "bounded2"
    assert key.host.rekey == "refused"
    assert [slot.source for slot in key.host.argument_layout] == [
        "base_signature"
    ]
    assert key.logic_sig_resources.spending_rekey == LogicSigResourceUsage(5169, 1423, 20000)
    assert key.logic_sig_resources.listed_rekey == LogicSigResourceUsage(5169, 1423, 20000)
    assert key.host.argument_layout[0].paths == HostArgumentPathMask(
        spend="required", spending_rekey="required", listed_rekey="required"
    )
    corridor = keys[1]
    assert corridor.signing_flow == "cosigned2"
    assert corridor.cosigner_component_key_type == "aplane.witness-falcon1024.v1"
    assert corridor.host.cosigner.public_key_hex
    assert corridor.host.cosigner.component_key_id
    assert corridor.host.cosigner.required_on == ["spend"]
    assert corridor.host.contract == "bounded2"
    assert corridor.host.rekey == "refused"
    rekey_only = keys[2]
    assert rekey_only.signing_flow == "cosigned2"
    assert rekey_only.host.rekey == "spending_key"
    assert rekey_only.host.cosigner.required_on == ["spending_rekey"]
    assert rekey_only.logic_sig_resources.spend == LogicSigResourceUsage(5240, 1423, 20000)
    assert rekey_only.logic_sig_resources.spending_rekey == LogicSigResourceUsage(5240, 2846, 20000)

    with patch.object(
        client.session,
        "get",
        return_value=mock_response(200, fixture("keytypes_response_bounded.json")),
    ):
        key_types = client.list_key_types()
        key_type = key_types[0]
    assert key_type.host.bounds is not None
    assert key_type.host.bounds.layer3_policy == "fixed_allowlist"
    assert key_type.host.contract == "bounded2"
    assert key_type.host.rekey == "refused"
    corridor_type = key_types[1]
    assert corridor_type.signing_flow == "cosigned2"
    assert corridor_type.cosigner_component_key_types == ["aplane.witness-falcon1024.v1"]
    assert corridor_type.host.cosigner.required_on == ["spend"]
    assert corridor_type.host.rekey == "refused"

    with patch.object(
        client.session,
        "get",
        return_value=mock_response(200, fixture("keytypes_response_per_key.json")),
    ):
        per_key_type = client.list_key_types()[0]
    assert per_key_type.per_key_contract is True
    assert per_key_type.signing_flow == ""
    assert per_key_type.host is None
    assert per_key_type.cosigner_component_key_types == [
        "aplane.witness-falcon1024.v1",
        "aplane.witness-ed25519.v1",
    ]


def test_component_needs_cosigner_for():
    from aplanesdk import (
        COMPONENT_PATH_LISTED_REKEY,
        COMPONENT_PATH_SPEND,
        COMPONENT_PATH_SPENDING_REKEY,
        component_needs_cosigner_for,
    )

    assert component_needs_cosigner_for({"path": COMPONENT_PATH_SPEND}, [COMPONENT_PATH_SPEND, COMPONENT_PATH_SPENDING_REKEY]) is True
    assert component_needs_cosigner_for({"path": COMPONENT_PATH_SPENDING_REKEY}, [COMPONENT_PATH_SPEND, COMPONENT_PATH_SPENDING_REKEY]) is True
    assert component_needs_cosigner_for({"path": COMPONENT_PATH_LISTED_REKEY}, [COMPONENT_PATH_SPEND, COMPONENT_PATH_SPENDING_REKEY]) is False
    assert component_needs_cosigner_for({"path": COMPONENT_PATH_SPEND}, [COMPONENT_PATH_SPEND]) is True
    assert component_needs_cosigner_for({"path": COMPONENT_PATH_SPENDING_REKEY}, [COMPONENT_PATH_SPEND]) is False
    assert component_needs_cosigner_for({"path": COMPONENT_PATH_LISTED_REKEY}, [COMPONENT_PATH_SPEND]) is False
    assert component_needs_cosigner_for({"path": COMPONENT_PATH_SPEND}, [COMPONENT_PATH_SPENDING_REKEY]) is False
    assert component_needs_cosigner_for({"path": COMPONENT_PATH_SPENDING_REKEY}, [COMPONENT_PATH_SPENDING_REKEY]) is True
    assert component_needs_cosigner_for({"path": COMPONENT_PATH_LISTED_REKEY}, [COMPONENT_PATH_SPENDING_REKEY]) is False
    assert component_needs_cosigner_for({}, [COMPONENT_PATH_SPEND]) is False


def test_status_tolerates_fields_from_a_newer_signer():
    status = StatusResponse(
        state="unlocked",
        signer_locked=False,
        key_count=1,
        keyset_revision=1,
        rotating=[
            {
                "account": "ROTATINGADDR",
                "classification": "unknown",
                "cached_stages": 5120,
                "future_field": True,
                "recovery": {"active": False, "future_field": "x"},
            }
        ],
    )
    (entry,) = status.rotating
    assert entry.cached_entries == 0
    assert entry.preparation == ""
    assert entry.recovery is not None
    assert entry.recovery.active is False

    resp = RotatingRecoverResponse(
        account="ROTATINGADDR",
        action="start",
        recovery={"active": True, "future_field": 1},
    )
    assert resp.recovery.active is True
