# SPDX-License-Identifier: MIT
# Copyright (C) 2026 APlane Project LLC

"""
APlane Python SDK - Transaction signing via apsigner

Data directory: required via data_dir parameter or APCLIENT_DATA env var

Enrollment (once per client key; the request is queued for the operator to
approve later in apadmin, then connect):
    from aplanesdk import request_enrollment_from_env
    result = request_enrollment_from_env(label="ci-runner")

Usage:
    from aplanesdk import SignerClient

    client = SignerClient.from_env()
    signed = client.sign_transaction(txn)  # the signed group: raw bytes per transaction
    result = client.submit_signed_group(algod_client, signed)  # submits and waits
    # or with algosdk: algod_client.send_raw_transaction(signed_group_base64(signed))
    client.close()
"""
from ._version import __version__

from .signer import (
    # Main client
    SignerClient,

    # Cosigned signing
    sign_prepared_cosigned_group,
    simulate_prepared_cosigned_group,

    # Cosigner discovery
    EndpointCosignerResolver,
    witness_key_id,

    # Unified sending and rotating accounts
    SendResult,
    RotatingSendDetails,
    PreparedRotating,
    RotatingSignResult,
    DEFAULT_SEND_WAIT_ROUNDS,
    SEND_OUTCOME_SUBMITTED,
    SEND_OUTCOME_CONFIRMED,
    ROTATING_MAX_VALIDITY_WINDOW,
    ROTATING_MAX_LEAD,
    ROTATING_MIN_REMAINING,

    # Enrollment
    request_enrollment,
    request_enrollment_from_env,
    EnrollmentResult,

    # Utility
    signed_group_base64,
    load_config,
    load_client_endpoint_registry,
    resolve_client_endpoint,

    # Exceptions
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
    ERR_CODE_KEY_DELETE_REFUSED,
    ERR_CODE_DELETED_ARCHIVE_FULL,
    SignerError,
    MaxFeeIncreaseError,
    AuthenticationError,
    SigningRejectedError,
    SignerUnavailableError,
    KeyNotFoundError,
    KeyDeletionError,
    EnrollmentError,
    UnsupportedSigningFlowError,
    UnsupportedGroupError,
    SignOutcomeUnknownError,
    SubmissionError,
    RotatingPreflightError,
    CosignerDiscoveryError,
    SendTimeoutError,

    # Types
    RuntimeArg,
    SigningArg,
    HostSignatureArgLayout,
    HostDerivedArgInfo,
    HostArgumentPathMask,
    HostRekeyListInfo,
    HostArgumentSlotInfo,
    HostCosignerInfo,
    HostBoundsInfo,
    HostInfo,
    HOST_CONTRACT_BOUNDED2,
    HOST_CONTRACT_BOUNDED3,
    HOST_CONTRACT_PLAIN1,
    LogicSigResourceUsage,
    LogicSigResourceProfile,
    InputModeInfo,
    KeyInfo,
    ClientConfig,
    ClientEndpointConfig,
    ClientEndpointRegistry,
    CreationParam,
    KeyTypeInfo,
    StatusResponse,
    CancelSignResponse,
    GroupSignResponse,
    SimulationResult,
    ErrorResponse,
    GenerateResult,
    GeneratePreparation,
    ComponentRequest,
    ComponentResponse,
    COMPONENT_TARGET_KIND_COSIGNER,
    COMPONENT_TARGET_KIND_BASE,
    COMPONENT_PATH_SPEND,
    COMPONENT_PATH_SPENDING_REKEY,
    COMPONENT_PATH_LISTED_REKEY,
    component_needs_cosigner_for,
    AssemblyRequest,
    AssemblyTarget,
    AssemblyResponse,
    CosignedPassthroughAuthorization,
    CosignedPassthroughItem,
    CosignedSignResult,
    CosignedSimulationResult,
    PreparedCheck,
    PreparedTransaction,
    PreparedGroup,
    ResolvedAuthAddress,
    SIGNING_FLOW_COSIGNED2,
    SIGNING_FLOW_ROTATING1,
    RotatingPrepareRequest,
    RotatingPrepareResponse,
    RotatingSignRequest,
    RotatingSignResponse,
    RotatingAccountStatus,
    RotatingRecoveryStatus,
    RotatingStageLookupStatus,
    KEY_TYPE_WITNESS_FALCON1024,
    KEY_TYPE_WITNESS_ED25519,
    PQ_SCHEME_FALCON1024,
    AUTHORIZATION_KIND_ED25519,
    AUTHORIZATION_KIND_NATIVE_PQ,
    AUTHORIZATION_KIND_LOGIC_SIG,
)

__all__ = [
    # Main client
    "SignerClient",

    # Cosigned signing
    "sign_prepared_cosigned_group",
    "simulate_prepared_cosigned_group",

    # Cosigner discovery
    "EndpointCosignerResolver",
    "witness_key_id",

    # Unified sending and rotating accounts
    "SendResult",
    "RotatingSendDetails",
    "PreparedRotating",
    "RotatingSignResult",
    "DEFAULT_SEND_WAIT_ROUNDS",
    "SEND_OUTCOME_SUBMITTED",
    "SEND_OUTCOME_CONFIRMED",
    "ROTATING_MAX_VALIDITY_WINDOW",
    "ROTATING_MAX_LEAD",
    "ROTATING_MIN_REMAINING",

    # Enrollment
    "request_enrollment",
    "request_enrollment_from_env",
    "EnrollmentResult",

    # Utility
    "signed_group_base64",
    "load_config",
    "load_client_endpoint_registry",
    "resolve_client_endpoint",

    # Exceptions
    "ERR_CODE_BAD_REQUEST",
    "ERR_CODE_UNAUTHORIZED",
    "ERR_CODE_FORBIDDEN",
    "ERR_CODE_LOCKED",
    "ERR_CODE_NOT_FOUND",
    "ERR_CODE_UNAVAILABLE",
    "ERR_CODE_CACHE_REFRESH",
    "ERR_CODE_INTERNAL",
    "ERR_CODE_COSIGNER_REQUIRED",
    "ERR_CODE_REKEY_TARGET_NOT_LISTED",
    "ERR_CODE_ROTATING_SIGNING_REQUIRED",
    "ERR_CODE_ROTATING_STAGE_UNPROVEN",
    "ERR_CODE_ROTATING_STAGE_CHANGED",
    "ERR_CODE_ROTATING_WINDOW_NOT_CURRENT",
    "ERR_CODE_REKEY_TARGET_NOT_VALID",
    "ERR_CODE_LABEL_IN_USE",
    "ERR_CODE_KEY_DELETE_REFUSED",
    "ERR_CODE_DELETED_ARCHIVE_FULL",
    "SignerError",
    "MaxFeeIncreaseError",
    "AuthenticationError",
    "SigningRejectedError",
    "SignerUnavailableError",
    "KeyNotFoundError",
    "KeyDeletionError",
    "EnrollmentError",
    "UnsupportedSigningFlowError",
    "UnsupportedGroupError",
    "SignOutcomeUnknownError",
    "SubmissionError",
    "RotatingPreflightError",
    "CosignerDiscoveryError",
    "SendTimeoutError",

    # Types
    "RuntimeArg",
    "SigningArg",
    "HostSignatureArgLayout",
    "HostDerivedArgInfo",
    "HostArgumentPathMask",
    "HostRekeyListInfo",
    "HostArgumentSlotInfo",
    "HostCosignerInfo",
    "HostBoundsInfo",
    "HostInfo",
    "HOST_CONTRACT_BOUNDED2",
    "HOST_CONTRACT_BOUNDED3",
    "HOST_CONTRACT_PLAIN1",
    "LogicSigResourceUsage",
    "LogicSigResourceProfile",
    "InputModeInfo",
    "KeyInfo",
    "ClientConfig",
    "ClientEndpointConfig",
    "ClientEndpointRegistry",
    "CreationParam",
    "KeyTypeInfo",
    "StatusResponse",
    "CancelSignResponse",
    "GroupSignResponse",
    "SimulationResult",
    "ErrorResponse",
    "GenerateResult",
    "GeneratePreparation",
    "ComponentRequest",
    "ComponentResponse",
    "COMPONENT_TARGET_KIND_COSIGNER",
    "COMPONENT_TARGET_KIND_BASE",
    "COMPONENT_PATH_SPEND",
    "COMPONENT_PATH_SPENDING_REKEY",
    "COMPONENT_PATH_LISTED_REKEY",
    "component_needs_cosigner_for",
    "AssemblyRequest",
    "AssemblyTarget",
    "AssemblyResponse",
    "CosignedPassthroughAuthorization",
    "CosignedPassthroughItem",
    "CosignedSignResult",
    "CosignedSimulationResult",
    "PreparedCheck",
    "PreparedTransaction",
    "PreparedGroup",
    "ResolvedAuthAddress",
    "SIGNING_FLOW_COSIGNED2",
    "SIGNING_FLOW_ROTATING1",
    "RotatingPrepareRequest",
    "RotatingPrepareResponse",
    "RotatingSignRequest",
    "RotatingSignResponse",
    "RotatingAccountStatus",
    "RotatingRecoveryStatus",
    "RotatingStageLookupStatus",
    "KEY_TYPE_WITNESS_FALCON1024",
    "KEY_TYPE_WITNESS_ED25519",
    "PQ_SCHEME_FALCON1024",
    "AUTHORIZATION_KIND_ED25519",
    "AUTHORIZATION_KIND_NATIVE_PQ",
    "AUTHORIZATION_KIND_LOGIC_SIG",
]
