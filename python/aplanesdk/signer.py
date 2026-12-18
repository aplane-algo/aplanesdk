# SPDX-License-Identifier: MIT
# Copyright (C) 2026 APlane Project LLC

"""
APlane Python SDK - Transaction signing via apsigner

Data directory (required via APCLIENT_DATA env var or data_dir parameter):
    <data_dir>/
    ├── endpoints.yaml       # Signer and cosigner routing
    └── .ssh/
        └── id_ed25519       # SSH key: the client's credential

Example endpoints.yaml:
    schema_version: 2
    endpoints:
      primary:
        role: signer
        url: ssh://signer.example.com:1127

Enrollment (once per client key; the request is queued for the operator to
approve later in apadmin, then connect):
    from aplanesdk import request_enrollment_from_env

    result = request_enrollment_from_env(label="ci-runner")  # reads APCLIENT_DATA

Usage:
    from aplanesdk import SignerClient

    client = SignerClient.from_env()  # reads APCLIENT_DATA from environment
    signed_txn = client.sign_transaction(txn)
    client.close()

Data directory is required:
    export APCLIENT_DATA=/path/to/apclient
    # or pass data_dir parameter to from_env()
"""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import contextvars
import copy
import functools
import hashlib
import io
import json
import math
import operator
import os
import re
import requests
import requests.adapters
import secrets
import socket
import threading
import time
import weakref
from dataclasses import asdict, dataclass, field, fields, is_dataclass
from typing import Optional, Dict, List, Any, Callable, Mapping, Sequence, cast
from urllib.parse import quote, urlparse

from algosdk import abi, constants, encoding, transaction
from algosdk import error as algosdk_error
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from algosdk.v2client import models

import paramiko
import urllib3.connection
import urllib3.connectionpool
import urllib3.exceptions

# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------

# Default ports (match apshell/apsigner defaults)
DEFAULT_SSH_PORT = 1127
# SSH usernames the signer's SSH server recognizes: SSH_USERNAME for API
# connections authenticated by an enrolled key, SSH_ENROLLMENT_USERNAME for a
# enroll session.
SSH_USERNAME = "aplane"
SSH_ENROLLMENT_USERNAME = "enroll"
# The exec command an enroll session runs, and the longest display
# label the signer accepts with it.
SSH_ENROLLMENT_COMMAND = "enroll"
MAX_ENROLLMENT_LABEL_BYTES = 64
# What is read of the signer's enrollment answer (a real one is one short
# line), and how much of the signer's text an enrollment error carries.
MAX_ENROLLMENT_REPLY_BYTES = 4096
MAX_ENROLLMENT_ERROR_BYTES = 256
# How long the signer has to answer an enrollment request in full, exit status
# included. It answers at once; this only ends a session that never does.
ENROLLMENT_ANSWER_TIMEOUT = 300.0
DEFAULT_SSH_SETUP_TIMEOUT = 60.0
CLIENT_ENDPOINTS_FILE = "endpoints.yaml"
CLIENT_ENDPOINT_SCHEMA_VERSION = 2

# Client SSH keys the signer accepts and this SDK can load from a file. The
# signer also accepts hardware-backed sk- keys, which paramiko cannot use from
# a key file. RSA and DSA keys are refused by the signer before signature
# verification, so they are rejected here with a clear message instead.
CLIENT_SSH_KEY_REQUIREMENT = "Ed25519 or ECDSA (P-256/384/521)"
DEFAULT_CLIENT_ENDPOINT_NAME = "primary"
HEALTH_TIMEOUT = 3
STATUS_TIMEOUT = 5
INVENTORY_TIMEOUT = 30
MUTATION_TIMEOUT = 60
GROUP_PLAN_TIMEOUT = 60
COMPONENT_SIGN_TIMEOUT = 120
COSIGNED_ASSEMBLY_TIMEOUT = 120
SIGN_CANCEL_TIMEOUT = 5
SIGN_APPROVAL_SLACK = 30
DEFAULT_SIGN_REQUEST_TIMEOUT = 360
MAX_DISCOVERED_APPROVAL_WAIT = 30 * 60
APPROVAL_WAIT_REFRESH = 5 * 60
MAX_SIGN_REQUEST_ID_LENGTH = 128
MAX_COMPONENT_GROUP_SIZE = 16
APP_CALL_MAX_APP_ARGS = 16
APP_CALL_METHOD_ARGS_TUPLE_THRESHOLD = APP_CALL_MAX_APP_ARGS - 2
COSIGNED_DUMMY_PROGRAM = bytes.fromhex("033120320312")
# Opcode cost of one run of COSIGNED_DUMMY_PROGRAM: txn RekeyTo, global
# ZeroAddress and ==, three opcodes costing 1 each, with no branch. It matches
# apsigner's signing.DummyOpcodeCost. A test derives it from the program bytes.
COSIGNED_DUMMY_OPCODE_COST = 3
PQ_SCHEME_FALCON1024 = "f1"

AUTHORIZATION_KIND_ED25519 = "ed25519"
AUTHORIZATION_KIND_NATIVE_PQ = "native_pq"
AUTHORIZATION_KIND_LOGIC_SIG = "logic_sig"

# Signing choreography labels name a frozen client flow. Clients route on
# signing_flow and must fail fast on labels they do not implement; an empty
# signing_flow means the ordinary /sign path.
#
# The cosigned account choreography: a target may be a spend or a rekey, and each
# base component names the path the signer classified; whether that path needs
# a cosigner component comes from the account's host.cosigner.required_on.
SIGNING_FLOW_COSIGNED2 = "cosigned2"

# Host contracts this SDK signs for: a bounded host, with bounds and so a
# fee ceiling, and a plain host, which has none.
HOST_CONTRACT_BOUNDED2 = "bounded2"
HOST_CONTRACT_PLAIN1 = "plain1"
# Rotating account choreography (/sign/rotating/prepare then
# /sign/rotating/sign), in which the signer rekeys the account to a fresh
# stage on every spend. send_prepared runs it; prepare_rotating and
# sign_prepared_rotating are its steps.
SIGNING_FLOW_ROTATING1 = "rotating1"

# The rotating1 timing contract (docs/ARCH_SIGNING.md in the aplane repo,
# "Rotating accounts"). The signer enforces these; the SDK mirrors them to
# build a suitable window and to refuse an unsuitable one early.
#
# The longest last_valid_round - first_valid_round span a rotating account's
# transaction may have.
ROTATING_MAX_VALIDITY_WINDOW = 100
# How far first_valid_round may be ahead of the current round when the signer
# signs.
ROTATING_MAX_LEAD = 2
# The fewest rounds that must remain before last_valid_round when the signer
# signs.
ROTATING_MIN_REMAINING = 10
# How many times one send prepares a rotating spend.
_ROTATING_SEND_ATTEMPTS = 3
# Seconds to wait before preparing again after the signer reports it has not
# found the account's live stage yet. It grows with each attempt.
_ROTATING_UNPROVEN_BACKOFF = 2.0

# How many rounds send_prepared waits for a submitted group to confirm when
# wait_rounds is zero.
DEFAULT_SEND_WAIT_ROUNDS = 10
# How far a send got on the network. "submitted": the node accepted the
# group, and this call did not see it in a block (no_wait only). "confirmed":
# the group was seen in a block.
SEND_OUTCOME_SUBMITTED = "submitted"
SEND_OUTCOME_CONFIRMED = "confirmed"

KEY_TYPE_WITNESS_FALCON1024 = "aplane.witness-falcon1024.v1"
KEY_TYPE_WITNESS_ED25519 = "aplane.witness-ed25519.v1"


def _resolve_data_dir(data_dir: Optional[str]) -> str:
    """Resolve client data directory from param > APCLIENT_DATA.

    Raises SignerError when neither is set; the SDK has no implicit default.
    """
    resolved = data_dir or os.environ.get("APCLIENT_DATA")
    if not resolved:
        raise SignerError("client data directory not specified: pass data_dir or set APCLIENT_DATA")
    return os.path.expanduser(resolved)


# -----------------------------------------------------------------------------
# Exceptions
# -----------------------------------------------------------------------------

# Stable machine-readable error codes carried in ErrorResponse.code.
# These mirror the signer wire contract (pkg/signerapi/error_codes.go in the
# aplane repo). Every apsigner error response carries a non-empty code.
ERR_CODE_BAD_REQUEST = "bad_request"
ERR_CODE_UNAUTHORIZED = "unauthorized"
ERR_CODE_FORBIDDEN = "forbidden"
ERR_CODE_LOCKED = "locked"
ERR_CODE_NOT_FOUND = "not_found"
ERR_CODE_UNAVAILABLE = "unavailable"
ERR_CODE_CACHE_REFRESH = "cache_refresh"
ERR_CODE_INTERNAL = "internal"
ERR_CODE_COSIGNER_REQUIRED = "cosigner_required"
# The account refuses every rekey but one to an address on its rekey-to list,
# and the target is not on it.
ERR_CODE_REKEY_TARGET_NOT_LISTED = "rekey_target_not_listed"
# A rotating account (rotating1) was sent to an ordinary signing endpoint. Use
# send_prepared, or prepare_rotating and sign_prepared_rotating.
ERR_CODE_ROTATING_SIGNING_REQUIRED = "rotating_signing_required"
# 409, temporary: the signer has not yet found the account's live stage.
ERR_CODE_ROTATING_STAGE_UNPROVEN = "rotating_stage_unproven"
# 409: the account's authorizer moved between prepare and sign; no signature was released.
ERR_CODE_ROTATING_STAGE_CHANGED = "rotating_stage_changed"
# 409: the rotating spend's validity window is not acceptable at the round the
# signer read. This attempt released no signature; rebuild the validity rounds
# and prepare again.
ERR_CODE_ROTATING_WINDOW_NOT_CURRENT = "rotating_window_not_current"
# 403: a transaction rekeys an account, its own address included, to an aplane
# key this signer holds that is not a valid rekey target (valid_rekey_target
# false). Nothing was signed.
ERR_CODE_REKEY_TARGET_NOT_VALID = "rekey_target_not_valid"
# 409: a generation, or its preparation, gave a label another aplane key on the
# node holds. A generation whose answer was lost may hold it, so list the keys
# before choosing another label.
ERR_CODE_LABEL_IN_USE = "label_in_use"
# 409: a policy read named a snapshot the node has moved on from: its policy,
# ASA set or network mapping changed. Read the policy context again.
ERR_CODE_POLICY_SNAPSHOT_CHANGED = "policy_snapshot_changed"
# 409: an asset lookup named an asset the node's ASA set already has, built in
# or added. Nothing was read.
ERR_CODE_ASSET_IN_SET = "asset_in_set"
# 429, temporary: the caller is past its budget for the operation, such as 20
# asset lookups a minute. Retry later.
ERR_CODE_RATE_LIMITED = "rate_limited"


class SignerError(Exception):
    """Base exception for signer errors.

    ``code`` carries the stable machine-readable wire error code from the
    signer when one was provided (see ERR_CODE_* constants); branch on it
    instead of matching message text. Empty when the error was raised
    client-side or the response body was not a JSON error envelope.
    """

    def __init__(self, *args, code: str = ""):
        super().__init__(*args)
        self.code = code


class MaxFeeIncreaseError(SignerError):
    """The signer raised fees by more than the client's max fee increase.

    Attributes:
        raised: total the signer added across the request's positions, in microAlgos
        limit: the ceiling the call was held to, in microAlgos
    """

    def __init__(self, raised: int, limit: int, prefix: str = ""):
        super().__init__(
            f"{prefix}signer raised fees by {raised} microAlgos, more than the "
            f"max fee increase {limit} set on this client"
        )
        self.raised = raised
        self.limit = limit
        self.prefix = prefix

    def __reduce__(self) -> tuple:
        # Exceptions pickle and copy by calling the class with the message
        # alone; this one is built from its amounts.
        return (self.__class__, (self.raised, self.limit, self.prefix))


def _verification_error(prefix: str, error: Exception) -> SignerError:
    """Word a failed check of a signer result.

    A refusal by one of the checks is a SignerError and is passed on as it
    reads, a ceiling refusal keeping its type. Anything else is a fault in the
    checking itself, and says so by naming the exception, so an SDK defect is
    not reported as the signer having sent something wrong.
    """
    if isinstance(error, MaxFeeIncreaseError):
        return MaxFeeIncreaseError(error.raised, error.limit, prefix)
    if isinstance(error, SignerError):
        return SignerError(f"{prefix}{error}")
    return SignerError(
        f"{prefix}the check itself failed with {type(error).__name__}: {error}"
    )


def _check_fault(prefix: str, error: Exception, request_id: str) -> SignerError:
    """A fault in checking, decoding or describing what an approval-bearing
    request answered with 200: not a refusal by the checks but an exception
    in them. The signer has released what it answered with, unchecked, so
    the outcome is unknown; the mark names the request (_AnswerUnreadError,
    which a send turns into SignOutcomeUnknownError)."""
    return _AnswerUnreadError(str(_verification_error(prefix, error)), request_id=request_id)


def _fault_after_answer(prefix: str, error: Exception, request_id: str) -> Optional[SignerError]:
    """The mark for a fault raised after the approval-bearing request
    request_id answered 200, in a sequence of such requests: an exception that
    is not the SDK's own error, raised while the answers were checked, used or
    described, or the next request was built. It is not a refusal, because a
    signature may be out, so it is that request's lost answer (_check_fault).
    None when the error passes as it is: a refusal (a SignerError), an error
    already marked, an error a cosigner resolver raised, or any error before
    a request has answered (request_id empty)."""
    if (
        not request_id
        or isinstance(error, SignerError)
        or getattr(error, _RESOLVER_ERROR_MARK, False)
        or _answer_lost(error)
    ):
        return None
    return _check_fault(prefix, error, request_id)


class AuthenticationError(SignerError):
    """The signer refused the request as unauthenticated (HTTP 401): the
    connection did not arrive through an enrolled SSH key."""

    pass


class SigningRejectedError(SignerError):
    """Operator rejected the signing request"""

    pass


class SignerUnavailableError(SignerError):
    """Signer not reachable or locked"""

    pass


class KeyNotFoundError(SignerError):
    """Requested auth_address not found in signer"""

    pass


class EnrollmentError(SignerError):
    """Enrollment of the client key failed (rejected by the operator, no
    operator connected, or the signer could not record the key)."""

    pass


class KeyDeletionError(SignerError):
    """Key deletion failed (not found or other error)"""

    pass


class UnsupportedSigningFlowError(SignerError):
    """A key in the group needs a signing flow this SDK version cannot run.
    Raised by send_prepared before any signature is requested."""

    pass


class UnsupportedGroupError(SignerError):
    """The group is one unified sending does not cover, such as a pre-signed
    or foreign position, or a rotating account's transaction in a group.
    Raised before any signature is requested; the lower-level signing calls
    still handle such groups."""

    pass


class SignOutcomeUnknownError(SignerError):
    """A signing exchange ended with no usable answer: a /sign request, or an
    approval-bearing step of the cosigned or rotating sequence. The signer may
    or may not have released a signature. Nothing was submitted by the call.

    For an account that is not rotating, do not build a replacement with
    different transaction IDs before ``last_valid`` has passed. Once it has,
    nothing signed by that request can execute, and a replacement is safe; no
    lookup is needed. For a rotating account, sign ``rotating`` again with
    sign_prepared_rotating: it gives the same transaction IDs, so it cannot
    pay twice.

    Attributes:
        error: the failure that ended the exchange
        request_id: the sign request's ID, as the signer's audit log records
            it: the /sign request of the ordinary flow, the request whose
            answer was lost in the cosigned sequence (a /sign/component, the
            /sign/assemble or the primary /sign; for a fault between its
            requests, the last of them that answered), or the rotating sign
            request
        requests: the /sign request entries that were sent, for the ordinary
            flow
        rotating: the PreparedRotating that was sent to be signed, for a
            rotating account. Calling sign_prepared_rotating with it again asks
            for the same transaction and is the safe recovery.
        last_valid: the earliest last valid round among the transactions
            that were sent to be signed (for a rotating account, of the
            prepared group). The signer never changes validity rounds, so
            after this round no signature released by that request can
            execute.
    """

    def __init__(
        self,
        error: BaseException,
        request_id: str = "",
        requests: Optional[List[Dict[str, Any]]] = None,
        rotating: Optional["PreparedRotating"] = None,
        last_valid: int = 0,
    ):
        if request_id:
            message = (
                f"sign request {request_id}: no answer from the signer, so a signature "
                f"may have been released: {error}"
            )
        else:
            message = (
                f"signing ended with no answer, so a signature may have been released: {error}"
            )
        super().__init__(message)
        self.error = error
        self.request_id = request_id
        self.requests = requests
        self.rotating = rotating
        self.last_valid = last_valid

    def __reduce__(self) -> tuple:
        # Exceptions pickle and copy by calling the class with the message
        # alone; this one is built from its fields.
        return (
            self.__class__,
            (self.error, self.request_id, self.requests, self.rotating, self.last_valid),
        )


def _first_or_empty(values: List[str]) -> str:
    return values[0] if values else ""


class SubmissionError(SignerError):
    """Submitting a signed group, or waiting for it to confirm, failed.

    A send submits the signed group with algosdk's ``send_raw_transaction``
    and waits with algosdk's ``transaction.wait_for_confirmation``, both as
    they are. This error reports their failure without reading it: ``error``
    is algosdk's error, unchanged, and is also the ``__cause__``. Read it as
    you would in any algosdk program. When the call's ``timeout`` had
    already passed before the submission or before the wait, ``error`` is
    the SendTimeoutError instead, and nothing was posted at that step.

    ``submitted`` is True when algosdk's submit call returned success and
    the failure came later. Follow the group with algosdk's
    ``transaction.wait_for_confirmation`` on ``tx_ids[0]`` (a group confirms
    as a whole) for up to ``last_valid`` minus the current round, at least 1
    (algosdk reads 0 as 1000).

    ``submitted`` is False when the submit call did not return success, in
    one of two cases. When ``error`` is algod's own HTTP 400 (an
    ``algosdk.error.AlgodHTTPError`` whose ``code`` is 400), the node
    answered: read its reason, as in any algosdk program. The reason decides
    what to do. If the node says the transaction is already in the ledger or
    its pool, it has the group: follow ``tx_ids[0]``. Some refusals the same
    bytes will always get, such as an overspend or a failed signature or
    program; after ``last_valid``, "dead" is such an answer too and proves
    nothing about whether the group confirmed earlier. Others depend on the
    moment, such as a fee below what the pool currently asks or a node that
    is behind: submitting the same group later may work. Anything else (no
    answer, a lost connection, a 5xx, the call's time limit) leaves it open
    whether the node has the group. First look ``tx_ids[0]`` up with
    algosdk's wait for a few rounds; if it does not confirm, submit the same
    ``signed_group`` again with submit_signed_group. If that comes back as a
    400 saying the transaction is already in the ledger, the node has it:
    follow ``tx_ids[0]``. The SDK itself does not look at the cause.

    Submitting the same signed group again cannot pay twice. After
    ``last_valid`` the node refuses the group as dead whether or not it
    confirmed, so a refusal then proves nothing. Once ``last_valid`` has
    passed, neither a node's "not found" nor a refusal proves that the group
    never confirmed: check an indexer before building a replacement.

    Attributes:
        signed_group: the signed transactions, in group order, each the raw
            msgpack bytes of one signed transaction, as submit_signed_group
            takes them
        tx_ids: their transaction IDs
        last_valid: the earliest last valid round in the signed group
        submitted: whether algosdk's submit call returned success
        error: algosdk's error, or the SendTimeoutError of the call's time
            limit
    """

    def __init__(
        self,
        signed_group: List[bytes],
        tx_ids: List[str],
        last_valid: int,
        submitted: bool,
        error: BaseException,
    ):
        step = "wait for confirmation of" if submitted else "submit"
        super().__init__(f"{step} transaction {_first_or_empty(tx_ids)}: {error}")
        self.signed_group = [bytes(entry) for entry in signed_group]
        self.tx_ids = list(tx_ids)
        self.last_valid = last_valid
        self.submitted = submitted
        self.error = error

    def __reduce__(self) -> tuple:
        return (
            self.__class__,
            (self.signed_group, self.tx_ids, self.last_valid, self.submitted, self.error),
        )


class RotatingPreflightError(SignerError):
    """A prepared rotating group failed its unsigned simulation. Nothing was
    signed. The simulation fails on the node's own failure message, and on
    an answer that does not cover the group: without exactly one result
    (none, or more than one), a result that is not an object, a result
    reporting failed-at without a message, or one whose count of transaction
    results is not the number of transactions simulated.

    Attributes:
        prepared: the PreparedRotating that was simulated
        message: why, as SimulationResult.failure_message says it: the
            node's failure message, or which of the other failures it was
    """

    def __init__(self, prepared: "PreparedRotating", message: str):
        super().__init__(
            f"prepared rotating group failed simulation; nothing was signed: {message}"
        )
        self.prepared = prepared
        self.message = message

    def __reduce__(self) -> tuple:
        return (self.__class__, (self.prepared, self.message))


class CosignerDiscoveryError(SignerError):
    """The cosigner of a cosigned account could not be found from the
    endpoint registry (endpoints.yaml): no cosigner endpoint is configured,
    no endpoint lists the account's witness key, more than one does, or a
    cosigner endpoint's SSH host key differs from the pinned one. Raised by
    EndpointCosignerResolver; nothing was signed for a target resolved
    before the first approval-bearing request."""

    pass


class SendTimeoutError(SignerError):
    """The time limit given to a call (its ``timeout``) passed.

    Raised as itself when the limit passed before any approval-bearing
    request was posted: nothing was signed and nothing was canceled. When it
    passed while such a request was waiting, the call raises
    SignOutcomeUnknownError with this as its ``error``. When it passed after
    signing and before the submission, or after the submission and before
    the confirmation wait, the call raises SubmissionError with this as its
    ``error``.
    """

    pass


class _CosignerDiscoveryTimeoutError(CosignerDiscoveryError, SendTimeoutError):
    """Cosigner discovery ended by the call's time limit: both a discovery
    error and a SendTimeoutError, as Go's error matches both."""


class _AnswerLostError(SignerUnavailableError):
    """An approval-bearing request whose exchange failed, so no answer
    arrived. The signer may have acted on it. Raised in place of the plain
    connection failure, which it reads as. ``request_id`` names the
    request. ``timeout`` is the SendTimeoutError when the call's time limit
    is what ended the exchange."""

    def __init__(
        self,
        *args: Any,
        request_id: str = "",
        code: str = "",
        timeout: Optional[SendTimeoutError] = None,
    ):
        super().__init__(*args, code=code)
        self.request_id = request_id
        self.timeout = timeout


class _AnswerUnreadError(SignerError):
    """An approval-bearing request answered 200 with a body that could not be
    read. The signer may have released a signature. ``request_id`` names
    the request."""

    def __init__(self, *args: Any, request_id: str = "", code: str = ""):
        super().__init__(*args, code=code)
        self.request_id = request_id


# The attribute set on an error a cosigner resolver raised. Such an error is
# the resolver's own, never an unknown outcome, whatever it was raised from.
_RESOLVER_ERROR_MARK = "_aplane_cosigner_resolver_error"


def _lost_answer(error: BaseException) -> Optional[SignerError]:
    """The mark of the approval-bearing request that ended with no usable
    answer, when error is it or was raised from it: a /sign, a component
    request, or an assembly. Planning and key listing release nothing and
    never count. An error a cosigner resolver raised never counts."""
    if getattr(error, _RESOLVER_ERROR_MARK, False):
        return None
    seen = set()
    current: Optional[BaseException] = error
    while current is not None and id(current) not in seen:
        if isinstance(current, (_AnswerLostError, _AnswerUnreadError)):
            return current
        seen.add(id(current))
        current = current.__cause__
    return None


def _answer_lost(error: BaseException) -> bool:
    """Whether error is, or was raised from, an approval-bearing request that
    ended with no usable answer (see _lost_answer)."""
    return _lost_answer(error) is not None


def _unknown_cause(error: BaseException) -> BaseException:
    """What a SignOutcomeUnknownError built from error carries as its
    ``error``: the SendTimeoutError when the call's time limit ended the lost
    exchange, error itself otherwise."""
    lost = _lost_answer(error)
    timeout = getattr(lost, "timeout", None)
    return timeout if isinstance(timeout, SendTimeoutError) else error


# The deadline of the call in progress, as (time.monotonic() deadline, the
# limit in seconds it came from), or None when the call has no time limit.
# It is a context variable, so it follows the call through every SignerClient
# it uses, a cosigner's included, as a Go context would.
_CALL_DEADLINE: "contextvars.ContextVar[Optional[tuple[float, float]]]" = contextvars.ContextVar(
    "aplanesdk_call_deadline", default=None
)


def _check_time_limit(timeout: Any) -> Optional[float]:
    if timeout is None:
        return None
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive number of seconds, or None")
    return float(timeout)


@contextlib.contextmanager
def _time_limit(timeout: Optional[float]) -> Any:
    """Run the block under a time limit of timeout seconds: every HTTP call
    inside it, to a signer or a node, is held to what remains, and the steps
    check it between calls. algosdk's confirmation wait is the exception: it
    runs on the caller's client, outside the limit. A limit already in force
    that ends sooner stays in force. None sets no limit, so the block runs
    as it would without one."""
    limit = _check_time_limit(timeout)
    if limit is None:
        yield
        return
    at = time.monotonic() + limit
    outer = _CALL_DEADLINE.get()
    if outer is not None and outer[0] <= at:
        yield
        return
    token = _CALL_DEADLINE.set((at, limit))
    try:
        yield
    finally:
        _CALL_DEADLINE.reset(token)


@contextlib.contextmanager
def _no_time_limit() -> Any:
    """Run the block outside the call's time limit: a best-effort
    /sign/cancel is sent after the limit has passed, and keeps its own
    timeout."""
    token = _CALL_DEADLINE.set(None)
    try:
        yield
    finally:
        _CALL_DEADLINE.reset(token)


def _time_remaining() -> Optional[float]:
    """Seconds left under the call's time limit, None without one."""
    deadline = _CALL_DEADLINE.get()
    return None if deadline is None else deadline[0] - time.monotonic()


def _time_limit_passed() -> bool:
    remaining = _time_remaining()
    return remaining is not None and remaining <= 0


def _time_limit_error(what: str) -> SendTimeoutError:
    deadline = _CALL_DEADLINE.get()
    limit = deadline[1] if deadline is not None else 0.0
    return SendTimeoutError(f"the time limit of {limit:g} seconds passed: {what}")


def _check_time_left(what: str) -> None:
    """Raise SendTimeoutError when the call's time limit has passed."""
    if _time_limit_passed():
        raise _time_limit_error(what)


def _bounded_timeout(timeout: float, what: str) -> float:
    """timeout, cut to what remains of the call's time limit. A limit that has
    passed raises SendTimeoutError, before anything is sent."""
    remaining = _time_remaining()
    if remaining is None:
        return timeout
    if remaining <= 0:
        raise _time_limit_error(what)
    return min(timeout, remaining)


def _timed_out(what: str, error: BaseException) -> Optional[SendTimeoutError]:
    """The SendTimeoutError for a failed HTTP call when the call's time limit
    is what ended it, else None. The call was given at most what remained, so
    a timeout that leaves (almost) nothing is the limit's."""
    remaining = _time_remaining()
    if remaining is None:
        return None
    if remaining <= 0 or (
        isinstance(error, (requests.Timeout, socket.timeout, TimeoutError)) and remaining < 0.05
    ):
        timeout = _time_limit_error(what)
        timeout.__cause__ = error
        return timeout
    return None


def _algod_options() -> Dict[str, Any]:
    """The keyword arguments that hold an algod call to the call's time limit:
    none without one, so a call without a limit is made exactly as before.
    algosdk's own per-request timeout (30 seconds) is kept when less time
    than that would remain."""
    remaining = _time_remaining()
    if remaining is None or remaining >= 30:
        return {}
    return {"timeout": max(remaining, 0.001)}


class _TimeLimitedAlgod:
    """An algod client whose every call is held to the call's time limit:
    each method is called with algosdk's per-request ``timeout`` set to what
    remains (see _algod_options), unless the caller set one."""

    __slots__ = ("_algod",)

    def __init__(self, algod_client: Any):
        self._algod = algod_client

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._algod, name)
        if not callable(value):
            return value

        def call(*args: Any, **kwargs: Any) -> Any:
            if "timeout" not in kwargs:
                kwargs.update(_algod_options())
            return value(*args, **kwargs)

        return call


def _limited_algod(algod_client: Any) -> Any:
    """algod_client held to the call's time limit, or itself when there is
    none (or it is None)."""
    if algod_client is None or _CALL_DEADLINE.get() is None:
        return algod_client
    if isinstance(algod_client, _TimeLimitedAlgod):
        return algod_client
    return _TimeLimitedAlgod(algod_client)


def _unlimited_algod(algod_client: Any) -> Any:
    """The caller's algod client, without the call's time limit."""
    if isinstance(algod_client, _TimeLimitedAlgod):
        return algod_client._algod
    return algod_client


def _node_error(what: str, error: BaseException) -> SignerError:
    """The error for a failed node call before anything was signed:
    SendTimeoutError when the time limit ended it, else a SignerError."""
    timeout = _timed_out(what, error)
    if timeout is not None:
        return timeout
    return SignerError(f"{what}: {error}")


def _add_note(error: BaseException, note: str) -> None:
    """Add a note to error, as BaseException.add_note does (Python 3.11 and
    later, which print it with the traceback). On Python 3.10 the note is
    kept in ``__notes__``, where a caller can read it."""
    add_note = getattr(error, "add_note", None)
    if add_note is not None:
        add_note(note)
        return
    notes = getattr(error, "__notes__", None)
    if not isinstance(notes, list):
        notes = []
        error.__notes__ = notes  # type: ignore[attr-defined]
    notes.append(note)


def _connection_error(error: BaseException) -> SignerError:
    """The error for a signer request whose exchange failed: SendTimeoutError
    when the call's time limit ended it, SignerUnavailableError otherwise."""
    timeout = _timed_out("waiting for the signer's answer", error)
    if timeout is not None:
        return timeout
    if isinstance(error, requests.TooManyRedirects):
        return SignerUnavailableError(
            "the signer answered with a redirect, which a client connected over SSH does not follow"
        )
    return SignerUnavailableError(f"Failed to connect: {error}")


def _approval_answer(
    resp: requests.Response,
    what: str,
    shape: Optional[Dict[str, Any]] = None,
    shape_what: str = "",
    request_id: str = "",
) -> Dict[str, Any]:
    """Read the JSON object an approval-bearing request was answered with.

    The reading rule all three SDKs share: the body is exactly one JSON
    object; a field left out or null takes its zero value, and so does a null
    entry in a list; an unknown field is ignored. Anything else (a field of
    the wrong type, a number outside the field's range, a null or non-object
    body, an empty or cut-off body, anything after the object, a non-finite
    number) is an answer that could not be read, not a refusal: the signer
    may have released a signature. ``what`` begins the error's message, and
    ``shape_what``, when given, that of a field of the wrong type. The error
    names ``request_id``, the request answered. A well-typed answer is
    checked by the caller.
    """
    try:
        data = _read_json(resp)
    except (ValueError, RecursionError) as e:
        raise _AnswerUnreadError(f"{what}: {resp.text[:200]}", request_id=request_id) from e
    if not isinstance(data, dict):
        what_it_is = "null" if data is None else "not a JSON object"
        raise _AnswerUnreadError(f"{what}: the answer is {what_it_is}", request_id=request_id)
    if shape is not None:
        try:
            _check_wire_shape(data, shape, "answer")
        except _WireShapeError as e:
            raise _AnswerUnreadError(f"{shape_what or what}: {e}", request_id=request_id) from e
    return data


def _mark_interrupt(error: BaseException, note: str, **fields: Any) -> None:
    """Attach what a caller needs to recover to a KeyboardInterrupt or other
    BaseException that is not an Exception, which the SDK never turns into
    one of its own errors. A field already attached is kept; the note is
    added where the exception takes notes (Python 3.11 and later)."""
    if isinstance(error, Exception):
        return
    attached = False
    for name, value in fields.items():
        if not hasattr(error, name):
            setattr(error, name, value)
            attached = True
    add_note = getattr(error, "add_note", None)
    if attached and add_note is not None:
        add_note(note)


_ROTATING_INTERRUPT_NOTE = (
    "aplanesdk: a prepared rotating group was being simulated, signed or submitted "
    "(aplane_rotating). A signature may have been released: recover by signing that "
    "same group again with sign_prepared_rotating, not by sending anew, until the "
    "first attempt's outcome is known"
)


def _refuse_json_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def _read_json(resp: requests.Response) -> Any:
    """A response body as exactly one JSON value. Python's reader takes NaN
    and Infinity, which JSON does not have; they are refused. Trailing text
    and an empty body are refused by the reader itself."""
    return resp.json(parse_constant=_refuse_json_constant)


class _WireShapeError(Exception):
    pass


_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1


def _check_wire_value(value: Any, kind: Any, label: str) -> Any:
    """Check one non-null JSON value against a wire type, as Go's typed
    decoding would, and return it as Go would hold it: a null element of a
    list or map takes its zero value, an object entry an object of zero
    values."""
    if isinstance(kind, dict):
        if not isinstance(value, dict):
            raise _WireShapeError(f"{label} is not an object")
        _check_wire_shape(value, kind, label)
        return value
    if isinstance(kind, tuple) and kind[0] == "ptr":  # ("ptr", kind): null is None
        return _check_wire_value(value, kind[1], label)
    if isinstance(kind, tuple):  # ("list", element object shape)
        if not isinstance(value, list):
            raise _WireShapeError(f"{label} is not a list")
        return [
            _zero_object(kind[1]) if item is None
            else _check_wire_value(item, kind[1], f"{label}[{index}]")
            for index, item in enumerate(value)
        ]
    if kind in ("strs", "ints"):
        if not isinstance(value, list):
            raise _WireShapeError(f"{label} is not {_WIRE_TYPE_NAMES[kind]}")
        element = "str" if kind == "strs" else "int"
        zero = "" if kind == "strs" else 0
        try:
            return [
                zero if item is None else _check_wire_value(item, element, label) for item in value
            ]
        except _WireShapeError:
            raise _WireShapeError(f"{label} is not {_WIRE_TYPE_NAMES[kind]}") from None
    if kind == "str_map":
        if not isinstance(value, dict) or any(
            item is not None and not isinstance(item, str) for item in value.values()
        ):
            raise _WireShapeError(f"{label} is not {_WIRE_TYPE_NAMES[kind]}")
        return {name: "" if item is None else item for name, item in value.items()}
    integer = isinstance(value, int) and not isinstance(value, bool)
    if kind == "str":
        ok = isinstance(value, str)
    elif kind == "bool":
        ok = isinstance(value, bool)
    elif kind == "int":
        ok = integer and _INT64_MIN <= value <= _INT64_MAX
    elif kind == "uint64":
        ok = integer and 0 <= value <= _UINT64_MAX
    else:  # pragma: no cover - a shape this module defines
        raise AssertionError(f"unknown wire type {kind!r}")
    if not ok:
        raise _WireShapeError(f"{label} is not {_WIRE_TYPE_NAMES[kind]}")
    return value


_WIRE_TYPE_NAMES = {
    "str": "a string",
    "bool": "a boolean",
    "int": "an integer",
    "uint64": "an unsigned 64-bit integer",
    "strs": "a list of strings",
    "ints": "a list of integers",
    "str_map": "an object of strings",
}


def _check_wire_shape(data: Dict[str, Any], shape: Dict[str, Any], label: str) -> None:
    """Check an object's known fields, in place, as Go's decoding reads them:
    a field left out or sent as null is set to its zero value (_wire_zero),
    at every depth, so every declared field is present once read, in the
    answer and in every object nested in it; unknown fields are ignored."""
    for name, kind in shape.items():
        value = data.get(name)
        if value is None:
            data[name] = _wire_zero(kind)
        else:
            data[name] = _check_wire_value(value, kind, f"{label} field {name}")


def _zero_object(shape: Dict[str, Any]) -> Dict[str, Any]:
    """An object of shape with every field at its zero value: what Go holds
    for a null entry in a list of objects."""
    return {name: _wire_zero(kind) for name, kind in shape.items()}


# The wire types of the approval-bearing answers (pkg/signerapi in aplane).
# Each declares every field the SDK reads after the shape check: a field left
# out would pass unchecked.
_MUTATION_REPORT_SHAPE: Dict[str, Any] = {
    "dummies_added": "int",
    "group_id_changed": "bool",
    "fees_modified": "ints",
    "total_fees_delta": "int",
    "original_count": "int",
    "final_count": "int",
    "passthrough_count": "int",
    "foreign_count": "int",
    "reason": "str",
}
_GROUP_SIGN_RESPONSE_SHAPE: Dict[str, Any] = {
    "signed": "strs",
    "mutations": _MUTATION_REPORT_SHAPE,
}
_ROTATING_PREPARE_RESPONSE_SHAPE: Dict[str, Any] = {
    "account": "str",
    "stage": "uint64",
    "target": "uint64",
    "rekey_to": "str",
    "transactions": "strs",
    "mutations": _MUTATION_REPORT_SHAPE,
}
_ROTATING_SIGN_RESPONSE_SHAPE: Dict[str, Any] = {
    "signed": "strs",
    "stage": "uint64",
    "target": "uint64",
    "txid": "str",
    "group_id": "str",
}
_LSIG_RESOURCE_USAGE_SHAPE: Dict[str, Any] = {
    "program_bytes": "uint64",
    "argument_bytes": "uint64",
    "max_opcode_cost": "uint64",
}
_COMPONENT_RESPONSE_SHAPE: Dict[str, Any] = {
    "request_id": "str",
    "components": (
        "list",
        {
            "target_index": "int",
            "kind": "str",
            "signature": "str",
            "signature_scheme": "str",
            "auth_address": "str",
            "base_signatures": "strs",
            "runtime_args": "str_map",
            "assembly_receipt": "str",
            "path": "str",
            "lsig_resources": _LSIG_RESOURCE_USAGE_SHAPE,
        },
    ),
}
_ASSEMBLY_RESPONSE_SHAPE: Dict[str, Any] = {
    "request_id": "str",
    "signed_group": "strs",
}

# The wire types of the answers that release no signature, as the Go SDK's
# structs declare them (go/types.go). Each answer is read whole against its
# shape: a field of another type makes it unreadable, a plain SignerError.
_ROTATING_STAGE_LOOKUP_STATUS_SHAPE: Dict[str, Any] = {
    "outcome": "str",
    "stage": ("ptr", "uint64"),
    "probe": "str",
    "tx_id": "str",
    "round": "uint64",
}
_ROTATING_RECOVERY_STATUS_SHAPE: Dict[str, Any] = {
    "active": "bool",
    "kind": "str",
    "grant_id": "uint64",
    "stages_charged": "uint64",
    "max_stages": "uint64",
    "active_seconds": "int",
    "hint": ("ptr", "uint64"),
    "found_stage": ("ptr", "uint64"),
    "stopped": "str",
    "stopped_kind": "str",
    "stopped_grant_id": "uint64",
    "stopped_stage": ("ptr", "uint64"),
    "allowance_spent": "uint64",
    "allowance_max": "uint64",
    "suppressed_authorizer": "str",
    "lookup": _ROTATING_STAGE_LOOKUP_STATUS_SHAPE,
}
_ROTATING_ACCOUNT_STATUS_SHAPE: Dict[str, Any] = {
    "account": "str",
    "authorizer": "str",
    "round": "uint64",
    "classification": "str",
    "stage": ("ptr", "uint64"),
    "preparation": "str",
    "cached_entries": "uint64",
    "recovery": _ROTATING_RECOVERY_STATUS_SHAPE,
}
_STATUS_RESPONSE_SHAPE: Dict[str, Any] = {
    "node_role": "str",
    "role": "str",
    "agent_changes": "str",
    "build_version": "str",
    "state": "str",
    "signer_locked": "bool",
    "key_count": "int",
    "keyset_revision": "uint64",
    "approval_wait_seconds": "int",
    "warnings": "strs",
    "notes": "strs",
    "rotating": ("list", _ROTATING_ACCOUNT_STATUS_SHAPE),
}
_RUNTIME_ARG_SHAPE: Dict[str, Any] = {
    "name": "str",
    "type": "str",
    "label": "str",
    "description": "str",
    "required": "bool",
    "byte_length": "int",
    "max_size": "int",
}
_LSIG_RESOURCE_PROFILE_SHAPE: Dict[str, Any] = {
    "default": _LSIG_RESOURCE_USAGE_SHAPE,
    "spend": _LSIG_RESOURCE_USAGE_SHAPE,
    "spending_rekey": _LSIG_RESOURCE_USAGE_SHAPE,
    "listed_rekey": _LSIG_RESOURCE_USAGE_SHAPE,
}
_HOST_SHAPE: Dict[str, Any] = {
    "contract": "str",
    "base_signature_arg_layout": {"count": "int", "max_sizes": "ints"},
    "rekey": "str",
    "rekey_list": {"contract": "str", "depth": "int", "root": "str"},
    "cosigner": {
        "contract": "str",
        "component_key_type": "str",
        "public_key_hex": "str",
        "component_key_id": "str",
        "signature_max_size": "int",
        "required_on": "strs",
    },
    "runtime_args": ("list", _RUNTIME_ARG_SHAPE),
    "derived_args": (
        "list",
        {"name": "str", "kind": "str", "parameter": "str", "max_size": "int"},
    ),
    "argument_layout": (
        "list",
        {
            "index": "int",
            "name": "str",
            "source": "str",
            "max_size": "int",
            "paths": {"spend": "str", "spending_rekey": "str", "listed_rekey": "str"},
        },
    ),
    "bounds": {"spend_effects": "strs", "max_fee": "uint64", "layer3_policy": "str"},
}
_KEY_INFO_SHAPE: Dict[str, Any] = {
    "address": "str",
    "public_key_hex": "str",
    "key_type": "str",
    "authorization_kind": "str",
    "signing_flow": "str",
    "cosigner_component_key_type": "str",
    "logic_sig_resources": _LSIG_RESOURCE_PROFILE_SHAPE,
    "is_generic_lsig": "bool",
    "is_witness_key": "bool",
    "host": _HOST_SHAPE,
    "signing_args": ("list", _RUNTIME_ARG_SHAPE),
    "parameters": "str_map",
    "template_provenance_status": "str",
    "template_provenance_note": "str",
    "valid_rekey_target": "bool",
    "label": "str",
    "generated_by": "str",
}
_KEYS_RESPONSE_SHAPE: Dict[str, Any] = {
    "keys": ("list", _KEY_INFO_SHAPE),
}
_CREATION_PARAM_SHAPE: Dict[str, Any] = {
    "name": "str",
    "label": "str",
    "description": "str",
    "type": "str",
    "required": "bool",
    "max_length": "int",
    "input_modes": (
        "list",
        {
            "name": "str",
            "label": "str",
            "transform": "str",
            "byte_length": "int",
            "input_type": "str",
        },
    ),
    "min_items": "int",
    "max_items": "int",
    "options": "strs",
    "min": ("ptr", "uint64"),
    "max": ("ptr", "uint64"),
    "example": "str",
    "placeholder": "str",
    "default": "str",
}
_KEY_TYPES_RESPONSE_SHAPE: Dict[str, Any] = {
    "key_types": (
        "list",
        {
            "key_type": "str",
            "family": "str",
            "display_name": "str",
            "description": "str",
            "authorization_kind": "str",
            "mnemonic_word_count": "int",
            "mnemonic_import": "bool",
            "mnemonic_scheme": "str",
            "signing_flow": "str",
            "cosigner_component_key_types": "strs",
            "per_key_contract": "bool",
            "boundary_schema": "str",
            "host": _HOST_SHAPE,
            "valid_rekey_target": "bool",
            "creation_params": ("list", _CREATION_PARAM_SHAPE),
            "runtime_args": ("list", _RUNTIME_ARG_SHAPE),
        },
    ),
}
_PLAN_RESPONSE_SHAPE: Dict[str, Any] = {
    "transactions": "strs",
    "mutations": _MUTATION_REPORT_SHAPE,
}
_GENERATE_RESULT_SHAPE: Dict[str, Any] = {
    "address": "str",
    "public_key_hex": "str",
    "key_type": "str",
    "is_witness_key": "bool",
    "parameters": "str_map",
    "warnings": "strs",
}
_GENERATE_PREPARATION_SHAPE: Dict[str, Any] = {
    "key_type": "str",
    "parameters": "str_map",
    "host": _HOST_SHAPE,
    "warnings": "strs",
}
_COSIGNERS_RESPONSE_SHAPE: Dict[str, Any] = {
    "cosigners": (
        "list",
        {"name": "str", "component_key_type": "str", "component_key_id": "str"},
    ),
}
_POLICY_CONTEXT_RESPONSE_SHAPE: Dict[str, Any] = {
    "node_role": "str",
    "rules_version": "int",
    "networks": ("list", {"network": "str", "genesis_hash": "str"}),
    "assets": (
        "list",
        {
            "network": "str",
            "genesis_hash": "str",
            "asset_id": "uint64",
            "name": "str",
            "unit_name": "str",
            "decimals": "uint64",
            "origin": "str",
        },
    ),
    "context_sha256": "str",
    "policy_set_sha256": "str",
    "snapshot_sha256": "str",
}
_POLICY_DOCUMENT_RESPONSE_SHAPE: Dict[str, Any] = {
    "selector": "str",
    "source": "str",
    "document": "str",
    "sha256": "str",
    "snapshot_sha256": "str",
}
# total is a decimal string, never a number: totals reach 2^64-1.
_ASSET_OBSERVATION_SHAPE: Dict[str, Any] = {
    "network": "str",
    "genesis_hash": "str",
    "asset_id": "uint64",
    "name": "str",
    "unit_name": "str",
    "decimals": "uint64",
    "total": "str",
    "default_frozen": "bool",
    "url": "str",
    "creator": "str",
    "manager": "str",
    "reserve": "str",
    "freeze": "str",
    "clawback": "str",
}
_ASSET_LOOKUP_RESPONSE_SHAPE: Dict[str, Any] = {
    "asset": _ASSET_OBSERVATION_SHAPE,
}
_CANCEL_SIGN_RESPONSE_SHAPE: Dict[str, Any] = {
    "state": "str",
}
# What DELETE /admin/keys answers with (AdminDeleteResponse in aplane's
# pkg/signerapi): the empty object, never an empty body. It is read all the
# same, so a body that is not one JSON object is refused.
_DELETE_KEY_RESPONSE_SHAPE: Dict[str, Any] = {}


_JSON_HEADERS = {"Content-Type": "application/json"}


def _encode_request_body(body: Dict[str, Any], what: str) -> bytes:
    """The bytes an approval-bearing request is posted with, encoded before
    anything is sent. A body that cannot be encoded was provably never
    posted, so it is a plain error: nothing to cancel, nothing unknown."""
    try:
        return json.dumps(body, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as e:
        raise ValueError(f"failed to encode {what}: {e}") from e


def _read_answer(resp: requests.Response, shape: Dict[str, Any], what: str) -> Dict[str, Any]:
    """Read the 200 answer of a request that releases no signature, by the
    rule every answer is read by (see _approval_answer), as its shape's
    fields at their zero values when left out. An answer that cannot be read
    is a plain SignerError: nothing was released, so nothing is unknown."""
    prefix = f"failed to decode {what} response"
    try:
        data = _read_json(resp)
    except (ValueError, RecursionError) as e:
        raise SignerError(f"{prefix}: {(resp.text or '')[:200]}") from e
    if not isinstance(data, dict):
        what_it_is = "null" if data is None else "not a JSON object"
        raise SignerError(f"{prefix}: the answer is {what_it_is}")
    try:
        return _typed_answer(data, shape)
    except _WireShapeError as e:
        raise SignerError(f"{prefix}: {e}") from e


def _wire_zero(kind: Any) -> Any:
    """The zero value of a wire type: None for an object, which the SDK
    reads as absent, and for a value Go holds by pointer."""
    if isinstance(kind, dict):
        return None
    if isinstance(kind, tuple) and kind[0] == "ptr":
        return None
    if isinstance(kind, tuple) or kind in ("strs", "ints"):
        return []
    return {"str": "", "int": 0, "uint64": 0, "bool": False, "str_map": {}}[kind]


def _typed_answer(data: Dict[str, Any], shape: Dict[str, Any]) -> Dict[str, Any]:
    """The fields of shape, as the Go SDK decodes them into a struct: each of
    its wire type (_WireShapeError otherwise), and one left out or sent as
    null at its zero value, at every depth."""
    answer = {name: data.get(name) for name in shape}
    _check_wire_shape(answer, shape, "answer")
    return answer


def _rotating_sign_answer(data: Dict[str, Any], request_id: str = "") -> Dict[str, Any]:
    """A /sign/rotating/sign answer as the Go SDK decodes it. A field of
    another type makes the answer unreadable (_AnswerUnreadError)."""
    try:
        return _typed_answer(data, _ROTATING_SIGN_RESPONSE_SHAPE)
    except _WireShapeError as e:
        raise _AnswerUnreadError(
            f"verify signer response: the answer could not be read: {e}", request_id=request_id
        ) from e


# -----------------------------------------------------------------------------
# Types
# -----------------------------------------------------------------------------


@dataclass
class RuntimeArg:
    """Runtime argument specification for a generic LogicSig"""

    name: str
    arg_type: str  # "bytes", "uint64", etc.
    description: str = ""
    label: str = ""
    required: bool = False
    byte_length: int = 0
    max_size: int = 0


# /keys exposes key-file-owned signing_args with the same item shape.
SigningArg = RuntimeArg


@dataclass
class HostSignatureArgLayout:
    count: int
    max_sizes: List[int]


@dataclass
class HostDerivedArgInfo:
    name: str
    kind: str
    parameter: str
    max_size: int


@dataclass
class HostArgumentPathMask:
    spend: str
    spending_rekey: str
    listed_rekey: str = ""


@dataclass
class HostRekeyListInfo:
    """A host account's rekey-to list. The entries are never published."""

    contract: str
    depth: int
    root_hex: str = ""


@dataclass
class HostArgumentSlotInfo:
    index: int
    name: str
    source: str
    max_size: int
    paths: HostArgumentPathMask


@dataclass
class HostCosignerInfo:
    """Public cosigner authority embedded in a host account."""

    contract: str
    component_key_type: str
    public_key_hex: str = ""
    component_key_id: str = ""
    signature_max_size: int = 0
    required_on: Optional[List[str]] = None


@dataclass
class LogicSigResourceUsage:
    """Independent program, argument, and opcode demand for one path."""

    program_bytes: int
    argument_bytes: int
    max_opcode_cost: int


@dataclass
class LogicSigResourceProfile:
    """Closed LogicSig resource paths published by signer inventory."""

    default: Optional[LogicSigResourceUsage] = None
    spend: Optional[LogicSigResourceUsage] = None
    spending_rekey: Optional[LogicSigResourceUsage] = None
    # A rekey on an account with a rekey-to list takes this path.
    listed_rekey: Optional[LogicSigResourceUsage] = None


@dataclass
class HostBoundsInfo:
    """What a bounded host's program enforces on a spend."""

    spend_effects: List[str]
    max_fee: int  # the fee ceiling; 0 is a ceiling of zero
    layer3_policy: str


@dataclass
class HostInfo:
    contract: str
    base_signature_arg_layout: HostSignatureArgLayout
    rekey: str  # "refused" or "spending_key"
    runtime_args: List[RuntimeArg]
    derived_args: List[HostDerivedArgInfo]
    argument_layout: List[HostArgumentSlotInfo]
    cosigner: Optional[HostCosignerInfo] = None
    # With rekey "refused": "only these", a rekey may go only to a listed address.
    rekey_list: Optional[HostRekeyListInfo] = None
    # None on a plain host, which has no bounds and so no fee ceiling.
    bounds: Optional[HostBoundsInfo] = None


@dataclass
class KeyInfo:
    """Information about a signing key"""

    address: str
    key_type: str
    public_key_hex: str = ""
    # Account authorization envelope; empty when the signer does not report it
    # or the key is not a spending account. Never infer ed25519 from empty.
    authorization_kind: str = ""
    signing_flow: str = ""  # Signing choreography label (e.g. "cosigned2"); empty = plain /sign
    cosigner_component_key_type: str = ""  # Cosigner component key type for signing flow "cosigned2"
    logic_sig_resources: Optional[LogicSigResourceProfile] = None
    is_generic_lsig: bool = False
    is_witness_key: bool = False
    host: Optional[HostInfo] = None
    signing_args: Optional[List[SigningArg]] = None  # Key-file args required for LogicSigs
    parameters: Optional[Dict[str, str]] = None
    template_provenance_status: str = ""
    template_provenance_note: str = ""
    # The value this aplane key recorded when it was created: whether it may be
    # the signing authority an account is rekeyed to, its own account included.
    # A rekey to it when it is false is refused with
    # ERR_CODE_REKEY_TARGET_NOT_VALID. False when the signer does not report it.
    valid_rekey_target: bool = False
    # The label the key was given at generation, empty when it has none. A
    # label locates a key; only its address identifies it.
    label: str = ""
    # The principal ID that generated or imported the key, such as
    # "agent:SHA256:...", "client:SHA256:..." or "system:product-admin". Empty
    # for a key written before keys recorded it.
    generated_by: str = ""


@dataclass
class ClientConfig:
    """Non-routing client configuration loaded from config.yaml."""

    network: str = "testnet"
    networks_allowed: List[str] = field(default_factory=list)
    theme: str = "auto"

    def is_network_allowed(self, network: str) -> bool:
        """Whether config permits the network; an empty allowlist permits all."""
        return not self.networks_allowed or network in self.networks_allowed


@dataclass
class ClientEndpointConfig:
    """One signer or cosigner connection profile from endpoints.yaml. The
    client's SSH key (identity_file) is its credential; there is no token."""

    role: str
    url: str
    identity_file: str = ""
    known_hosts_path: str = ""


@dataclass
class EnrollmentResult:
    """The signer's answer to an enrollment request.

    ``fingerprint`` is the SHA256 fingerprint of the client key the request
    was made with (it equals the key the client authenticated with).
    ``pending`` is True when the request was queued for the operator to
    approve later in apadmin (the normal outcome), False when the key was
    already enrolled.
    """

    fingerprint: str
    pending: bool


@dataclass
class ClientEndpointRegistry:
    """Normalized client-local endpoint registry. At most one endpoint has
    role "signer": the one used when no alias is named."""

    schema_version: int = CLIENT_ENDPOINT_SCHEMA_VERSION
    endpoints: Dict[str, ClientEndpointConfig] = field(default_factory=dict)


@dataclass
class InputModeInfo:
    """Alternate UI input mode for a creation parameter"""

    name: str
    label: str = ""
    transform: str = ""
    byte_length: int = 0
    input_type: str = ""


@dataclass
class CreationParam:
    """Parameter specification for key generation"""

    name: str
    label: str
    description: str = ""
    param_type: str = ""  # "address", "address[]", "uint64", "string", "bytes"
    required: bool = False
    max_length: int = 0
    input_modes: Optional[List[InputModeInfo]] = None
    min_items: int = 0
    max_items: int = 0
    options: Optional[List[str]] = None
    min: Optional[int] = None
    max: Optional[int] = None
    example: str = ""
    placeholder: str = ""
    default: str = ""


@dataclass
class KeyTypeInfo:
    """Information about an available key type"""

    key_type: str
    family: str
    display_name: str = ""
    description: str = ""
    authorization_kind: str = ""
    mnemonic_word_count: int = 0
    mnemonic_import: bool = False
    mnemonic_scheme: str = ""
    signing_flow: str = ""  # Signing choreography label (e.g. "cosigned2"); empty = plain /sign
    # The cosigner key types an account of this type can take: one for a fixed
    # bounded type, every supported one for a per-key-contract type. Each account
    # names its own on /keys (KeyInfo.cosigner_component_key_type).
    cosigner_component_key_types: List[str] = field(default_factory=list)
    per_key_contract: bool = False  # Each account selects its own contract; route by /keys
    # The boundary file grammar a per-key type's requests take ("aplane.boundary.v1"),
    # or "" for one that takes none, such as a plain host.
    boundary_schema: str = ""
    host: Optional[HostInfo] = None
    # The type's declaration of whether an aplane key of this type may be the
    # signing authority an account is rekeyed to, its own account included.
    # False when the signer does not report it.
    valid_rekey_target: bool = False
    creation_params: Optional[List[CreationParam]] = None
    runtime_args: Optional[List[RuntimeArg]] = None


def _declared_fields(cls: Any, data: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only the fields the dataclass declares, so a field added by a newer
    signer does not make decoding fail."""
    names = {f.name for f in fields(cls)}
    return {key: value for key, value in data.items() if key in names}


@dataclass
class RotatingStageLookupStatus:
    """The chain lookup a recovery search began with: the stage the
    account's last confirmed rekey read, through the signer's Indexer, and
    whether the address derived for it was the authorizer. It records what
    the search tried first, never a stage the signer accepted on the
    Indexer's word. Wire shape only."""

    # "candidate", "unavailable", "no_outgoing_rekey", "not_current",
    # "not_a_stage_program" or "wrong_network".
    outcome: str = ""
    # The candidate, when outcome is "candidate".
    stage: Optional[int] = None
    # "matched", "missed" or "already_cached" when outcome is "candidate",
    # and empty when the probe was cut short.
    probe: str = ""
    # The spend that was read, when one was.
    tx_id: str = ""
    round: int = 0


@dataclass
class RotatingRecoveryStatus:
    """A rotating account's stage recovery: the active grant, why the last
    one stopped, and the per-unlock automatic allowance. Wire shape only;
    recovery is an operator action."""

    active: bool = False
    kind: str = ""
    grant_id: int = 0
    stages_charged: int = 0
    max_stages: int = 0
    active_seconds: int = 0
    hint: Optional[int] = None
    found_stage: Optional[int] = None
    stopped: str = ""
    stopped_kind: str = ""
    stopped_grant_id: int = 0
    stopped_stage: Optional[int] = None
    allowance_spent: int = 0
    allowance_max: int = 0
    suppressed_authorizer: str = ""
    # The chain lookup the search began with, if one ran: the active grant's
    # while active, else the last stopped grant's.
    lookup: Optional[RotatingStageLookupStatus] = None

    def __post_init__(self) -> None:
        if isinstance(self.lookup, dict):
            self.lookup = RotatingStageLookupStatus(
                **_declared_fields(RotatingStageLookupStatus, self.lookup)
            )


@dataclass
class RotatingAccountStatus:
    """One rotating account's view from the signer's last background pass
    (/status ``rotating[]``). Classification is "stage", "held_key",
    "unknown" or "unobserved"."""

    account: str
    classification: str = ""
    authorizer: str = ""
    round: int = 0
    stage: Optional[int] = None
    cached_entries: int = 0
    # Empty when the signer did not report readiness.
    preparation: str = ""
    recovery: Optional[RotatingRecoveryStatus] = None

    def __post_init__(self) -> None:
        if isinstance(self.recovery, dict):
            self.recovery = RotatingRecoveryStatus(
                **_declared_fields(RotatingRecoveryStatus, self.recovery)
            )


@dataclass
class RotatingRecoverRequest:
    """Request payload for POST /admin/rotating/recover: start ("start",
    with an optional stage hint, window, stage budget and timeout) or cancel
    ("cancel") a bounded search for a rotating account's live stage. Wire
    shape only."""

    account: str
    action: str
    stage: Optional[int] = None
    window: int = 0
    max_stages: int = 0
    timeout_seconds: int = 0


@dataclass
class RotatingRecoverResponse:
    """Response payload for POST /admin/rotating/recover."""

    account: str
    action: str
    recovery: RotatingRecoveryStatus
    grant_id: int = 0

    def __post_init__(self) -> None:
        if isinstance(self.recovery, dict):
            self.recovery = RotatingRecoveryStatus(
                **_declared_fields(RotatingRecoveryStatus, self.recovery)
            )


@dataclass
class StatusResponse:
    """Authenticated signer status from /status"""

    state: str
    signer_locked: bool
    key_count: int
    keyset_revision: int
    build_version: str = ""
    approval_wait_seconds: int = 0
    node_role: str = ""
    # The caller's role, the role its SSH key is enrolled in: "client" or
    # "agent".
    role: str = ""
    # How a change an enrolled agent files takes effect on this node:
    # "review" (the operator approves each) or "direct". Empty when the
    # signer does not report it.
    agent_changes: str = ""
    warnings: List[str] = field(default_factory=list)
    # Informational lines that need no action, such as a rotating account's
    # release still in flight.
    notes: List[str] = field(default_factory=list)
    # Each rotating account's view from the signer's last background pass.
    rotating: List[RotatingAccountStatus] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.rotating = [
            (
                RotatingAccountStatus(**_declared_fields(RotatingAccountStatus, entry))
                if isinstance(entry, dict)
                else entry
            )
            for entry in self.rotating
        ]


@dataclass
class CancelSignResponse:
    """Response from /sign/cancel"""

    state: str = ""


@dataclass
class GroupSignResponse:
    """Response from /sign"""

    signed: List[str]
    mutations: Optional[Dict[str, Any]] = None


@dataclass
class SimulationResult:
    """Result of ordinary signing followed by client-side algod simulation.

    ``failed`` is set unless the node returned exactly one group result,
    an object, that reports no failure (no failure-message and no
    failed-at) and holds one transaction result per transaction simulated:
    any other answer checked less than the group. ``failure_message`` says
    why: the node's failure-message, or what was wrong with its answer. It is
    empty when the group passed.

    ``transactions`` holds the simulated transactions unsigned, hex msgpack
    with the TX prefix. ``signed_group`` holds the signed group that was
    simulated, each entry the raw msgpack bytes of one signed transaction;
    it is empty for an unsigned simulation.
    """

    tx_ids: List[str]
    transactions: List[str]
    signed_group: List[bytes]
    response: Dict[str, Any]
    mutations: Optional[Dict[str, Any]] = None
    failed: bool = False
    failure_message: str = ""


COMPONENT_TARGET_KIND_COSIGNER = "cosigner"
COMPONENT_TARGET_KIND_BASE = "base"
# Base component paths: the path the signer classified a target on. Whether a
# path takes a cosigner component comes from host.cosigner.required_on.
COMPONENT_PATH_SPEND = "spend"
COMPONENT_PATH_SPENDING_REKEY = "spending_rekey"
COMPONENT_PATH_LISTED_REKEY = "listed_rekey"
COMPONENT_PATHS = (COMPONENT_PATH_SPEND, COMPONENT_PATH_SPENDING_REKEY, COMPONENT_PATH_LISTED_REKEY)


def component_needs_cosigner_for(component: Dict[str, Any], required_on: Sequence[str]) -> bool:
    """Whether a base component's path takes a cosigner component under required_on."""
    path = component.get("path")
    return isinstance(path, str) and path in required_on


@dataclass
class ComponentRequest:
    """Discriminated frozen-group request for /sign/component."""

    group_bytes_hex: List[str]
    targets: List[Dict[str, Any]]
    request_id: str = ""
    contextual_positions: Optional[List[Dict[str, Any]]] = None
    dummy_positions: Optional[List[Dict[str, int]]] = None
    # Optional approval label, as on /sign: {"position": n, "count": m}.
    batch: Optional[Dict[str, int]] = None


@dataclass
class ComponentResponse:
    """Kind-tagged components returned from /sign/component."""

    request_id: str
    components: List[Dict[str, Any]]


@dataclass
class AssemblyTarget:
    """One target for /sign/assemble."""

    target_index: int
    auth_address: str
    # Required on every bounded-cosigner target except a listed rekey, which
    # takes none.
    cosigner_signature: str = ""
    base_signatures: Optional[List[str]] = None
    runtime_args: Optional[Dict[str, str]] = None
    assembly_receipt: str = ""
    base_source_request_id: str = ""
    cosigner_source_request_id: str = ""


@dataclass
class AssemblyRequest:
    """Shared request payload for /sign/assemble."""

    group_bytes_hex: List[str]
    request_id: str = ""
    targets: Optional[List[AssemblyTarget]] = None
    passthrough: Optional[List["CosignedPassthroughItem"]] = None


@dataclass
class AssemblyResponse:
    """Shared response payload from /sign/assemble."""

    request_id: str
    signed_group: List[str]


@dataclass
class RotatingPrepareRequest:
    """Request payload for /sign/rotating/prepare: one unsigned, ungrouped,
    TX-prefixed transaction from a rotating account. prepare_rotating sends
    it."""

    account: str
    txn_bytes_hex: str
    request_id: str = ""


@dataclass
class RotatingPrepareResponse:
    """The exact unsigned group the signer will sign. ``mutations`` is the
    wire mutation report (snake_case keys), when present."""

    account: str
    stage: int
    target: int
    rekey_to: str
    transactions: List[str]
    mutations: Optional[Dict[str, Any]] = None


@dataclass
class RotatingSignRequest:
    """Request payload for /sign/rotating/sign.

    ``app_call_info`` is optional app-call metadata for the approval prompt,
    as on /sign. The signer checks it against the spend's bytes when
    rendering the prompt and does not sign it. ``batch`` is an optional
    approval label, as on /sign: ``{"position": n, "count": m}``.
    """

    account: str
    transactions: List[str]
    request_id: str = ""
    app_call_info: Optional[Dict[str, str]] = None
    batch: Optional[Dict[str, int]] = None


@dataclass
class RotatingSignResponse:
    """Response payload from /sign/rotating/sign."""

    signed: List[str]
    stage: int
    target: int
    txid: str
    group_id: str


@dataclass
class CosignedPassthroughAuthorization:
    """Authorization shape used to budget a cosigned passthrough slot."""

    logic_sig_resources: Optional[LogicSigResourceUsage] = None
    pq_scheme: str = ""


@dataclass
class CosignedPassthroughItem:
    """Already-signed group position for /sign/assemble."""

    target_index: int
    signed_txn_hex: str
    authorization: Optional[CosignedPassthroughAuthorization] = None


@dataclass
class CosignedSignResult:
    """Result from sign_prepared_cosigned_group. ``signed_group`` is the
    assembled group, each entry the raw msgpack bytes of one signed
    transaction, in group order. The wire answers it holds
    (``primary_sign_response``, ``bounded_assembly_response``) are hex, as
    the signer sent them."""

    signed_group: List[bytes]
    cosigner_component_responses: List[ComponentResponse]
    primary_sign_response: Optional[GroupSignResponse] = None
    bounded_component_response: Optional[ComponentResponse] = None
    bounded_assembly_response: Optional[AssemblyResponse] = None
    # The plan's mutation report, checked against the prepared group: what
    # the signer added to it (fees, group ID, dummies). None when it changed
    # nothing.
    plan_mutations: Optional[Dict[str, Any]] = None


@dataclass
class CosignedSimulationResult:
    """Complete cosigned signing result and client-side simulation result."""

    signing: CosignedSignResult
    simulation: SimulationResult


@dataclass
class RotatingSendDetails:
    """The rotation a rotating account's send performed."""

    # stage signed the spend and target, stage + 1, now controls the account.
    stage: int
    target: int
    # target's address, as the signer reported it.
    rekey_to: str
    # How many times the spend was prepared.
    attempts: int
    # The transaction that was prepared: the one supplied, with its validity
    # rounds rebuilt if the send was allowed to.
    transaction: transaction.Transaction
    # The sign request that released the signature.
    request_id: str


@dataclass
class SendResult:
    """A group that was signed and submitted. Every value is computed from the
    signed bytes, after they were checked against the request."""

    # The signing flow the group took: "" for the ordinary /sign flow,
    # SIGNING_FLOW_COSIGNED2 or SIGNING_FLOW_ROTATING1.
    flow: str = ""
    # The exact group submitted, in order, each entry the raw msgpack bytes
    # of one signed transaction. The first original_count entries are the
    # caller's transactions, in the order given; the rest are resource
    # dummies the signer appended.
    signed_group: List[bytes] = field(default_factory=list)
    original_count: int = 0
    # The IDs of the signed transactions, in signed_group order. A signer may
    # raise a fee or assign a group, so these can differ from the IDs of the
    # transactions the caller prepared.
    tx_ids: List[str] = field(default_factory=list)
    # The group's ID in base64, or "" for a lone transaction.
    group_id: str = ""
    # The fees the signed transactions pay, in microAlgos.
    fees: List[int] = field(default_factory=list)
    # The signer's report of what it changed (snake_case wire keys), checked
    # against the signed bytes. None when it changed nothing.
    mutations: Optional[Dict[str, Any]] = None
    # How far the group got: SEND_OUTCOME_SUBMITTED or SEND_OUTCOME_CONFIRMED.
    # confirmed_round is zero unless outcome is SEND_OUTCOME_CONFIRMED.
    outcome: str = ""
    confirmed_round: int = 0
    # What algosdk's wait_for_confirmation returned, unchanged: the pending
    # transaction response of the FIRST transaction of the signed group, the
    # one the wait followed. Its inner transactions, logs and created IDs are
    # read from it as in any algosdk program. None unless outcome is
    # SEND_OUTCOME_CONFIRMED.
    confirmation: Optional[Dict[str, Any]] = None
    # The component responses of a cosigned send.
    cosigned: Optional[CosignedSignResult] = None
    # The rotation a rotating account's send performed.
    rotating: Optional[RotatingSendDetails] = None
    # The earliest last valid round of signed_group, set where the group is
    # decoded and checked, for a SubmissionError.
    _last_valid: int = field(default=0, init=False, repr=False, compare=False)


@dataclass
class RotatingSignResult:
    """A signed rotating group, checked against the prepared one. Submit it
    promptly: the stage's one-time keys are revealed until this transaction
    or a later rotation confirms."""

    # The signed group, in prepared order, each entry the raw msgpack bytes
    # of one signed transaction.
    signed_group: List[bytes]
    stage: int
    target: int
    # Computed from the prepared bytes; the signer's own report of them was
    # checked against these.
    txid: str
    group_id: str
    request_id: str = ""
    # The earliest last valid round of the prepared group, from its check,
    # for a SignOutcomeUnknownError after signing.
    _last_valid: int = field(default=0, init=False, repr=False, compare=False)


@dataclass
class PreparedCheck:
    """SDK-side preflight information collected during intent preparation."""

    name: str
    status: str = ""
    message: str = ""
    data: Optional[Dict[str, Any]] = None


@dataclass
class PreparedTransaction:
    """One prepared transaction slot before apsigner planning/signing.

    ``signed_transaction`` makes the slot a passthrough: the raw msgpack
    bytes of one signed transaction, included in the group as they are.
    """

    transaction: Optional[transaction.Transaction] = None
    auth_address: Optional[str] = None
    lsig_args: Optional[Dict[str, bytes]] = None
    lsig_resources: Optional[LogicSigResourceUsage] = None
    pq_scheme: str = ""
    app_call_info: Optional[Dict[str, str]] = None
    signed_transaction: bytes = b""
    checks: Optional[List[PreparedCheck]] = None

    def __post_init__(self) -> None:
        # A buffer the caller can change is copied to bytes, so the slot keeps
        # what it was given.
        if isinstance(self.signed_transaction, (bytearray, memoryview)):
            self.signed_transaction = bytes(self.signed_transaction)

    def to_sign_request(self) -> Dict[str, Any]:
        """Convert this prepared slot to a signer SignRequest entry."""
        if self.signed_transaction:
            if self.pq_scheme:
                raise ValueError("pq_scheme is allowed only for foreign transactions")
            signed_hex = _caller_signed_bytes(self.signed_transaction, "signed_transaction").hex()
            request = {"signed_txn_hex": signed_hex}
            if self.lsig_resources is not None:
                request["lsig_resources"] = _wire_lsig_resources(self.lsig_resources)
            return request

        if self.transaction is None:
            raise ValueError("transaction is required")

        txn_bytes_hex = encode_transaction(self.transaction)
        if not self.auth_address:
            request: Dict[str, Any] = {"txn_bytes_hex": txn_bytes_hex}
            if self.lsig_resources is not None:
                request["lsig_resources"] = _wire_lsig_resources(self.lsig_resources)
            if self.pq_scheme:
                if self.lsig_resources is not None:
                    raise ValueError(
                        "foreign transaction cannot specify both pq_scheme and lsig_resources"
                    )
                if self.pq_scheme != PQ_SCHEME_FALCON1024:
                    raise ValueError(f"unsupported pq_scheme {self.pq_scheme!r}")
                request["pq_scheme"] = self.pq_scheme
            return request

        if self.pq_scheme:
            raise ValueError("pq_scheme is allowed only for foreign transactions")
        if self.lsig_resources is not None:
            raise ValueError(
                "lsig_resources is allowed only for foreign or passthrough transactions"
            )

        request = {
            "txn_bytes_hex": txn_bytes_hex,
            "auth_address": self.auth_address,
        }
        # Checked whatever it is: a falsy value of the wrong type is refused
        # too. No arguments are sent as no field.
        encoded_args = _encode_lsig_args_or_none(self.lsig_args)
        if encoded_args:
            request["lsig_args"] = encoded_args
        if self.app_call_info:
            request["app_call_info"] = self.app_call_info
        return request


@dataclass
class PreparedGroup:
    """Ordered group of prepared transaction slots."""

    transactions: List[PreparedTransaction]
    checks: Optional[List[PreparedCheck]] = None

    def to_sign_requests(self) -> List[Dict[str, Any]]:
        """Convert this group to signer SignRequest entries."""
        if not self.transactions:
            raise ValueError("prepared group is empty")
        requests = []
        for index, item in enumerate(self.transactions):
            try:
                requests.append(item.to_sign_request())
            except Exception as e:
                raise ValueError(f"prepared transaction {index}: {e}") from e
        return requests


@dataclass
class ResolvedAuthAddress:
    """Effective signer information for one account.

    ``auth_address`` is the account whose key signs: the address itself, the
    address it is rekeyed to, or, for a rotating account, the account itself
    at every stage. ``chain_auth_address`` is the auth address the chain
    reports, empty when the account signs for itself. For a rotating account
    that has rotated it is the current stage's address, which the signer does
    not list as a key; ``auth_address`` stays the account.
    """

    address: str
    auth_address: str
    is_rekeyed: bool
    key_info: KeyInfo
    chain_auth_address: str = ""


@dataclass
class ErrorResponse:
    """Standard signer HTTP error body for non-2xx responses.

    ``code`` carries a stable machine-readable classification (see the
    ERR_CODE_* constants); branch on ``code``, never on ``error`` message
    text. Every apsigner error response sets it.
    """

    error: str
    code: str = ""


@dataclass
class GenerateResult:
    """Result of key generation"""

    address: str
    key_type: str
    public_key_hex: str = ""
    is_witness_key: bool = False
    parameters: Optional[Dict[str, str]] = None
    # The signer's advice about the account it created, such as a deprecated
    # key type or spends with no bounds or cosigner. The account exists
    # either way.
    warnings: List[str] = field(default_factory=list)


@dataclass
class GeneratePreparation:
    """Result of preparing a key generation: the account a generation with
    the same arguments would create, resolved and checked as the generation
    is, with nothing created. It has no address, which depends on a spending
    key that does not exist yet, and it grants nothing: the generation
    repeats every check."""

    key_type: str
    # The normalized creation parameters, with a cosigner named by its Witness
    # Key ID resolved to the reference's public key.
    parameters: Optional[Dict[str, str]] = None
    # The account's host contract, None for a key type without one. Its
    # cosigner's component_key_id is the Witness Key ID; fields set only from
    # the final program, such as the cosigner's public_key_hex, are empty.
    host: Optional[HostInfo] = None
    # The signer's advice about the account, as GenerateResult carries it.
    warnings: List[str] = field(default_factory=list)


@dataclass
class CosignerReference:
    """A cosigner reference the operator imported: a name for a cosigner's
    witness key. A generation names a cosigner by its component_key_id, the
    Witness Key ID, in the "cosigner" parameter; an agent's generation must."""

    name: str
    component_key_type: str
    # The Witness Key ID, as HostCosignerInfo carries it for an account that
    # embeds the key.
    component_key_id: str


@dataclass
class PolicyNetwork:
    """One network token the node maps to a chain."""

    network: str
    # The chain's genesis hash, base64.
    genesis_hash: str


@dataclass
class PolicyAsset:
    """One entry of the node's ASA set."""

    genesis_hash: str
    asset_id: int
    name: str
    unit_name: str
    decimals: int
    # "builtin" or "operator".
    origin: str
    # The token that names the asset's chain on this node now, empty when no
    # token does.
    network: str = ""


@dataclass
class PolicyContext:
    """The context the node evaluates policy in (GET /policy/context), and
    the digests a change names as the base it was written against. The three
    digests are read together."""

    node_role: str
    rules_version: int
    networks: List[PolicyNetwork]
    # The node's effective ASA set, built in and added by the operator.
    assets: List[PolicyAsset]
    context_sha256: str
    policy_set_sha256: str
    # The node's policy snapshot, which get_default_policy and get_key_policy
    # take to pin a read.
    snapshot_sha256: str


@dataclass
class PolicyDocument:
    """The aplane.policy.v1 document that governs (GET /policy/default and
    GET /policy/keys/{selector}), exactly as stored."""

    # The key read, or "default" for the node default.
    selector: str
    # "own" when the key has a document of its own, or "default" when the
    # node default governs it.
    source: str
    # The document's exact text, unparsed; sha256 is its digest, hex.
    document: str
    sha256: str
    # The node's policy snapshot the document was read at.
    snapshot_sha256: str


@dataclass
class AssetObservation:
    """What the node's own algod reports for an asset (POST /assets/lookup).
    The node keeps nothing and never takes one back from a caller: adding the
    asset reads it again."""

    network: str
    genesis_hash: str
    asset_id: int
    name: str
    unit_name: str
    decimals: int
    # The asset's total supply in base units, a decimal string: totals reach
    # 2^64-1. int(total) reads it.
    total: str
    default_frozen: bool
    creator: str
    url: str = ""
    manager: str = ""
    reserve: str = ""
    freeze: str = ""
    clawback: str = ""


_NETWORK_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def _parse_networks_allowed(value: Any) -> List[str]:
    """Read networks_allowed, refusing a malformed one.

    A value that cannot be read must not become an empty list, which permits
    every network. Every entry must be text: a bare number, true/false or an
    empty entry is a mistake, not a network name. A name made of digits must
    be quoted.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        raise SignerError(
            f"networks_allowed in config.yaml must be a list of network IDs, "
            f"not {type(value).__name__}"
        )
    for item in value:
        if not isinstance(item, str):
            raise SignerError(
                f"invalid network in networks_allowed: {item!r} is not text "
                "(quote it if it is a network ID)"
            )
        if _NETWORK_ID.fullmatch(item) is None:
            raise SignerError(
                f"invalid network in networks_allowed: {item!r} (use lowercase letters, "
                "digits, '_' or '-', starting with a letter or digit)"
            )
    return list(value)


def load_config(data_dir: str) -> ClientConfig:
    """
    Load client configuration from data_dir/config.yaml.

    Args:
        data_dir: Path to data directory

    Returns:
        ClientConfig with values from file, defaults for missing fields
    """
    import yaml

    config_path = os.path.join(data_dir, "config.yaml")
    config = ClientConfig()

    if not os.path.exists(config_path):
        return config

    try:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        raise SignerError(f"failed to parse config.yaml: {e}") from e

    if not isinstance(data, dict):
        raise SignerError("config.yaml must be a mapping")
    _require_apshell_config_fields(data)
    network = data.get("network")
    if network is not None:
        # The rule of the networks_allowed entries: text, and a network ID.
        if not isinstance(network, str):
            raise SignerError(
                f"invalid network in config.yaml: {network!r} is not text "
                "(quote it if it is a network ID)"
            )
        if _NETWORK_ID.fullmatch(network) is None:
            raise SignerError(
                f"invalid network in config.yaml: {network!r} (use lowercase letters, "
                "digits, '_' or '-', starting with a letter or digit)"
            )
        config.network = network
    config.networks_allowed = _parse_networks_allowed(data.get("networks_allowed"))
    if isinstance(data.get("theme"), str) and data["theme"]:
        config.theme = data["theme"]
    if config.networks_allowed and config.network not in config.networks_allowed:
        raise SignerError(
            f"network {config.network!r} is not in networks_allowed {config.networks_allowed}"
        )

    return config


# The fields apshell reads from config.yaml. The SDK reads network,
# networks_allowed and theme; signer_status_poll_interval and networks are
# apshell's own settings, which the SDK checks only for apshell's field names,
# never for their values.
_APSHELL_CONFIG_FIELDS = {
    "network",
    "networks_allowed",
    "theme",
    "signer_status_poll_interval",
    "networks",
}


def _require_apshell_config_fields(data: Dict[str, Any]) -> None:
    """Refuse a config.yaml field apshell does not know, at any depth, the
    retired endpoint, ssh and signer_port routing included, as apshell
    refuses it."""

    def known(value: Dict[str, Any], allowed: set[str]) -> None:
        for field_name in value:
            if field_name not in allowed:
                raise SignerError(
                    f'config field "{field_name}" is unknown or no longer supported; '
                    "remove it from the file"
                )

    known(data, _APSHELL_CONFIG_FIELDS)
    networks = data.get("networks")
    if networks is None:
        return
    for network, settings in _require_mapping(networks, "networks in config.yaml").items():
        if settings is None:
            continue
        settings = _require_mapping(settings, f"networks.{network} in config.yaml")
        known(settings, {"algod"})
        algod = settings.get("algod")
        if algod is not None:
            label = f"networks.{network}.algod in config.yaml"
            known(_require_mapping(algod, label), {"server", "token"})


def _require_mapping(value: Any, label: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise SignerError(f"{label} must be a mapping")
    return cast(Dict[str, Any], value)


def _require_known_fields(value: Dict[str, Any], allowed: set[str], label: str) -> None:
    unknown = set(value) - allowed
    if unknown:
        field = sorted(str(item) for item in unknown)[0]
        raise SignerError(f'{label} contains unknown field "{field}"')


def _optional_string(value: Any, field: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SignerError(f"{field} must be a string")
    return value


def _resolve_path(file_path: str, data_dir: str) -> str:
    if not file_path:
        return ""
    expanded = os.path.expanduser(file_path)
    return expanded if os.path.isabs(expanded) else os.path.join(data_dir, expanded)


def _validate_endpoint_alias(alias: str) -> None:
    if not alias or re.fullmatch(r"[A-Za-z0-9._-]+", alias) is None:
        raise SignerError(
            f"alias \"{alias}\" must contain only ASCII letters, digits, '.', '_', or '-'"
        )


def _normalize_client_endpoint(
    data_dir: str, alias: str, raw_value: Any
) -> ClientEndpointConfig:
    raw = _require_mapping(raw_value, f'endpoint "{alias}"')
    _require_known_fields(
        raw,
        {
            "role",
            "url",
            "identity_file",
            "known_hosts_path",
        },
        f'endpoint "{alias}"',
    )
    role = _optional_string(raw.get("role"), "role").strip()
    if role not in ("signer", "cosigner"):
        raise SignerError(
            f'endpoint "{alias}": unsupported role "{role}" ' '(expected "signer" or "cosigner")'
        )
    endpoint_url = _optional_string(raw.get("url"), "url").strip().rstrip("/")
    if not endpoint_url:
        raise SignerError(f'endpoint "{alias}": url is required')

    if endpoint_url == "self":
        raise SignerError(
            f'endpoint "{alias}": url "self" is not supported; configure an explicit '
            "ssh://host[:port] endpoint"
        )

    try:
        parsed = urlparse(endpoint_url)
        parsed_port = parsed.port
    except ValueError as exc:
        raise SignerError(f'endpoint "{alias}": invalid url: {exc}') from exc
    # A node is reached only through its SSH server, which authenticates the
    # client's enrolled key; there is no credential a raw HTTP endpoint could
    # present.
    if parsed.scheme != "ssh":
        raise SignerError(
            f'endpoint "{alias}": unsupported url scheme "{parsed.scheme}"; '
            "a node is reached only through its SSH server (ssh://host[:port])"
        )
    if not parsed.hostname:
        raise SignerError(f'endpoint "{alias}": url host is required')
    if parsed_port is not None and not 1 <= parsed_port <= 65535:
        raise SignerError(f'endpoint "{alias}": invalid url port "{parsed_port}"')

    identity_file = _optional_string(raw.get("identity_file"), "identity_file")
    known_hosts_path = _optional_string(raw.get("known_hosts_path"), "known_hosts_path")
    identity_file = identity_file or ".ssh/id_ed25519"
    known_hosts_path = known_hosts_path or ".ssh/known_hosts"

    return ClientEndpointConfig(
        role=role,
        url=endpoint_url,
        identity_file=_resolve_path(identity_file, data_dir),
        known_hosts_path=_resolve_path(known_hosts_path, data_dir),
    )


def load_client_endpoint_registry(data_dir: str) -> ClientEndpointRegistry:
    """Load and normalize data_dir/endpoints.yaml."""
    registry = ClientEndpointRegistry()
    endpoints_path = os.path.join(data_dir, CLIENT_ENDPOINTS_FILE)
    if not os.path.exists(endpoints_path):
        return registry

    import yaml

    try:
        with open(endpoints_path, "r") as handle:
            raw_value = yaml.safe_load(handle) or {}
    except yaml.YAMLError as exc:
        raise SignerError(f"failed to parse {endpoints_path}: {exc}") from exc
    raw = _require_mapping(raw_value, CLIENT_ENDPOINTS_FILE)
    _require_known_fields(raw, {"schema_version", "endpoints"}, CLIENT_ENDPOINTS_FILE)
    schema_version = raw.get("schema_version", 0)
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != CLIENT_ENDPOINT_SCHEMA_VERSION
    ):
        raise SignerError(
            f"{CLIENT_ENDPOINTS_FILE} schema_version = {schema_version}, "
            f"want {CLIENT_ENDPOINT_SCHEMA_VERSION}"
        )
    registry.schema_version = CLIENT_ENDPOINT_SCHEMA_VERSION
    endpoints_value = raw.get("endpoints")
    if endpoints_value is None:
        endpoints_value = {}
    endpoints_raw = _require_mapping(endpoints_value, f"{CLIENT_ENDPOINTS_FILE} endpoints")
    for raw_alias, endpoint_raw in endpoints_raw.items():
        if not isinstance(raw_alias, str):
            raise SignerError("endpoint aliases must be strings")
        _validate_endpoint_alias(raw_alias)
        registry.endpoints[raw_alias] = _normalize_client_endpoint(
            data_dir, raw_alias, endpoint_raw
        )

    cosigner_count = sum(
        endpoint.role == "cosigner" for endpoint in registry.endpoints.values()
    )
    if cosigner_count > 12:
        raise SignerError(
            f"{CLIENT_ENDPOINTS_FILE} configures {cosigner_count} cosigner endpoints; "
            "maximum is 12; remove or consolidate endpoint profiles"
        )

    signer_aliases = [
        alias for alias, endpoint in registry.endpoints.items() if endpoint.role == "signer"
    ]
    if len(signer_aliases) > 1:
        raise SignerError(f'{CLIENT_ENDPOINTS_FILE} may contain at most one "signer" endpoint')
    return registry


def resolve_client_endpoint(
    registry: ClientEndpointRegistry, alias: Optional[str] = None
) -> tuple[str, ClientEndpointConfig]:
    """Resolve an explicit endpoint alias or, with none, the registry's signer endpoint."""
    selected = alias or next(
        (name for name, endpoint in registry.endpoints.items() if endpoint.role == "signer"), ""
    )
    if not selected:
        raise SignerError(f"{CLIENT_ENDPOINTS_FILE} has no default signer endpoint")
    if selected not in registry.endpoints:
        raise SignerError(f'endpoint alias "{selected}" is not defined')
    return selected, registry.endpoints[selected]


def client_endpoint_ssh_host_port(
    endpoint: ClientEndpointConfig,
) -> tuple[str, int]:
    """Resolve host and SSH port from an ssh:// endpoint."""
    parsed = urlparse(endpoint.url)
    if parsed.scheme != "ssh":
        raise SignerError(f'endpoint "{endpoint.url}" requires ssh://')
    return parsed.hostname or "", parsed.port or DEFAULT_SSH_PORT


# -----------------------------------------------------------------------------
# Transaction Encoding
# -----------------------------------------------------------------------------


def encode_transaction(txn: transaction.Transaction) -> str:
    """Encode transaction for signing: hex(b"TX" + msgpack(txn))."""
    # Encode transaction to msgpack (algosdk returns base64 string)
    msgpack_b64 = encoding.msgpack_encode(txn)
    txn_bytes = b"TX" + base64.b64decode(msgpack_b64)

    return txn_bytes.hex()


def _simulate_signed_group(
    algod_client: Any,
    signed_group: List[bytes],
    mutations: Optional[Dict[str, Any]] = None,
) -> SimulationResult:
    if algod_client is None:
        raise ValueError("algod_client is required")
    signed_transactions = _decode_executable_signed_group(signed_group)
    response = _run_simulation(algod_client, signed_transactions, allow_empty_signatures=False)
    failure = _simulation_failure(response, len(signed_transactions))
    return SimulationResult(
        tx_ids=[signed.get_txid() for signed in signed_transactions],
        transactions=[encode_transaction(signed.transaction) for signed in signed_transactions],
        signed_group=list(signed_group),
        mutations=mutations,
        response=response,
        failed=bool(failure),
        failure_message=failure,
    )


def _signed_group_from_hex(signed_hex: List[str]) -> List[bytes]:
    """A signed group as a signer's wire answer holds it, hex, as raw bytes:
    one entry per signed transaction. The answer has been checked, so every
    entry is hex."""
    return [_strict_hex(entry) for entry in signed_hex]


def _decode_executable_signed_group(signed_group: List[bytes]) -> List[Any]:
    """Decode a signed group that is to be simulated or submitted.

    Every position must be one canonically encoded signed transaction: the
    raw bytes are what gets submitted and the decoded value is what gets
    simulated, so the two must be the same transaction exactly.
    """
    if not signed_group:
        raise SignerError("signed group is empty")
    signed_transactions = []
    for index, signed_bytes in enumerate(signed_group, start=1):
        if not signed_bytes:
            raise SignerError(f"signed group position {index} is empty")
        try:
            signed = _decode_canonical_signed_txn(bytes(signed_bytes))
        except SignerError as e:
            raise SignerError(f"signed group position {index}: {e}") from e
        signed_transactions.append(signed)
    return signed_transactions


class _SimulateRequest(models.SimulateRequest):
    """A simulate request that can ask the node to fix signers.

    py-algorand-sdk's request has no fix-signers field; algod reads it from
    the same msgpack map.
    """

    def __init__(self, *, fix_signers: bool = False, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.fix_signers = fix_signers

    def dictify(self) -> Dict[str, Any]:
        data = super().dictify()
        data["fix-signers"] = self.fix_signers
        return data


def _run_simulation(
    algod_client: Any, group: List[Any], *, allow_empty_signatures: bool
) -> Dict[str, Any]:
    """Send one group to the node's simulate endpoint, with execution traces
    when the node allows them.

    allow_empty_signatures simulates an unsigned group; signed simulation
    leaves it off so the node checks every signature.
    """

    def simulation_request(trace: bool) -> models.SimulateRequest:
        return _SimulateRequest(
            txn_groups=[models.SimulateRequestTransactionGroup(txns=group)],
            allow_empty_signatures=allow_empty_signatures,
            # An unsigned transaction names no signer. fix-signers has the
            # node take each sender's authorizer from the chain, which a
            # rekeyed sender, such as a rotating account after its first
            # spend, needs.
            fix_signers=allow_empty_signatures,
            allow_more_logs=trace,
            exec_trace_config=(
                models.SimulateTraceConfig(enable=True, state_change=True) if trace else None
            ),
        )

    try:
        response = algod_client.simulate_transactions(simulation_request(True))
    except Exception as first:
        timed_out = _timed_out("simulating the group", first)
        if timed_out is not None:
            raise timed_out from first
        try:
            response = algod_client.simulate_transactions(simulation_request(False))
        except Exception as e:
            raise _node_error("simulation API call failed", e) from e

    if not isinstance(response, dict):
        raise SignerError("simulation API returned an invalid response")
    return response


_SIGNED_TRANSACTION_TYPES = (
    transaction.SignedTransaction,
    transaction.LogicSigTransaction,
    transaction.MultisigTransaction,
    # A native post-quantum signature, such as native Falcon.
    transaction.PQSignedTransaction,
)

_UINT64_MAX = (1 << 64) - 1


@dataclass
class _RequestSlot:
    """One decoded /sign or /plan request entry."""

    mode: str
    txn: transaction.Transaction
    signed_bytes: Optional[bytes] = None
    # The address a sign position asked the signer to sign with.
    auth: Optional[str] = None
    # The auth address a passthrough's signed bytes carry, if any.
    signer: Optional[str] = None


def _canonical_address(value: Any) -> Optional[str]:
    """The canonical spelling of an address, or None when value is not one.

    py-algorand-sdk decodes alternate spellings of an address, which set the
    unused bits of the last base32 character, to the same 32 bytes. The Go
    SDK refuses them, and compares addresses only in canonical form, so an
    address is compared here after canonicalising, or refused.
    """
    if not isinstance(value, str) or not encoding.is_valid_address(value):
        return None
    return cast(str, encoding.encode_address(encoding.decode_address(value)))


def _address_key(value: Any) -> Any:
    """What an address is compared as: its canonical spelling, or the value
    itself when it is not an address, which then matches only itself."""
    return _canonical_address(value) or value


def _refuse_alternate_spelling(value: Any, label: str, error: type = ValueError) -> None:
    """Refuse an address spelled other than canonically, as the Go SDK's
    address decoding does. Something that is not an address passes; the
    caller decides what it means."""
    canonical = _canonical_address(value)
    if canonical is not None and canonical != value:
        raise error(f"{label} {value} is not the canonical spelling of {canonical}")


def _require_canonical_address(value: Any, label: str, error: type = ValueError) -> str:
    """Require a canonically spelled address."""
    if _canonical_address(value) is None:
        raise error(f"{label} {value!r} is not a valid address")
    _refuse_alternate_spelling(value, label, error)
    return cast(str, value)


def _sign_slot(txn: transaction.Transaction, auth_address: Any) -> _RequestSlot:
    """The slot of a sign-mode position.

    The auth address must be a real address, spelled canonically: the
    returned authorization is checked against it.
    """
    _require_canonical_address(auth_address, "auth_address")
    return _RequestSlot("sign", txn, auth=auth_address)


def _decode_passthrough_slot(raw: bytes) -> _RequestSlot:
    """Decode a passthrough's signed bytes, strictly."""
    signed = _decode_canonical_signed_txn(raw)
    signer = getattr(signed, "authorizing_address", None) or getattr(signed, "auth_addr", None)
    return _RequestSlot("passthrough", signed.transaction, raw, signer=signer or None)


def _validate_authorization(signed: Any, auth: str) -> None:
    """Require a signed position's one authorization to be the auth address's.

    A response that signs the right transaction with the wrong key, or with no
    key at all, is as unusable as one that signs the wrong transaction.

    - Ed25519 signature: must verify over the transaction under the auth
      address.
    - LogicSig: a plain LogicSig (a program and its args, not one delegated by
      a signature) whose program address is the auth address.
    - Post-quantum proof: native Falcon-1024 with its public key and signature
      present, whose derived account address is the auth address. The Falcon
      signature itself is not verified.
    - Multisig: refused. The signer never returns one for a position it signs.

    The signer field (``sgnr``) must name the auth address when that differs
    from the sender, and must be absent when they are the same. A wrapper with
    no authorization, or with more than one, never reaches here: it does not
    decode as a canonical signed transaction.
    """
    txn = signed.transaction
    if isinstance(signed, transaction.MultisigTransaction):
        raise SignerError(
            "carries a multisig, which the signer does not return for a position it signs"
        )
    named = getattr(signed, "authorizing_address", None) or getattr(signed, "auth_addr", None)
    want = auth if auth != txn.sender else None
    if (named or None) != want:
        if want is None:
            raise SignerError(f"names signer {named}, but the sender signs for itself")
        if not named:
            raise SignerError(f"does not name its signer {auth}, which is not the sender")
        raise SignerError(f"names signer {named}, not the requested auth address {auth}")

    if isinstance(signed, transaction.SignedTransaction):
        signature = base64.b64decode(signed.signature or "")
        if len(signature) != 64:
            raise SignerError(f"signature is {len(signature)} bytes, not 64")
        message = bytes.fromhex(encode_transaction(txn))
        try:
            VerifyKey(encoding.decode_address(auth)).verify(message, signature)
        except BadSignatureError as e:
            # Only the library's own verdict reads as a failed verification.
            # Anything else that goes wrong here is not the signer's doing and
            # is left for the caller to report as what it is.
            raise SignerError(
                f"signature does not verify under the requested auth address {auth}"
            ) from e
    elif isinstance(signed, transaction.LogicSigTransaction):
        lsig = signed.lsig
        if not lsig.logic:
            raise SignerError("LogicSig has no program")
        if lsig.sig or lsig.msig or lsig.lmsig or getattr(lsig, "pqsig", None):
            raise SignerError(
                "LogicSig is delegated by a signature, which the signer does not "
                "return for a position it signs"
            )
        program = lsig.address()
        if program != auth:
            raise SignerError(
                f"LogicSig program address {program} is not the requested auth address {auth}"
            )
    elif isinstance(signed, transaction.PQSignedTransaction):
        proof = signed.pqsig
        if proof.scheme != PQ_SCHEME_FALCON1024.encode():
            raise SignerError(
                f"post-quantum scheme {proof.scheme!r} is not {PQ_SCHEME_FALCON1024!r}"
            )
        if not proof.public_key or not proof.signature:
            raise SignerError("post-quantum authorization is missing its public key or signature")
        try:
            derived = encoding.address_from_pq_sig(proof)
        except (
            algosdk_error.InvalidPQSaltError,
            algosdk_error.PQSchemeLengthError,
            algosdk_error.NoCanonicalSaltError,
        ) as e:
            raise SignerError(f"post-quantum key's address cannot be derived: {e}") from e
        if derived != auth:
            raise SignerError(
                f"post-quantum key's address {derived} is not the requested auth address {auth}"
            )
    else:
        raise SignerError("carries no authorization")


_HEX = re.compile(r"(?:[0-9a-fA-F]{2})*")


def _caller_signed_bytes(value: Any, label: str) -> bytes:
    """A signed transaction a caller supplied, as bytes the SDK owns.

    It must be bytes; a bytearray or memoryview is copied to bytes, so a
    change the caller makes to its buffer afterwards reaches nothing the SDK
    holds. Anything else, such as a base64 or hex string, is refused with a
    ValueError naming ``label``, before anything is sent.
    """
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError(
            f"{label} is a {type(value).__name__}, not bytes: pass the raw msgpack "
            "bytes of one signed transaction"
        )
    return bytes(value)


def signed_group_base64(signed_group: List[bytes]) -> str:
    """The text algosdk's ``send_raw_transaction`` takes for a signed group:
    the base64 of its entries joined in order.

    ``signed_group`` is what the sign calls return and the results and
    errors hold: a list with one entry per transaction, each the raw bytes of
    one signed transaction. A bytearray or memoryview entry is accepted. A
    ``str`` entry, a value that is not a list and an empty list are refused
    with a ValueError naming what is wrong.

    It reads no node and no answer. It does not check that the entries are
    signed transactions: they come from the SDK's verified output, and the
    node checks what it is sent.

    Submit with algosdk, then wait with algosdk::

        txid = algod_client.send_raw_transaction(signed_group_base64(group))
        transaction.wait_for_confirmation(algod_client, txid, 10)
    """
    if not isinstance(signed_group, (list, tuple)):
        raise ValueError(
            "signed_group must be a list of signed transactions, each one's raw bytes"
        )
    if not signed_group:
        raise ValueError("signed_group is empty")
    joined = b"".join(
        _caller_signed_bytes(entry, f"signed group position {index}")
        for index, entry in enumerate(signed_group, start=1)
    )
    return base64.b64encode(joined).decode()


def _strict_hex(value: Any) -> bytes:
    """Decode a hex string that holds hex digits and nothing else.

    bytes.fromhex skips ASCII whitespace, so it would accept strings the Go
    and TypeScript SDKs refuse.
    """
    if not isinstance(value, str) or _HEX.fullmatch(value) is None:
        raise ValueError("not a hex string")
    return bytes.fromhex(value)


def _decode_canonical_txn(raw: bytes) -> transaction.Transaction:
    """Decode TX-prefixed unsigned transaction bytes, requiring the canonical encoding."""
    if len(raw) < 3 or raw[:2] != b"TX":
        raise SignerError("missing TX prefix")
    try:
        decoded = encoding.msgpack_decode(base64.b64encode(raw[2:]).decode())
    except Exception as e:
        raise SignerError(f"invalid msgpack: {e}") from e
    if not isinstance(decoded, transaction.Transaction):
        raise SignerError("did not decode as a transaction")
    if raw.hex() != encode_transaction(decoded):
        raise SignerError("bytes are not canonical")
    return decoded


def _decode_canonical_signed_txn(raw: bytes) -> Any:
    """Decode signed transaction bytes, requiring the canonical encoding.

    Comparing only the inner transaction would let a non-canonical wrapper, or
    fields the decoder drops, through to submission unnoticed.
    """
    if not raw:
        raise SignerError("empty signed transaction")
    try:
        decoded = encoding.msgpack_decode(base64.b64encode(raw).decode())
    except Exception as e:
        raise SignerError(f"invalid msgpack: {e}") from e
    if not isinstance(decoded, _SIGNED_TRANSACTION_TYPES):
        raise SignerError("did not decode as a signed transaction")
    if raw != base64.b64decode(encoding.msgpack_encode(decoded)):
        raise SignerError("bytes are not a canonical signed transaction")
    return decoded


def _group_id_bytes(txn: transaction.Transaction) -> Optional[bytes]:
    value = getattr(txn, "group", None)
    if value is None:
        return None
    try:
        encoded = bytes(value)
    except (TypeError, ValueError) as e:
        raise SignerError("transaction has invalid group ID") from e
    if not encoded or encoded == bytes(32):
        return None
    if len(encoded) != 32:
        raise SignerError("transaction has invalid group ID")
    return encoded


def _decode_request_slots(sign_entries: List[Dict[str, Any]]) -> List[_RequestSlot]:
    """Decode every request entry before it is sent to the signer.

    Malformed request bytes raise SignerError, as the signer's own refusal of
    them would.
    """
    slots = []
    for index, entry in enumerate(sign_entries, start=1):
        mode = _sign_request_mode(entry)
        if mode == "passthrough":
            try:
                raw = _strict_hex(entry["signed_txn_hex"])
            except (TypeError, ValueError) as e:
                raise SignerError(
                    f"transaction {index}: signed_txn_hex is invalid hex: {e}"
                ) from e
            try:
                slots.append(_decode_passthrough_slot(raw))
            except SignerError as e:
                raise SignerError(f"transaction {index}: passthrough transaction: {e}") from e
            continue
        try:
            raw = _strict_hex(entry["txn_bytes_hex"])
        except (TypeError, ValueError) as e:
            raise SignerError(f"transaction {index}: txn_bytes_hex is invalid hex: {e}") from e
        try:
            txn = _decode_canonical_txn(raw)
        except SignerError as e:
            raise SignerError(f"transaction {index}: txn_bytes_hex: {e}") from e
        if mode == "foreign":
            slots.append(_RequestSlot(mode, txn))
            continue
        try:
            slots.append(_sign_slot(txn, entry.get("auth_address")))
        except ValueError as e:
            raise SignerError(f"transaction {index}: {e}") from e
    return slots


def _mutation_int(mutations: Dict[str, Any], name: str) -> int:
    value = mutations.get(name, 0)
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, int):
        raise SignerError(
            f"mutation {name} must be an integer, not {type(value).__name__}"
        )
    return cast(int, value)


def _validate_canonical_group_id(txns: List[transaction.Transaction]) -> Optional[bytes]:
    """Require a multi-transaction group to carry the group ID computed over itself."""
    if len(txns) < 2:
        return None
    cleared = copy.deepcopy(txns)
    for txn in cleared:
        txn.group = None
    try:
        want = transaction.calculate_group_id(cleared)
    except Exception as e:
        raise SignerError(f"compute canonical returned group ID: {e}") from e
    for index, txn in enumerate(txns, start=1):
        if _group_id_bytes(txn) != want:
            raise SignerError(f"returned transaction {index} does not carry the canonical group ID")
    return cast(bytes, want)


def _canonical_dummy_txn(
    first_original: transaction.Transaction,
    group_id: Optional[bytes],
    index: int,
) -> transaction.Transaction:
    """Rebuild the index'th resource dummy the signer's planner appends.

    A zero-fee, zero-amount self-payment from the dummy address with the index
    as its one-byte note, on the first original transaction's validity window
    and genesis, in the group.
    """
    dummy_address = transaction.LogicSigAccount(COSIGNED_DUMMY_PROGRAM).address()
    params = transaction.SuggestedParams(
        fee=0,
        first=first_original.first_valid_round,
        last=first_original.last_valid_round,
        gh=first_original.genesis_hash,
        gen=first_original.genesis_id,
        flat_fee=True,
    )
    dummy = transaction.PaymentTxn(dummy_address, params, dummy_address, 0, note=bytes([index]))
    dummy.fee = 0
    dummy.group = group_id
    return dummy


def _validate_canonical_dummies(
    first_original: transaction.Transaction,
    group_id: Optional[bytes],
    appended: List[transaction.Transaction],
) -> None:
    """Require every appended transaction to be the canonical resource dummy."""
    for index, txn in enumerate(appended):
        want = _canonical_dummy_txn(first_original, group_id, index)
        if encode_transaction(want) != encode_transaction(txn):
            raise SignerError(
                f"appended transaction {index + 1} is not the canonical resource dummy"
            )


def _sign_canonical_dummy(txn: transaction.Transaction) -> bytes:
    """Sign a resource dummy with the dummy LogicSig, its only valid authorization."""
    dummy_account = transaction.LogicSigAccount(COSIGNED_DUMMY_PROGRAM)
    signed = transaction.LogicSigTransaction(txn, dummy_account)
    return base64.b64decode(encoding.msgpack_encode(signed))


def _check_max_fee_increase(value: Any) -> Optional[int]:
    """Validate a max fee increase setting: None, or a non-negative integer.

    Any integral type is accepted (anything with ``__index__``, such as a
    numpy integer). A bool or a float is not.
    """
    if value is None:
        return None
    error = SignerError("max_fee_increase must be a non-negative integer of microAlgos, or None")
    if isinstance(value, bool):
        raise error
    try:
        limit = operator.index(value)
    except TypeError:
        raise error from None
    if limit < 0:
        raise error
    return limit


def _validate_group_mutations(
    slots: List[_RequestSlot],
    returned: List[Optional[transaction.Transaction]],
    mutations: Optional[Dict[str, Any]],
    max_fee_increase: Optional[int],
) -> None:
    """Check a /sign or /plan result against the request.

    The signer may raise the fees it reports on positions it signs, assign a
    canonical group ID, and append reported canonical resource dummies. It may
    not alter any other transaction field.

    ``returned`` holds the transaction observed at each final position. None is
    a foreign position /sign returned empty: nothing was observed, and the
    position is taken as the request's transaction in the final group.

    ``max_fee_increase`` is the caller's ceiling on the total fee the signer may
    add across the request's positions, or None for no ceiling; it has no
    default, so a caller cannot leave the check out by omission. The report's
    own total cannot serve: it is written by the party being checked. An
    appended dummy carries a zero fee of its own, and the signer charges its
    base fee to an original position, so the total over original positions is
    the whole increase, dummies included.
    """
    if len(returned) < len(slots):
        raise SignerError(
            f"signer returned {len(returned)} transaction(s), want at least {len(slots)}"
        )
    if len(returned) > constants.tx_group_limit:
        raise SignerError(
            f"signer returned {len(returned)} transaction(s), more than the maximum "
            f"group size {constants.tx_group_limit}"
        )
    appended = len(returned) - len(slots)
    passthrough_count = sum(1 for slot in slots if slot.mode == "passthrough")
    foreign_count = sum(1 for slot in slots if slot.mode == "foreign")

    if mutations is not None and not isinstance(mutations, dict):
        raise SignerError("mutation report must be a mapping")
    report: Dict[str, Any] = mutations or {}
    # Each field is read as the Go SDK's typed decoding reads it: absent or
    # null is the zero value, and anything of another type is refused.
    group_id_changed = report.get("group_id_changed")
    if group_id_changed is None:
        group_id_changed = False
    if not isinstance(group_id_changed, bool):
        raise SignerError("mutation group_id_changed must be a boolean")
    reason = report.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise SignerError("mutation reason must be a string")
    if mutations is None:
        if appended:
            raise SignerError(
                f"signer appended {appended} transaction(s) without a mutation report"
            )
    else:
        original_count = _mutation_int(report, "original_count")
        final_count = _mutation_int(report, "final_count")
        dummies_added = _mutation_int(report, "dummies_added")
        if original_count != len(slots):
            raise SignerError(
                f"mutation original_count {original_count} does not match "
                f"request count {len(slots)}"
            )
        if final_count != len(returned):
            raise SignerError(
                f"mutation final_count {final_count} does not match "
                f"returned count {len(returned)}"
            )
        if dummies_added != appended:
            raise SignerError(
                f"mutation dummies_added {dummies_added} does not match "
                f"appended count {appended}"
            )
        if _mutation_int(report, "total_fees_delta") < 0:
            raise SignerError("mutation total_fees_delta must not be negative")
        if appended and not group_id_changed:
            raise SignerError("mutation appended dummies without reporting a group ID change")
        if len(returned) == 1 and group_id_changed:
            raise SignerError("mutation reported a group ID change for a single transaction")
    reported_passthrough = _mutation_int(report, "passthrough_count")
    if reported_passthrough != passthrough_count:
        raise SignerError(
            f"mutation passthrough_count {reported_passthrough} does not match the "
            f"{passthrough_count} passthrough transaction(s) requested"
        )
    reported_foreign = _mutation_int(report, "foreign_count")
    if reported_foreign != foreign_count:
        raise SignerError(
            f"mutation foreign_count {reported_foreign} does not match the "
            f"{foreign_count} foreign transaction(s) requested"
        )

    fee_modified = set()
    raw_fee_modified = report.get("fees_modified")
    if raw_fee_modified is None:
        raw_fee_modified = []
    if not isinstance(raw_fee_modified, list):
        raise SignerError("mutation fees_modified must be a list")
    for index in raw_fee_modified:
        if (
            isinstance(index, bool)
            or not isinstance(index, int)
            or index < 0
            or index >= len(slots)
        ):
            raise SignerError(f"mutation fee index {index!r} is outside original positions")
        if index in fee_modified:
            raise SignerError(f"mutation fee index {index} is duplicated")
        if slots[index].mode != "sign":
            raise SignerError(
                f"mutation fee index {index} is a {slots[index].mode} position, "
                "whose fee the signer cannot change"
            )
        fee_modified.add(index)

    # A request that already carries a group ID is immutable to the signer:
    # its planner raises no fee on it, appends no dummy to it and never
    # regroups it, whatever the modes of its positions. A response that reports
    # any of these could not be submitted, because positions the signer did
    # not return stay bound to the original group.
    if any(_group_id_bytes(slot.txn) is not None for slot in slots):
        if group_id_changed:
            raise SignerError(
                "signer reported a group ID change for a request that was already grouped"
            )
        if fee_modified:
            raise SignerError(
                "signer reported a fee change for a request that was already grouped"
            )
        if appended:
            raise SignerError(
                f"signer appended {appended} transaction(s) to a request that was already grouped"
            )

    assigned: Optional[bytes] = None
    if group_id_changed:
        observed = next((txn for txn in returned if txn is not None), None)
        if observed is None:
            raise SignerError(
                "signer reported a group ID change but returned no transaction that carries it"
            )
        assigned = _group_id_bytes(observed)

    final: List[transaction.Transaction] = []
    total_fee_delta = 0
    for index, slot in enumerate(slots):
        want = copy.deepcopy(slot.txn)
        if group_id_changed:
            want.group = assigned
        got = returned[index]
        if got is None:
            final.append(want)
            continue
        if index in fee_modified:
            if got.fee <= want.fee:
                raise SignerError(
                    f"reported fee mutation at original position {index + 1} "
                    "did not increase the fee"
                )
            total_fee_delta += got.fee - want.fee
            if total_fee_delta > _UINT64_MAX:
                raise SignerError("observed fee delta overflows uint64")
            want.fee = got.fee
        if encode_transaction(want) != encode_transaction(got):
            raise SignerError(f"signer changed unreported fields at original position {index + 1}")
        final.append(got)
    reported_delta = _mutation_int(report, "total_fees_delta")
    if reported_delta != total_fee_delta:
        raise SignerError(
            f"mutation total_fees_delta {reported_delta} does not match "
            f"observed delta {total_fee_delta}"
        )
    if max_fee_increase is not None and total_fee_delta > max_fee_increase:
        raise MaxFeeIncreaseError(total_fee_delta, max_fee_increase)
    for index in range(len(slots), len(returned)):
        extra = returned[index]
        if extra is None:
            raise SignerError(f"signer returned no transaction at appended position {index + 1}")
        final.append(extra)

    group_id = _validate_canonical_group_id(final)
    if appended:
        _validate_canonical_dummies(slots[0].txn, group_id, final[len(slots) :])


def _validate_sign_response(
    slots: List[_RequestSlot],
    signed: Any,
    mutations: Optional[Dict[str, Any]],
    max_fee_increase: Optional[int],
) -> None:
    """Check a /sign response against the request before anyone can submit it.

    Sign positions must carry the requested transaction, changed only as the
    mutation report states. Passthrough positions must come back byte for
    byte, foreign positions stay empty, and every appended position must be
    the canonical signed resource dummy.
    """
    if not isinstance(signed, list) or any(not isinstance(item, str) for item in signed):
        raise SignerError("signer returned a malformed signed list")
    if len(signed) < len(slots):
        raise SignerError(
            f"signer returned {len(signed)} signed transaction(s), want at least {len(slots)}"
        )
    returned: List[Optional[transaction.Transaction]] = []
    signed_bytes: List[bytes] = []
    for index, signed_hex in enumerate(signed):
        slot = slots[index] if index < len(slots) else None
        if slot is not None and slot.mode == "foreign":
            if signed_hex:
                raise SignerError(
                    f"signer returned a signed transaction for foreign position {index + 1}"
                )
            returned.append(None)
            signed_bytes.append(b"")
            continue
        if not signed_hex:
            if slot is None:
                raise SignerError(
                    f"signer returned empty dummy transaction at position {index + 1}"
                )
            raise SignerError(f"signer returned no signature for position {index + 1}")
        try:
            raw = _strict_hex(signed_hex)
        except ValueError as e:
            raise SignerError(f"signed transaction {index + 1} is invalid hex: {e}") from e
        signed_bytes.append(raw)
        if slot is not None and slot.mode == "passthrough":
            if raw != slot.signed_bytes:
                raise SignerError(f"signer changed passthrough transaction {index + 1}")
            returned.append(slot.txn)
            continue
        try:
            decoded = _decode_canonical_signed_txn(raw)
        except SignerError as e:
            raise SignerError(f"signed transaction {index + 1}: {e}") from e
        if slot is not None:
            try:
                _validate_authorization(decoded, cast(str, slot.auth))
            except SignerError as e:
                raise SignerError(f"signed transaction {index + 1} {e}") from e
        returned.append(decoded.transaction)
    _validate_group_mutations(slots, returned, mutations, max_fee_increase)
    for index in range(len(slots), len(signed)):
        dummy = cast(transaction.Transaction, returned[index])
        if _sign_canonical_dummy(dummy) != signed_bytes[index]:
            raise SignerError(
                f"appended transaction {index - len(slots) + 1} does not carry the "
                "canonical resource dummy authorization"
            )


def _validate_plan_response(
    slots: List[_RequestSlot],
    transactions: Any,
    mutations: Optional[Dict[str, Any]],
    max_fee_increase: Optional[int],
) -> None:
    """Check a /plan response against the request.

    A plan result is the final group as unsigned transactions, so every
    position is observed, foreign ones included.
    """
    if transactions is None:
        transactions = []
    if not isinstance(transactions, list) or any(
        not isinstance(item, str) for item in transactions
    ):
        raise SignerError("signer returned a malformed planned transaction list")
    if len(transactions) < len(slots):
        raise SignerError(
            f"signer returned {len(transactions)} planned transaction(s), "
            f"want at least {len(slots)}"
        )
    returned: List[Optional[transaction.Transaction]] = []
    for index, txn_hex in enumerate(transactions, start=1):
        try:
            raw = _strict_hex(txn_hex)
        except ValueError as e:
            raise SignerError(f"planned transaction {index} is invalid hex: {e}") from e
        try:
            returned.append(_decode_canonical_txn(raw))
        except SignerError as e:
            raise SignerError(f"planned transaction {index}: {e}") from e
    _validate_group_mutations(slots, returned, mutations, max_fee_increase)


def _new_sign_request_id() -> str:
    return f"sdk-{secrets.token_hex(16)}"


def _validate_sign_request_id(request_id: str, *, required: bool = False) -> None:
    if not request_id:
        if required:
            raise ValueError("request_id is required")
        return
    if len(request_id) > MAX_SIGN_REQUEST_ID_LENGTH:
        raise ValueError("request_id is too long")
    for ch in request_id:
        if ch.isalnum() or ch in "-_.:":
            continue
        raise ValueError(f"request_id contains invalid character {ch!r}")


def _compact_payload(value: Any) -> Any:
    """Convert dataclass payloads to JSON dictionaries and drop None values."""
    if is_dataclass(value):
        value = asdict(value)
    if isinstance(value, dict):
        return {key: _compact_payload(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return [_compact_payload(item) for item in value]
    return value


def _validate_component_group_bytes(items: List[str]) -> None:
    if not items:
        raise ValueError("group_bytes_hex is empty")
    if len(items) > MAX_COMPONENT_GROUP_SIZE:
        raise ValueError(
            f"group_bytes_hex length {len(items)} exceeds max {MAX_COMPONENT_GROUP_SIZE}"
        )
    for index, item in enumerate(items):
        if not item:
            raise ValueError(f"group_bytes_hex {index} is empty")


def _validate_assembly_index(index: int, group_len: int, covered: set) -> None:
    if not isinstance(index, int) or index < 0 or index >= group_len:
        raise ValueError(f"target_index {index} out of range")
    if index in covered:
        raise ValueError(f"duplicate target_index {index}")
    covered.add(index)


def _wire_lsig_resources(resources: LogicSigResourceUsage) -> Dict[str, int]:
    _validate_lsig_resources(resources, "lsig_resources")
    return {
        "program_bytes": resources.program_bytes,
        "argument_bytes": resources.argument_bytes,
        "max_opcode_cost": resources.max_opcode_cost,
    }


def _validate_lsig_resources(resources: LogicSigResourceUsage, label: str) -> None:
    if not (
        type(resources.program_bytes) is int
        and 0 < resources.program_bytes <= 16_000
        and type(resources.argument_bytes) is int
        and resources.argument_bytes >= 0
        and type(resources.max_opcode_cost) is int
        and 0 < resources.max_opcode_cost <= 320_000
    ):
        raise ValueError(f"{label} LogicSig resources are invalid")


def _require_lsig_resources(resources: Any, label: str) -> LogicSigResourceUsage:
    if resources is None:
        raise ValueError(f"{label} LogicSig resources are unavailable")
    if isinstance(resources, LogicSigResourceUsage):
        normalized = LogicSigResourceUsage(**vars(resources))
    elif isinstance(resources, dict):
        expected = {"program_bytes", "argument_bytes", "max_opcode_cost"}
        if set(resources) != expected:
            raise ValueError(f"{label} LogicSig resources are invalid")
        normalized = LogicSigResourceUsage(
            program_bytes=resources["program_bytes"],
            argument_bytes=resources["argument_bytes"],
            max_opcode_cost=resources["max_opcode_cost"],
        )
    else:
        raise ValueError(f"{label} LogicSig resources are invalid")
    _validate_lsig_resources(normalized, label)
    return normalized


def _cosigned_dummy_lsig_resources() -> LogicSigResourceUsage:
    """Return apsigner's canonical dummy LogicSig resource declaration.

    /plan and /sign must see these exact values to keep fee planning
    idempotent across the cosigned assembly choreography.
    """
    return LogicSigResourceUsage(
        program_bytes=len(COSIGNED_DUMMY_PROGRAM),
        argument_bytes=0,
        max_opcode_cost=COSIGNED_DUMMY_OPCODE_COST,
    )


def _normalize_cosigned_passthrough_authorization(
    authorization: Any,
) -> Optional[CosignedPassthroughAuthorization]:
    """Return a fully typed authorization built from a dict or an instance.

    A caller may construct CosignedPassthroughAuthorization directly and still
    set logic_sig_resources to a plain dict. Normalizing both shapes here keeps
    every downstream consumer working on LogicSigResourceUsage, so invalid
    input raises ValueError instead of AttributeError at the point of use.
    """
    if authorization is None:
        return None
    if isinstance(authorization, CosignedPassthroughAuthorization):
        resources = authorization.logic_sig_resources
        pq_scheme = authorization.pq_scheme
    elif isinstance(authorization, dict):
        expected = {"logic_sig_resources", "pq_scheme"}
        if not set(authorization).issubset(expected):
            raise ValueError("cosigned passthrough authorization has unknown fields")
        resources = authorization.get("logic_sig_resources")
        pq_scheme = authorization.get("pq_scheme", "")
    else:
        raise ValueError("cosigned passthrough authorization must be an object")
    return CosignedPassthroughAuthorization(
        logic_sig_resources=(
            _require_lsig_resources(resources, "cosigned passthrough authorization")
            if resources is not None
            else None
        ),
        pq_scheme=pq_scheme,
    )


def _sign_request_mode(entry: Dict[str, Any]) -> str:
    has_passthrough = bool(entry.get("signed_txn_hex"))
    has_txn = bool(entry.get("txn_bytes_hex"))
    has_auth = bool(entry.get("auth_address"))
    if has_passthrough and (has_txn or has_auth):
        raise ValueError(
            "cannot specify both sign fields (auth_address/txn_bytes_hex) "
            "and passthrough field (signed_txn_hex)"
        )
    if has_passthrough:
        return "passthrough"
    if has_txn and has_auth:
        return "sign"
    if has_txn:
        return "foreign"
    if has_auth:
        raise ValueError("txn_bytes_hex is required for sign mode")
    raise ValueError(
        "must specify either sign fields (auth_address + txn_bytes_hex), "
        "foreign fields (txn_bytes_hex), or passthrough field (signed_txn_hex)"
    )


def _validate_sign_entries(sign_entries: List[Dict[str, Any]]) -> None:
    if not sign_entries:
        raise ValueError("sign_entries must not be empty")
    sign_count = 0
    passthrough_count = 0
    foreign_count = 0
    for index, entry in enumerate(sign_entries):
        try:
            if not isinstance(entry, dict):
                raise ValueError("sign entry must be a mapping")
            mode = _sign_request_mode(entry)
            pq_scheme = entry.get("pq_scheme")
            resources = entry.get("lsig_resources")
            if pq_scheme and mode != "foreign":
                raise ValueError("pq_scheme is allowed only for foreign transactions")
            if pq_scheme and pq_scheme != PQ_SCHEME_FALCON1024:
                raise ValueError(f"unsupported pq_scheme {pq_scheme!r}")
            if resources is not None and mode not in ("foreign", "passthrough"):
                raise ValueError(
                    "lsig_resources is allowed only for foreign or passthrough transactions"
                )
            if pq_scheme and resources is not None:
                raise ValueError(
                    "foreign transaction cannot specify both pq_scheme and lsig_resources"
                )
            if resources is not None:
                _require_lsig_resources(resources, "lsig_resources")
            if mode == "sign":
                sign_count += 1
            elif mode == "passthrough":
                passthrough_count += 1
            else:
                foreign_count += 1
        except ValueError as e:
            raise ValueError(f"transaction {index + 1}: {e}") from e
    if passthrough_count and foreign_count:
        raise ValueError("cannot mix passthrough and foreign transactions in one request")
    if sign_count == 0 and foreign_count:
        raise ValueError(
            "no signable transactions: all entries are foreign. Build and submit "
            "this group locally instead of using apsigner"
        )


def _parse_lsig_resource_usage(data: Any) -> Optional[LogicSigResourceUsage]:
    if not isinstance(data, dict):
        return None

    def number(name: str) -> int:
        # A missing field keeps its default. Anything that is not a
        # non-negative integer is a malformed payload, not a number to convert.
        return _require_uint(
            data.get(name, 0),
            f"signer-reported LogicSig resources {name}",
            error=SignerError,
        )

    return LogicSigResourceUsage(
        program_bytes=number("program_bytes"),
        argument_bytes=number("argument_bytes"),
        max_opcode_cost=number("max_opcode_cost"),
    )


def _parse_lsig_resource_profile(data: Any) -> Optional[LogicSigResourceProfile]:
    if not isinstance(data, dict):
        return None
    return LogicSigResourceProfile(
        default=_parse_lsig_resource_usage(data.get("default")),
        spend=_parse_lsig_resource_usage(data.get("spend")),
        spending_rekey=_parse_lsig_resource_usage(data.get("spending_rekey")),
        listed_rekey=_parse_lsig_resource_usage(data.get("listed_rekey")),
    )


def _selected_prepared_resources(
    key: Optional[KeyInfo], txn: Optional[transaction.Transaction]
) -> Optional[LogicSigResourceUsage]:
    if not key or not key.logic_sig_resources:
        return None
    profile = key.logic_sig_resources
    selected = profile.spend or profile.default
    if key.host and txn is not None and txn.rekey_to is not None:
        bounded = key.host
        if bounded.rekey_list is not None and bounded.rekey == "refused":
            # Only these addresses: the signer checks the target and adds the proof.
            selected = profile.listed_rekey
        elif bounded.rekey == "spending_key":
            # With a list too (plus cosigned) the signer moves a listed target to
            # the listed path, and its base component says so.
            selected = profile.spending_rekey
        elif bounded.rekey == "refused":
            raise ValueError("the account refuses rekeys")
        else:
            raise ValueError("rekey authorization metadata is unavailable")
    return LogicSigResourceUsage(**vars(selected)) if selected else None


def _prepared_sign_request(item: "PreparedTransaction", index: int) -> Dict[str, Any]:
    """A prepared slot's SignRequest entry, with its index on any error."""
    try:
        return item.to_sign_request()
    except ValueError as e:
        raise ValueError(f"prepared transaction {index}: {e}") from e


def _parse_runtime_arg(item: Dict[str, Any]) -> RuntimeArg:
    # An answer read by its shape holds every field, so an argument whose
    # type was left out reads it as "": that is bytes, the default.
    return RuntimeArg(
        name=item.get("name", ""),
        arg_type=item.get("type") or "bytes",
        description=item.get("description", ""),
        label=item.get("label", ""),
        required=item.get("required", False),
        byte_length=item.get("byte_length", 0),
        max_size=item.get("max_size", 0),
    )


def _parse_runtime_args(items: Any) -> Optional[List[RuntimeArg]]:
    """Runtime or signing arguments as an answer read by its shape lists
    them; None when it lists none."""
    if not items:
        return None
    return [_parse_runtime_arg(item) for item in items]


def _generate_request_body(
    key_type: str, parameters: Optional[Dict[str, str]], label: Optional[str]
) -> Dict[str, Any]:
    """The body of /admin/generate and of /admin/generate/prepare, which take
    the same one."""
    body: Dict[str, Any] = {"key_type": key_type}
    if parameters:
        body["parameters"] = parameters
    if label:
        body["label"] = label
    return body


def _parse_host(data: Any) -> Optional[HostInfo]:
    if not isinstance(data, dict):
        return None
    # A plain host has no bounds; signing checks that the contract agrees
    # (_bounded_fee_ceiling).
    bounds = data.get("bounds")
    if bounds is not None and not isinstance(bounds, dict):
        raise SignerError("invalid host: bounds must be an object")
    parsed_bounds: Optional[HostBoundsInfo] = None
    if bounds is not None:
        max_fee = bounds.get("max_fee")
        if max_fee is None:
            max_fee = 0
        if isinstance(max_fee, bool) or not isinstance(max_fee, int) or max_fee < 0:
            raise SignerError("invalid host: bounds.max_fee must be a non-negative integer")
        parsed_bounds = HostBoundsInfo(
            spend_effects=list(bounds.get("spend_effects") or []),
            max_fee=max_fee,
            layer3_policy=bounds.get("layer3_policy") or "",
        )
    layout = data.get("base_signature_arg_layout") or {}
    runtime_args = data.get("runtime_args") or []
    derived_args = data.get("derived_args") or []
    argument_layout = data.get("argument_layout") or []
    cosigner = data.get("cosigner")
    rekey_list = data.get("rekey_list")
    return HostInfo(
        contract=data.get("contract", ""),
        base_signature_arg_layout=HostSignatureArgLayout(
            count=layout.get("count", 0), max_sizes=list(layout.get("max_sizes") or [])
        ),
        rekey=data.get("rekey", ""),
        runtime_args=[_parse_runtime_arg(item) for item in runtime_args],
        derived_args=[
            HostDerivedArgInfo(
                name=item.get("name", ""),
                kind=item.get("kind", ""),
                parameter=item.get("parameter", ""),
                max_size=item.get("max_size", 0),
            )
            for item in derived_args
        ],
        argument_layout=[
            HostArgumentSlotInfo(
                index=item.get("index", 0),
                name=item.get("name", ""),
                source=item.get("source", ""),
                max_size=item.get("max_size", 0),
                paths=HostArgumentPathMask(
                    spend=(item.get("paths") or {}).get("spend", ""),
                    spending_rekey=(item.get("paths") or {}).get("spending_rekey", ""),
                    listed_rekey=(item.get("paths") or {}).get("listed_rekey", ""),
                ),
            )
            for item in argument_layout
        ],
        bounds=parsed_bounds,
        cosigner=(
            HostCosignerInfo(
                contract=cosigner.get("contract", ""),
                component_key_type=cosigner.get("component_key_type", ""),
                public_key_hex=cosigner.get("public_key_hex", ""),
                component_key_id=cosigner.get("component_key_id", ""),
                signature_max_size=cosigner.get("signature_max_size", 0),
                required_on=list(cosigner.get("required_on") or []),
            )
            if isinstance(cosigner, dict)
            else None
        ),
        rekey_list=(
            HostRekeyListInfo(
                contract=rekey_list.get("contract", ""),
                depth=rekey_list.get("depth", 0),
                root_hex=rekey_list.get("root", ""),
            )
            if isinstance(rekey_list, dict)
            else None
        ),
    )


def _validate_assembly_request(data: Dict[str, Any]) -> None:
    _validate_sign_request_id(str(data.get("request_id", "")))
    group_bytes_hex = data.get("group_bytes_hex") or []
    targets = data.get("targets") or []
    passthrough = data.get("passthrough") or []
    _validate_component_group_bytes(group_bytes_hex)
    if not targets and not passthrough:
        raise ValueError("targets or passthrough is required")

    covered = set()
    for i, target in enumerate(targets, start=1):
        _validate_assembly_index(target.get("target_index"), len(group_bytes_hex), covered)
        if not target.get("auth_address"):
            raise ValueError(f"target {i}: auth_address is required")
        if not target.get("cosigner_signature") and target.get("cosigner_source_request_id"):
            raise ValueError(f"target {i}: cosigner_source_request_id needs a cosigner_signature")
        if not target.get("base_signatures") or not target.get("assembly_receipt"):
            raise ValueError(f"target {i}: base_signatures and assembly_receipt are required")
        _validate_sign_request_id(str(target.get("base_source_request_id", "")))
        _validate_sign_request_id(str(target.get("cosigner_source_request_id", "")))

    for i, item in enumerate(passthrough, start=1):
        _validate_assembly_index(item.get("target_index"), len(group_bytes_hex), covered)
        if not item.get("signed_txn_hex"):
            raise ValueError(f"passthrough {i}: signed_txn_hex is required")

    for index in range(len(group_bytes_hex)):
        if index not in covered:
            raise ValueError(f"group position {index} is not covered by targets or passthrough")


def _validate_assembly_response(data: Dict[str, Any]) -> None:
    request_id = data.get("request_id", "")
    if not request_id:
        raise ValueError("request_id is required")
    _validate_sign_request_id(str(request_id))
    signed_group = data.get("signed_group") or []
    if not signed_group:
        raise ValueError("signed_group is empty")
    for index, signed in enumerate(signed_group):
        if not signed:
            raise ValueError(f"signed_group {index} is empty")


def _validate_bounded_component_request(data: Dict[str, Any]) -> None:
    _validate_sign_request_id(str(data.get("request_id", "")))
    group = data.get("group_bytes_hex") or []
    targets = data.get("targets") or []
    context = data.get("contextual_positions") or []
    dummies = data.get("dummy_positions") or []
    _validate_component_group_bytes(group)
    if not targets or len(dummies) > len(group):
        raise ValueError("targets are required and dummy_positions cannot exceed group length")
    original_count = len(group) - len(dummies)
    covered = set()
    for index, target in enumerate(targets, start=1):
        target_index = target.get("target_index")
        if (not isinstance(target_index, int) or target_index < 0
                or target_index >= original_count or target_index in covered):
            raise ValueError(f"target {index} has invalid, duplicate, or overlapping target_index")
        covered.add(target_index)
        if not target.get("auth_address"):
            raise ValueError(f"target {index}: auth_address is required")
    for index, position in enumerate(context, start=1):
        target_index = position.get("target_index")
        if (not isinstance(target_index, int) or target_index < 0
                or target_index >= original_count or target_index in covered):
            raise ValueError(f"contextual position {index} has invalid, duplicate, or overlapping target_index")
        covered.add(target_index)
        resources = position.get("lsig_resources")
        pq_scheme = position.get("pq_scheme", "")
        # With auth_address the position is the signer's own, which the signer
        # sizes from its records: it takes no hint.
        if position.get("auth_address") and (resources is not None or pq_scheme):
            raise ValueError(
                f"contextual position {index}: lsig_resources and pq_scheme "
                "are allowed only without auth_address"
            )
        if not position.get("auth_address") and position.get("lsig_args"):
            raise ValueError(f"contextual position {index}: lsig_args requires auth_address")
        if resources is not None and pq_scheme:
            raise ValueError(
                f"contextual position {index} cannot specify both lsig_resources and pq_scheme"
            )
        if resources is not None:
            _require_lsig_resources(resources, f"contextual position {index}")
        if pq_scheme and pq_scheme != PQ_SCHEME_FALCON1024:
            raise ValueError(
                f"contextual position {index} has unsupported pq_scheme {pq_scheme!r}"
            )
    for index in range(original_count):
        if index not in covered:
            raise ValueError(f"original group position {index} is not covered")
    for offset, dummy in enumerate(dummies):
        if dummy.get("target_index") != original_count + offset:
            raise ValueError(f"dummy position {offset + 1} is not in the contiguous suffix")


MAX_SIGN_BATCH_COUNT = 100000


def _validate_sign_batch(batch: Optional[Dict[str, Any]]) -> None:
    """Refuse a batch label that names no place in a batch.

    A request may say it is the ``position``-th of ``count`` the caller sends
    one at a time, each for its own approval. The signer cannot check the
    label, shows it as the client's, and it decides nothing.
    """
    if batch is None:
        return
    if not isinstance(batch, dict):
        raise ValueError("batch must be a mapping with position and count")
    # The signer refuses a field it does not know, so refuse it here first.
    unknown = sorted(str(key) for key in set(batch) - {"position", "count"})
    if unknown:
        raise ValueError(f"batch has unknown field {unknown[0]!r}")
    position, count = batch.get("position"), batch.get("count")
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_SIGN_BATCH_COUNT:
        raise ValueError(f"batch count must be between 1 and {MAX_SIGN_BATCH_COUNT}")
    if not isinstance(position, int) or isinstance(position, bool) or not 1 <= position <= count:
        raise ValueError("batch position must be between 1 and the count")


def _validate_component_request(data: Dict[str, Any]) -> None:
    _validate_sign_request_id(str(data.get("request_id", "")))
    _validate_sign_batch(data.get("batch"))
    group = data.get("group_bytes_hex") or []
    targets = data.get("targets") or []
    context = data.get("contextual_positions") or []
    dummies = data.get("dummy_positions") or []
    _validate_component_group_bytes(group)
    if not targets or len(dummies) > len(group):
        raise ValueError("targets are required and dummy_positions cannot exceed group length")
    original_count = len(group) - len(dummies)
    covered = set()
    kind = targets[0].get("kind")
    for index, target in enumerate(targets, start=1):
        target_index = target.get("target_index")
        if (not isinstance(target_index, int) or target_index < 0
                or target_index >= original_count or target_index in covered):
            raise ValueError(f"target {index} has invalid, duplicate, or overlapping target_index")
        covered.add(target_index)
        if target.get("kind") != kind:
            raise ValueError("mixed component target kinds are not supported")
        if kind == COMPONENT_TARGET_KIND_COSIGNER:
            if target.get("auth_address") or target.get("lsig_args"):
                raise ValueError(f"target {index}: cosigner target forbids auth_address and lsig_args")
            if index > 1 and target.get("component_key") != targets[0].get("component_key"):
                raise ValueError("cosigner targets must share one component_key")
        elif kind == COMPONENT_TARGET_KIND_BASE:
            if not target.get("auth_address") or target.get("component_key"):
                raise ValueError(f"target {index}: base target requires auth_address and forbids component_key")
        else:
            raise ValueError(f"target {index}: unsupported component kind {kind!r}")
    # auth_address marks one of the signer's own accounts. Only a base
    # request sizes the group, so only it takes the field.
    if kind != COMPONENT_TARGET_KIND_BASE:
        for index, position in enumerate(context, start=1):
            if position.get("auth_address") or position.get("lsig_args"):
                raise ValueError(
                    f"contextual position {index}: auth_address and lsig_args "
                    "are allowed only on a base request"
                )
    probe = {
        "request_id": data.get("request_id", ""),
        "group_bytes_hex": group,
        "targets": [{
            "target_index": target.get("target_index"),
            "auth_address": target.get("auth_address") or "target",
        } for target in targets],
        "contextual_positions": context,
        "dummy_positions": dummies,
    }
    _validate_bounded_component_request(probe)


def _validate_component_response(
    data: Dict[str, Any], request: Optional[Dict[str, Any]] = None
) -> None:
    _validate_sign_request_id(str(data.get("request_id", "")))
    if not data.get("request_id") or not data.get("components"):
        raise ValueError("request_id and components are required")
    seen = set()
    for index, component in enumerate(data["components"], start=1):
        target_index = component.get("target_index")
        if not isinstance(target_index, int) or target_index < 0 or target_index in seen:
            raise ValueError(f"component {index} has invalid or duplicate target_index")
        if request is not None and target_index >= len(request.get("group_bytes_hex") or []):
            raise ValueError(f"component {index} target_index is outside the frozen group")
        seen.add(target_index)
        kind = component.get("kind")
        if kind == COMPONENT_TARGET_KIND_COSIGNER:
            if (not component.get("signature") or not component.get("signature_scheme")
                    or component.get("base_signatures") or component.get("assembly_receipt")
                    or component.get("path") or component.get("lsig_resources") is not None):
                raise ValueError(f"component {index} has invalid signature material")
        elif kind == COMPONENT_TARGET_KIND_BASE:
            if (not component.get("auth_address") or not component.get("base_signatures")
                    or not component.get("assembly_receipt")
                    or not component.get("signature_scheme") or component.get("signature")):
                raise ValueError(f"component {index} has invalid base material")
            if component.get("path") not in COMPONENT_PATHS:
                raise ValueError(f"component {index} has unknown path {component.get('path')!r}")
            # What the signer planned for the target, which the SDK gives it
            # when it signs the group's other positions.
            planned = _parse_lsig_resource_usage(component.get("lsig_resources"))
            if planned is None:
                raise ValueError(f"component {index} has no lsig_resources")
            _validate_lsig_resources(planned, f"component {index}")
        else:
            raise ValueError(f"component {index} has unsupported kind")


def _checked_component_response(
    data: Dict[str, Any], request_body: Dict[str, Any]
) -> ComponentResponse:
    """A /sign/component answer checked against its request. A refusal is a
    SignerError; anything else raised here is a fault in the check."""
    try:
        _validate_component_response(data, request_body)
    except ValueError as e:
        raise SignerError(f"invalid component response: {e}") from e
    if data["request_id"] != request_body["request_id"]:
        raise SignerError("component response request_id does not match request")
    expected = {target["target_index"]: target["kind"] for target in request_body["targets"]}
    actual = {component["target_index"]: component["kind"] for component in data["components"]}
    if actual != expected:
        raise SignerError("component response target indices or kinds do not match request")
    return ComponentResponse(request_id=data["request_id"], components=list(data["components"]))


def _checked_assembly_response(
    data: Dict[str, Any], request_body: Dict[str, Any]
) -> AssemblyResponse:
    """A /sign/assemble answer checked against its request. A refusal is a
    SignerError; anything else raised here is a fault in the check."""
    try:
        _validate_assembly_response(data)
    except ValueError as e:
        raise SignerError(f"invalid assembly response: {e}") from e
    if data["request_id"] != request_body["request_id"]:
        raise SignerError("assembly response request_id does not match request")
    return AssemblyResponse(
        request_id=data["request_id"], signed_group=data.get("signed_group", [])
    )


def _extract_auth_address(account_info: Any) -> str:
    if account_info is None:
        return ""
    if isinstance(account_info, str):
        return account_info
    if isinstance(account_info, dict):
        return (
            account_info.get("auth-addr")
            or account_info.get("auth_addr")
            or account_info.get("authAddr")
            or ""
        )
    return (
        getattr(account_info, "auth_addr", "")
        or getattr(account_info, "authAddr", "")
        or getattr(account_info, "auth_address", "")
        or ""
    )


def _find_spendable_key(keys: List[KeyInfo], address: str) -> Optional[KeyInfo]:
    """The spendable key the signer lists for address. Addresses are compared
    in canonical form: list_keys refuses a list holding an address spelled
    otherwise, so only address is canonicalised here."""
    wanted = _address_key(address)
    for key in keys:
        if key.address == wanted and not key.is_witness_key:
            return key
    return None


_UINT64_LIMIT = 1 << 64


def _require_uint(
    value: Any,
    name: str,
    *,
    positive: bool = False,
    error: type = ValueError,
) -> int:
    """Require an integer for an ID, a count, an amount or a fee; return it as an int.

    The one check for "a whole number, not something that converts to one".
    py-algorand-sdk and int() would turn 123.9 into 123 and accept "123"; a
    float, a string or a bool is a mistake, not a number to be rounded. Any
    integral type is taken (operator.index), and the plain int returned is what
    goes on to the transaction. ``error`` is ValueError for a value the caller
    passed and SignerError for one the signer sent.
    """
    if isinstance(value, bool):
        raise error(f"{name} must be an integer, not bool")
    try:
        number = operator.index(value)
    except TypeError:
        raise error(f"{name} must be an integer, not {type(value).__name__}") from None
    if number < 0:
        raise error(f"{name} must not be negative")
    if positive and number == 0:
        raise error(f"{name} must be greater than zero")
    if number >= _UINT64_LIMIT:
        raise error(f"{name} must be below 2**64")
    return number


def _require_state_schema(schema: Any, name: str) -> Optional[transaction.StateSchema]:
    """Require a state schema's counts to be integers; None stays unset.

    The schema is rebuilt from the checked counts, so what is encoded is what
    was checked. A count left as None is the schema's own default, zero.
    """
    if schema is None:
        return None
    if not isinstance(schema, transaction.StateSchema):
        raise ValueError(f"{name} must be a StateSchema, not {type(schema).__name__}")
    counts = []
    for member in ("num_uints", "num_byte_slices"):
        count = getattr(schema, member)
        counts.append(0 if count is None else _require_uint(count, f"{name}.{member}"))
    return transaction.StateSchema(counts[0], counts[1])


def _require_on_complete(on_complete: Any) -> transaction.OnComplete:
    """Require on_complete to be one of the six on-completion values."""
    number = _require_uint(on_complete, "on_complete")
    if number > int(transaction.OnComplete.DeleteApplicationOC):
        raise ValueError(f"invalid on_complete: {on_complete}")
    return transaction.OnComplete(number)


def _refuse_bool_for_abi_integer(abi_type: Any, value: Any, name: str) -> None:
    """Refuse True or False where an ABI method takes an integer.

    The ABI encoder checks integers with isinstance(value, int), which a bool
    passes: True would be encoded as 1.
    """
    if isinstance(abi_type, (abi.UintType, abi.UfixedType, abi.ByteType)):
        if isinstance(value, bool):
            raise ValueError(f"{name} must be an integer, not bool")
        return
    if not isinstance(value, (list, tuple)):
        return
    if isinstance(abi_type, abi.TupleType):
        for position, (child_type, child) in enumerate(zip(abi_type.child_types, value)):
            _refuse_bool_for_abi_integer(child_type, child, f"{name}[{position}]")
    elif isinstance(abi_type, (abi.ArrayStaticType, abi.ArrayDynamicType)):
        for position, child in enumerate(value):
            _refuse_bool_for_abi_integer(abi_type.child_type, child, f"{name}[{position}]")


def _require_box_references(boxes: Optional[List[Any]]) -> Optional[List[Any]]:
    """Require each box reference's app index to be an integer; return the checked list."""
    if boxes is None:
        return None
    checked = []
    for position, box in enumerate(boxes):
        if not isinstance(box, (tuple, list)) or len(box) != 2:
            raise ValueError(f"boxes[{position}] must be an (app index, name) pair")
        if not isinstance(box[1], (bytes, bytearray, str)):
            raise ValueError(f"boxes[{position}] name must be bytes or a string")
        checked.append((_require_uint(box[0], f"boxes[{position}] app index"), box[1]))
    return checked


def _require_app_references(
    foreign_apps: Optional[List[Any]],
    foreign_assets: Optional[List[Any]],
    boxes: Optional[List[Any]],
) -> tuple[Optional[List[int]], Optional[List[int]], Optional[List[Any]]]:
    """Require every app, asset and box reference of an app call to be an integer.

    Returns the three lists as checked; one passed as None stays None.
    """
    checked: List[Optional[List[int]]] = []
    for name, references in (("foreign_apps", foreign_apps), ("foreign_assets", foreign_assets)):
        if references is None:
            checked.append(None)
            continue
        checked.append(
            [
                _require_uint(reference, f"{name}[{position}]", positive=True)
                for position, reference in enumerate(references)
            ]
        )
    return checked[0], checked[1], _require_box_references(boxes)


def _require_account_references(accounts: Optional[List[Any]]) -> Optional[List[str]]:
    """Require every account reference of an app call to be an address string,
    spelled canonically, as the Go SDK's address decoding requires. None
    stays None."""
    if accounts is None:
        return None
    if isinstance(accounts, (str, bytes)) or not isinstance(accounts, (list, tuple)):
        raise ValueError("accounts must be a list of addresses")
    return [
        _require_canonical_address(account, f"accounts[{position}]")
        for position, account in enumerate(accounts)
    ]


def _apply_prep_fee(params: Any, fee: Optional[int]) -> None:
    # No fee-per-byte mode: fee is always flat microAlgos, so a set fee can
    # never be silently reinterpreted as EstimateSize*fee. None means unset
    # (keep the suggested fee); an explicit int (including 0, used for fee
    # pooling) is applied as a flat fee.
    if fee is None:
        return
    params.fee = _require_uint(fee, "fee")
    params.flat_fee = True


def _load_client_ssh_key(path: str) -> Any:
    """Load an SSH client identity the signer accepts (Ed25519 or ECDSA)."""
    errors = []
    for key_class in (paramiko.Ed25519Key, paramiko.ECDSAKey):
        try:
            return key_class.from_private_key_file(path)
        except paramiko.ssh_exception.PasswordRequiredException as e:
            raise SignerError(f"SSH key {path} is encrypted; use an unencrypted key: {e}") from e
        except (paramiko.ssh_exception.SSHException, ValueError) as e:
            errors.append(e)
    raise SignerError(
        f"Failed to load SSH key {path}: not an {CLIENT_SSH_KEY_REQUIREMENT} private key; "
        f"the signer does not accept other key types ({errors[-1]})"
    )


def _account_amount(account_info: Any) -> int:
    if isinstance(account_info, dict):
        return int(account_info.get("amount", 0))
    return int(getattr(account_info, "amount", 0))


def _account_min_balance(account_info: Any) -> int:
    if isinstance(account_info, dict):
        return int(account_info.get("min-balance") or account_info.get("min_balance") or 0)
    return int(getattr(account_info, "min_balance", None) or getattr(account_info, "minBalance", 0))


def _account_asset_holding(account_info: Any, asset_id: int) -> Optional[Any]:
    assets = (
        account_info.get("assets", [])
        if isinstance(account_info, dict)
        else getattr(account_info, "assets", [])
    )
    for holding in assets or []:
        if isinstance(holding, dict):
            holding_id = holding.get("asset-id") or holding.get("asset_id")
            deleted = holding.get("deleted", False)
        else:
            holding_id = getattr(holding, "asset_id", None) or getattr(holding, "assetId", None)
            deleted = getattr(holding, "deleted", False)
        if int(holding_id or 0) == asset_id and not deleted:
            return holding
    return None


def _asset_holding_amount(holding: Any) -> int:
    if isinstance(holding, dict):
        return int(holding.get("amount", 0))
    return int(getattr(holding, "amount", 0))


def _account_list(account_info: Any, *names: str) -> List[Any]:
    if isinstance(account_info, dict):
        for name in names:
            value = account_info.get(name)
            if value:
                return list(value)
        return []
    for name in names:
        value = getattr(account_info, name, None)
        if value:
            return list(value)
    return []


def _account_int(account_info: Any, *names: str) -> int:
    if isinstance(account_info, dict):
        for name in names:
            value = account_info.get(name)
            if value is not None:
                return int(value)
        return 0
    for name in names:
        value = getattr(account_info, name, None)
        if value is not None:
            return int(value)
    return 0


def _account_status(account_info: Any) -> str:
    if isinstance(account_info, dict):
        return str(account_info.get("status", ""))
    return str(getattr(account_info, "status", ""))


def _asa_opt_in_checks(account_info: Any, asset_id: int, fee: int) -> List[PreparedCheck]:
    if _account_asset_holding(account_info, asset_id) is not None:
        raise SignerError(f"sender is already opted into asset {asset_id}")
    if _account_amount(account_info) < fee:
        raise SignerError(
            f"insufficient funds for opt-in fee: balance {_account_amount(account_info)}, fee {fee}"
        )
    return [
        PreparedCheck(
            name="asa_opt_in",
            status="ok",
            data={"asset_id": asset_id, "fee": fee},
        )
    ]


def _asa_opt_out_checks(
    sender_info: Any, close_info: Any, asset_id: int, close_to: str
) -> List[PreparedCheck]:
    holding = _account_asset_holding(sender_info, asset_id)
    if holding is None:
        raise SignerError(f"sender is not opted into asset {asset_id}")
    if _account_asset_holding(close_info, asset_id) is None:
        raise SignerError(f"close_to is not opted into asset {asset_id}")
    return [
        PreparedCheck(
            name="asa_opt_out",
            status="ok",
            data={
                "asset_id": asset_id,
                "balance": _asset_holding_amount(holding),
                "close_to": close_to,
            },
        )
    ]


def _account_close_checks(account_info: Any, fee: int) -> List[PreparedCheck]:
    if _account_status(account_info).lower() == "online":
        raise SignerError("cannot close an online account")
    if (
        _account_list(account_info, "assets")
        or _account_int(
            account_info, "total-assets-opted-in", "total_assets_opted_in", "totalAssetsOptedIn"
        )
        > 0
    ):
        raise SignerError("cannot close account with ASA holdings")
    if (
        _account_list(account_info, "created-assets", "created_assets", "createdAssets")
        or _account_int(
            account_info, "total-created-assets", "total_created_assets", "totalCreatedAssets"
        )
        > 0
    ):
        raise SignerError("cannot close account with created assets")
    if (
        _account_list(account_info, "apps-local-state", "apps_local_state", "appsLocalState")
        or _account_int(
            account_info, "total-apps-opted-in", "total_apps_opted_in", "totalAppsOptedIn"
        )
        > 0
    ):
        raise SignerError("cannot close account with app opt-ins")
    if (
        _account_list(account_info, "created-apps", "created_apps", "createdApps")
        or _account_int(
            account_info, "total-created-apps", "total_created_apps", "totalCreatedApps"
        )
        > 0
    ):
        raise SignerError("cannot close account with created apps")
    if _account_amount(account_info) < fee:
        raise SignerError(
            f"insufficient funds for close fee: balance {_account_amount(account_info)}, fee {fee}"
        )
    return [
        PreparedCheck(
            name="account_close",
            status="ok",
            data={
                "balance": _account_amount(account_info),
                "min_balance": _account_min_balance(account_info),
                "fee": fee,
            },
        )
    ]


def _rekey_checks(target_info: Any, rekey_to: str) -> List[PreparedCheck]:
    auth_addr = _extract_auth_address(target_info)
    if auth_addr and auth_addr != rekey_to:
        raise SignerError(f"rekey target is itself rekeyed to {auth_addr}")
    return [
        PreparedCheck(
            name="rekey",
            status="ok",
            data={"rekey_to": rekey_to},
        )
    ]


def _rekey_target_flow_check(rekey_to: str, flow: str) -> None:
    """Refuse a rekey to a signer key whose signing flow cannot authorize
    another account.

    A rotating account's address is its stage 0 program, which authorizes
    only the account itself, and the signer refuses that rekey; any flow this
    SDK does not know is refused too, so a future flow fails closed here
    rather than at the signer.
    """
    if flow in ("", SIGNING_FLOW_COSIGNED2):
        return
    if flow == SIGNING_FLOW_ROTATING1:
        raise SignerError(
            f"cannot rekey to {rekey_to}: it is a rotating account, and its address is a "
            "one-time stage key; an account rekeyed to it would be stuck on that stage, "
            "and every signature would reuse that key"
        )
    raise SignerError(
        f"cannot rekey to {rekey_to}: it uses signing flow {flow!r}, which this SDK cannot use as "
        "another account's authorizer"
    )


# The protocol's minimum keyreg fee for an account to become eligible for
# consensus incentives: GoOnlineFee, 2 ALGO since consensus v40. The ledger
# grants eligibility only where payouts are enabled, as on MainNet, TestNet and
# a current LocalNet; algod doesn't report either value.
_INCENTIVE_ELIGIBILITY_FEE = 2_000_000


def _validate_keyreg_params(
    *,
    mode: str,
    votekey: Optional[str],
    selkey: Optional[str],
    votefst: Optional[int],
    votelst: Optional[int],
    votekd: Optional[int],
    sprfkey: Optional[str],
    incentive_eligible: bool,
) -> None:
    if not mode:
        raise ValueError('mode is required: "online" or "offline"')
    if mode == "offline":
        if incentive_eligible:
            raise ValueError("incentive eligibility needs an online keyreg")
        for name, value in (
            ("votekey", votekey),
            ("selkey", selkey),
            ("sprfkey", sprfkey),
            ("votefst", votefst),
            ("votelst", votelst),
            ("votekd", votekd),
        ):
            # Like Go, 0 and an empty key count as unset.
            if value:
                raise ValueError(
                    "an offline keyreg takes no participation keys or vote rounds, "
                    f"but {name} is set"
                )
        return
    if mode != "online":
        raise ValueError(f'mode {mode!r} is not "online" or "offline"')
    if not votekey:
        raise ValueError("votekey is required")
    if not selkey:
        raise ValueError("selkey is required")
    # The network refuses an online keyreg without a state proof key.
    if not sprfkey:
        raise ValueError("sprfkey is required")
    if not votefst:
        raise ValueError("votefst is required")
    if not votelst:
        raise ValueError("votelst is required")
    if votelst < votefst:
        raise ValueError("votelst must be greater than or equal to votefst")
    if not votekd:
        raise ValueError("votekd is required")


def _account_incentive_eligible(account_info: Any) -> bool:
    if isinstance(account_info, dict):
        return bool(
            account_info.get("incentive-eligible") or account_info.get("incentive_eligible")
        )
    return bool(
        getattr(account_info, "incentive_eligible", None)
        or getattr(account_info, "incentiveEligible", False)
    )


# The check that records what a position's sender can spend in ALGO. A
# group's ALGO check reads it by this name and no other.
_SPENDABLE_ALGO_CHECK = "spendable_algo"


def _spendable_algo(account_info: Any) -> int:
    return max(_account_amount(account_info) - _account_min_balance(account_info), 0)


def _spendable_algo_check(account_info: Any) -> PreparedCheck:
    return PreparedCheck(
        name=_SPENDABLE_ALGO_CHECK,
        status="ok",
        data={"available": _spendable_algo(account_info)},
    )


def _recorded_spendable_algo(item: PreparedTransaction) -> int:
    """Read a position's spendable_algo check.

    A position without one, or with a value that is not a non-negative
    integer, is an error: the group check never guesses a balance and never
    skips a sender.
    """
    for check in item.checks or []:
        if check.name != _SPENDABLE_ALGO_CHECK:
            continue
        if not isinstance(check.data, dict) or "available" not in check.data:
            raise SignerError(f"the {_SPENDABLE_ALGO_CHECK} check has no available amount")
        return _require_uint(
            check.data["available"],
            f"the {_SPENDABLE_ALGO_CHECK} check's available amount",
            error=SignerError,
        )
    raise SignerError(f"no ALGO balance on record (a {_SPENDABLE_ALGO_CHECK} check)")


def _validate_group_algo_balance(transactions: List[PreparedTransaction]) -> PreparedCheck:
    """Check each sender can cover everything it pays across the group.

    A sender's total is the ALGO it sends plus the fee of every position it
    sends, whatever the position's kind: an asset transfer moves no ALGO but
    still pays a fee. The total is checked against the sender's spendable
    ALGO, which each position records in its spendable_algo check. A position
    without that record is refused.
    """
    totals: Dict[str, Dict[str, int]] = {}
    for index, item in enumerate(transactions):
        if item.transaction is None:
            raise ValueError("group transaction is required")
        sender = item.transaction.sender
        total = totals.setdefault(sender, {"required": 0})
        amount = 0
        if isinstance(item.transaction, transaction.PaymentTxn):
            amount = int(item.transaction.amt)
        total["required"] += amount + int(getattr(item.transaction, "fee", 0))
        try:
            # The lowest value recorded for the sender: each position read the
            # balance on its own, and the check must not depend on their order.
            total["available"] = min(
                _recorded_spendable_algo(item), total.get("available", _UINT64_LIMIT)
            )
        except SignerError as e:
            raise SignerError(f"group transaction {index}, sender {sender}: {e}") from None
    for sender, total in totals.items():
        if total["available"] < total["required"]:
            raise SignerError(
                f"group insufficient funds for {sender}: "
                f"available {total['available']}, required {total['required']}"
            )
    return PreparedCheck(
        name="group_algo_balance",
        status="ok",
        data={"sender_count": len(totals)},
    )


def _validate_asa_transfer_group(transactions: List[PreparedTransaction]) -> PreparedCheck:
    totals: Dict[str, Dict[str, int]] = {}
    for item in transactions:
        if item.transaction is None:
            raise ValueError("ASA transfer group transaction is required")
        sender = item.transaction.sender
        asset_id = int(item.transaction.index)
        key = f"{sender}:{asset_id}"
        total = totals.setdefault(key, {"balance": 0, "amount": 0})
        total["amount"] += int(item.transaction.amount)
        for check in item.checks or []:
            if check.name == "asa_transfer" and check.data:
                total["balance"] = int(check.data.get("balance", 0))
    for key, total in totals.items():
        if total["balance"] < total["amount"]:
            raise SignerError(
                f"ASA transfer group insufficient asset balance for {key}: "
                f"available {total['balance']}, required {total['amount']}"
            )
    return PreparedCheck(
        name="asa_transfer_group_balance",
        status="ok",
        data={"holding_count": len(totals)},
    )


def _app_call_checks(
    app_id: int,
    on_complete: Any,
    app_args: Optional[List[bytes]],
    accounts: Optional[List[str]],
    foreign_apps: Optional[List[int]],
    foreign_assets: Optional[List[int]],
    boxes: Optional[List[Any]],
    app_call_info: Dict[str, str],
) -> List[PreparedCheck]:
    data: Dict[str, Any] = {
        "app_id": app_id,
        "on_completion": int(on_complete),
        "args": len(app_args or []),
        "accounts": len(accounts or []),
        "foreign_apps": len(foreign_apps or []),
        "foreign_assets": len(foreign_assets or []),
        "boxes": len(boxes or []),
        "mode": app_call_info.get("mode"),
    }
    if app_call_info.get("method"):
        data["method"] = app_call_info["method"]
    return [PreparedCheck(name="app_call", status="ok", data=data)]


def _encode_abi_method_args(
    method: abi.Method,
    args: List[Any],
    sender: str,
    app_id: int,
    accounts: Optional[List[str]],
    foreign_apps: Optional[List[int]],
    foreign_assets: Optional[List[int]],
) -> tuple[List[bytes], List[str], List[int], List[int]]:
    if len(args) != len(method.args):
        raise ValueError(
            f"incorrect number of ABI arguments: got {len(args)}, want {len(method.args)}"
        )

    basic_arg_types: List[Any] = []
    basic_arg_values: List[Any] = []
    ref_arg_types: List[str] = []
    ref_arg_values: List[Any] = []
    ref_arg_index_to_basic_arg_index: Dict[int, int] = {}

    transaction_types = {"txn", "pay", "keyreg", "acfg", "axfer", "afrz", "appl"}
    reference_types = {"account", "application", "asset"}

    for index, method_arg in enumerate(method.args):
        arg_type = method_arg.type
        arg_value = args[index]
        if isinstance(arg_type, str) and arg_type in transaction_types:
            raise ValueError("ABI transaction arguments are not supported by prepare_abi_app_call")
        if isinstance(arg_type, str) and arg_type in reference_types:
            ref_arg_index_to_basic_arg_index[len(ref_arg_types)] = len(basic_arg_types)
            ref_arg_types.append(arg_type)
            ref_arg_values.append(arg_value)
            abi_type = abi.ABIType.from_string("uint8")
        else:
            abi_type = abi.ABIType.from_string(arg_type) if isinstance(arg_type, str) else arg_type
            # Checked here, against the method's own argument list, so the
            # error names the argument the caller passed and not a position
            # in the list as it is packed for encoding.
            label = f"ABI argument {index}"
            if getattr(method_arg, "name", None):
                label += f" ({method_arg.name})"
            _refuse_bool_for_abi_integer(abi_type, arg_value, label)

        basic_arg_types.append(abi_type)
        basic_arg_values.append(arg_value)

    resolved_accounts = list(accounts or [])
    resolved_apps = list(foreign_apps or [])
    resolved_assets = list(foreign_assets or [])
    ref_indexes = _resolve_abi_reference_args(
        sender,
        app_id,
        ref_arg_types,
        ref_arg_values,
        resolved_accounts,
        resolved_apps,
        resolved_assets,
    )
    for ref_index, resolved in enumerate(ref_indexes):
        if resolved > 255:
            raise ValueError(f"ABI reference index {resolved} exceeds uint8")
        basic_arg_values[ref_arg_index_to_basic_arg_index[ref_index]] = resolved

    if len(basic_arg_values) > APP_CALL_MAX_APP_ARGS - 1:
        tuple_types = basic_arg_types[APP_CALL_METHOD_ARGS_TUPLE_THRESHOLD:]
        tuple_values = basic_arg_values[APP_CALL_METHOD_ARGS_TUPLE_THRESHOLD:]
        tuple_type = abi.ABIType.from_string(
            "(" + ",".join(str(arg_type) for arg_type in tuple_types) + ")"
        )
        basic_arg_types = basic_arg_types[:APP_CALL_METHOD_ARGS_TUPLE_THRESHOLD]
        basic_arg_values = basic_arg_values[:APP_CALL_METHOD_ARGS_TUPLE_THRESHOLD]
        basic_arg_types.append(tuple_type)
        basic_arg_values.append(tuple_values)

    encoded_args = [method.get_selector()]
    for arg_type, arg_value in zip(basic_arg_types, basic_arg_values):
        encoded_args.append(arg_type.encode(arg_value))

    return encoded_args, resolved_accounts, resolved_apps, resolved_assets


def _resolve_abi_reference_args(
    sender: str,
    app_id: int,
    arg_types: List[str],
    values: List[Any],
    accounts: List[str],
    apps: List[int],
    assets: List[int],
) -> List[int]:
    resolved: List[int] = []
    for arg_type, value in zip(arg_types, values):
        if arg_type == "account":
            address = _marshal_abi_address(value)
            if address == sender:
                resolved.append(0)
            elif address in accounts:
                resolved.append(accounts.index(address) + 1)
            else:
                accounts.append(address)
                resolved.append(len(accounts))
        elif arg_type == "application":
            ref_app_id = _require_uint(value, "application argument", positive=True)
            if ref_app_id == app_id:
                resolved.append(0)
            elif ref_app_id in apps:
                resolved.append(apps.index(ref_app_id) + 1)
            else:
                apps.append(ref_app_id)
                resolved.append(len(apps))
        elif arg_type == "asset":
            asset_id = _require_uint(value, "asset argument", positive=True)
            if asset_id in assets:
                resolved.append(assets.index(asset_id))
            else:
                assets.append(asset_id)
                resolved.append(len(assets) - 1)
        else:
            raise ValueError(f"unknown reference type: {arg_type}")
    return resolved


def _marshal_abi_address(value: Any) -> str:
    if isinstance(value, str):
        # Spelled canonically, or the reference could name the sender or an
        # account already listed under another spelling.
        return _require_canonical_address(value, "account reference argument")
    if isinstance(value, bytes):
        if len(value) != 32:
            raise ValueError("decoded value is not a 32-byte address")
        return encoding.encode_address(value)
    raise ValueError("account reference arguments must be Algorand addresses")


# -----------------------------------------------------------------------------
# Signer Client
# -----------------------------------------------------------------------------


class _SSHConfigError(SignerError):
    """An SSH connection that cannot be made as configured: the client key
    or the known_hosts file cannot be read, the host key is unknown and
    first-use trust is off, or first-use trust cannot save it."""


class _SSHHostKeyMismatchError(SignerError):
    """The SSH server presented a host key other than the one pinned in
    known_hosts."""


# The host every request of a client made by connect_ssh names. It is never
# looked up or dialed: each HTTP connection of such a client is an SSH channel
# on its authenticated SSH connection (_ChannelHTTPConnection).
_TUNNEL_HOST = "signer.aplane.invalid"
_TUNNEL_BASE_URL = f"http://{_TUNNEL_HOST}"
# The destination every direct-tcpip channel names. The node's SSH server
# checks only that it is loopback and always forwards the channel to its own
# REST listener, so the port is nominal: a client never chooses it.
_FORWARDED_API_ADDRESS = ("127.0.0.1", 11270)
# How long a tunnelled HTTP connection may sit idle in its pool and still be
# reused. The node's HTTP server closes an idle connection after 120 seconds;
# a request sent on a connection the server is closing fails, and a POST is
# not retried, so the client gives up on it first.
_TUNNEL_IDLE_TIMEOUT = 90.0


class _SSHTunnel:
    """
    An authenticated SSH connection to a node, over which each HTTP
    connection to the node's REST API is a direct-tcpip channel of its own.

    Nothing listens locally: a channel is opened in process for each
    connection (open_channel), so no other process on the machine can send
    requests under the client's key through it.
    """

    def __init__(
        self,
        ssh_host: str,
        ssh_port: int,
        ssh_pkey_path: str,
        known_hosts_path: str = "",
        trust_on_first_use: bool = False,
        setup_timeout: float = DEFAULT_SSH_SETUP_TIMEOUT,
    ):
        self._transport: Optional[paramiko.Transport] = None
        self._running = False
        # Guards _running, _transport and _channels between open_channel and
        # stop.
        self._lock = threading.Lock()
        # The channels opened and not yet collected; stop closes them all.
        self._channels: "weakref.WeakSet[Any]" = weakref.WeakSet()

        self._ssh_host = ssh_host
        self._ssh_port = ssh_port
        self._ssh_pkey_path = ssh_pkey_path
        self._known_hosts_path = known_hosts_path
        self._trust_on_first_use = trust_on_first_use
        if (
            not isinstance(setup_timeout, (int, float))
            or not math.isfinite(setup_timeout)
            or setup_timeout <= 0
        ):
            raise SignerError("SSH setup timeout must be positive")
        self._setup_timeout = float(setup_timeout)

    def start(self):
        """Connect and authenticate to the node's SSH server. Nothing is
        opened locally: open_channel opens each connection to the REST API."""
        if not self._known_hosts_path:
            raise _SSHConfigError("known_hosts path is required for SSH host key verification")

        try:
            pkey = _load_client_ssh_key(self._ssh_pkey_path)
        except SignerError as e:
            raise _SSHConfigError(str(e)) from e
        except OSError as e:
            raise _SSHConfigError(f"Failed to read SSH key {self._ssh_pkey_path}: {e}") from e

        sock: Optional[socket.socket] = None
        transport: Optional[paramiko.Transport] = None
        transport_socket_timeout: Optional[float] = None
        timeout_timer: Optional[threading.Timer] = None
        setup_timed_out = threading.Event()
        setup_lock = threading.Lock()
        setup_complete = False
        deadline = time.monotonic() + self._setup_timeout

        def remaining_setup_time() -> float:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("SSH setup deadline exceeded")
            return remaining

        def expire_setup() -> None:
            with setup_lock:
                if setup_complete:
                    return
                setup_timed_out.set()
                if sock is not None:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    sock.close()

        try:
            sock = socket.create_connection(
                (self._ssh_host, self._ssh_port), timeout=remaining_setup_time()
            )
            sock.settimeout(remaining_setup_time())
            timeout_timer = threading.Timer(remaining_setup_time(), expire_setup)
            timeout_timer.daemon = True
            timeout_timer.start()
            transport = paramiko.Transport(sock)
            transport_socket_timeout = sock.gettimeout()
            transport.start_client(timeout=remaining_setup_time())
            server_key = transport.get_remote_server_key()
            self._verify_host_key(server_key)

            # The enrolled key is the only credential: public-key
            # authentication under the fixed client username, nothing else.
            sock.settimeout(remaining_setup_time())
            transport.auth_publickey(SSH_USERNAME, pkey)
            if not transport.is_authenticated():
                raise AuthenticationError("SSH public-key authentication did not complete")
            with setup_lock:
                if setup_timed_out.is_set() or time.monotonic() >= deadline:
                    raise TimeoutError("SSH setup deadline exceeded")
                setup_complete = True
            timeout_timer.cancel()
            sock.settimeout(transport_socket_timeout)
        except Exception as exc:
            if timeout_timer is not None:
                timeout_timer.cancel()
            if transport:
                transport.close()
            elif sock:
                sock.close()
            if (
                setup_timed_out.is_set()
                or isinstance(exc, (TimeoutError, socket.timeout))
                or time.monotonic() >= deadline
            ):
                raise SignerError(
                    f"SSH setup timed out after {self._setup_timeout:g} seconds"
                ) from exc
            if isinstance(exc, SignerError):
                raise
            if isinstance(exc, paramiko.ssh_exception.AuthenticationException):
                # The signer refuses unsupported key types before verifying a
                # signature, so a refused supported key is one it has not
                # enrolled (or has revoked).
                raise AuthenticationError(
                    f"SSH authentication failed: {exc}: the client's SSH key is not "
                    f"enrolled at the signer, or was revoked (the signer accepts "
                    f"{CLIENT_SSH_KEY_REQUIREMENT} client keys); enroll it with "
                    "request_enrollment or apshell enroll"
                ) from exc
            if isinstance(exc, paramiko.ssh_exception.SSHException):
                raise SignerError(f"SSH connection failed: {exc}") from exc
            raise
        finally:
            if timeout_timer is not None:
                timeout_timer.cancel()

        with self._lock:
            self._transport = transport
            self._running = True

    def _verify_host_key(self, server_key: paramiko.PKey) -> None:
        """Verify or persist the negotiated key before authentication."""
        host_entry = (
            self._ssh_host if self._ssh_port == 22 else f"[{self._ssh_host}]:{self._ssh_port}"
        )
        host_keys = paramiko.HostKeys()
        if os.path.exists(self._known_hosts_path):
            try:
                host_keys.load(self._known_hosts_path)
            except Exception as e:
                raise _SSHConfigError(
                    f"failed to read known_hosts {self._known_hosts_path}: {e}"
                ) from e
        known = host_keys.lookup(host_entry)
        if known is not None:
            expected = known.get(server_key.get_name())
            if expected is None or expected != server_key:
                raise _SSHHostKeyMismatchError(
                    f"SSH host key mismatch for {self._ssh_host}:{self._ssh_port} "
                    f"(possible MITM attack); remove the old key from "
                    f"{self._known_hosts_path} to connect"
                )
            return

        if not self._trust_on_first_use:
            raise _SSHConfigError(
                f"Unknown SSH host key for {self._ssh_host}:{self._ssh_port}; "
                f"pass trust_on_first_use=True for explicit first-use trust, "
                f"or connect via apshell first to save the host key to "
                f"{self._known_hosts_path}"
            )

        host_keys.add(host_entry, server_key.get_name(), server_key)
        # A key that cannot be saved is the configuration's fault (where the
        # known_hosts file is, or who may write it), not the endpoint's.
        try:
            known_hosts_dir = os.path.dirname(self._known_hosts_path)
            if known_hosts_dir:
                os.makedirs(known_hosts_dir, mode=0o700, exist_ok=True)
            host_keys.save(self._known_hosts_path)
            os.chmod(self._known_hosts_path, 0o600)
        except OSError as e:
            raise _SSHConfigError(
                f"cannot save the host key to {self._known_hosts_path}: {e}"
            ) from e

    def open_channel(self, timeout: Optional[float] = None) -> Any:
        """Open one direct-tcpip channel to the node's REST API on the
        authenticated SSH connection, for one HTTP connection; the caller
        owns it, and stop closes it too. Raises TimeoutError when it is not
        open within timeout seconds (None waits as long as paramiko does),
        and ConnectionError when the tunnel is stopped or down, or the node
        refuses the channel."""
        with self._lock:
            transport = self._transport
            if not self._running or transport is None:
                raise ConnectionError("the SSH tunnel is closed")
        # paramiko's own open timeout gives up on the channel without
        # cancelling it, so one the node opens later stays open there. The
        # open runs on its own thread instead: a caller that stops waiting
        # marks it abandoned, and a channel that opens after that is closed.
        opened = threading.Event()
        state_lock = threading.Lock()
        state: Dict[str, Any] = {"channel": None, "error": None, "abandoned": False}

        # The open thread outlives a caller that stops waiting, but not for
        # long: a node that has not answered in this time never will.
        open_limit = max(60.0, 2 * timeout) if timeout is not None else None

        def open_api_channel() -> None:
            try:
                opened_channel = transport.open_channel(
                    "direct-tcpip", _FORWARDED_API_ADDRESS, ("127.0.0.1", 0), timeout=open_limit
                )
            except Exception as e:  # every failure must reach the caller
                with state_lock:
                    state["error"] = e
                opened.set()
                return
            with state_lock:
                if state["abandoned"]:
                    opened_channel.close()
                    return
                state["channel"] = opened_channel
            opened.set()

        threading.Thread(
            target=open_api_channel, name="aplanesdk-ssh-channel-open", daemon=True
        ).start()
        opened.wait(timeout)
        with state_lock:
            channel, error = state["channel"], state["error"]
            if channel is None and error is None:
                state["abandoned"] = True
        if channel is None and error is None:
            raise TimeoutError(f"no SSH channel to the signer within {timeout:g} seconds")
        if error is not None:
            raise ConnectionError(f"cannot open an SSH channel to the signer: {error}") from error
        with self._lock:
            if self._running:
                self._channels.add(channel)
                return channel
        # Stopped while the channel opened.
        channel.close()
        raise ConnectionError("the SSH tunnel is closed")

    @property
    def active(self) -> bool:
        """Whether the tunnel is up: started, not stopped, and its SSH
        transport still active. A local check; nothing is sent."""
        transport = self._transport
        return self._running and transport is not None and transport.is_active()

    def stop(self):
        """Tear down the tunnel: close every channel it opened, then the SSH
        transport. No channel is opened after."""
        with self._lock:
            self._running = False
            channels = list(self._channels)
            self._channels = weakref.WeakSet()
            transport, self._transport = self._transport, None
        for channel in channels:
            try:
                channel.close()
            except Exception:
                pass
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass


# What a paramiko Channel raises, besides socket errors, when its SSH
# connection fails under it.
_SSH_CHANNEL_ERRORS = (EOFError, paramiko.ssh_exception.SSHException)


class _ChannelSocket:
    """An SSH channel as the socket of an HTTP connection.

    It behaves as http.client expects of a socket where a paramiko Channel
    alone does not: a file made from it keeps the channel open after close()
    until the file is closed too (http.client hands a connection the server
    will close to its response that way), and an SSH-level failure is a
    ConnectionResetError, as a dropped TCP connection's would be, so it
    reaches the caller as requests.ConnectionError."""

    def __init__(self, channel: Any):
        self._channel = channel
        self._lock = threading.Lock()
        self._files = 0
        self._closed = False

    def fileno(self) -> int:
        return cast(int, self._channel.fileno())

    def settimeout(self, timeout: Optional[float]) -> None:
        self._channel.settimeout(timeout)

    def gettimeout(self) -> Optional[float]:
        return cast(Optional[float], self._channel.gettimeout())

    def sendall(self, data: bytes) -> None:
        try:
            self._channel.sendall(data)
        except _SSH_CHANNEL_ERRORS as e:
            raise ConnectionResetError(f"SSH channel to the signer failed: {e!r}") from e

    def recv(self, size: int) -> bytes:
        try:
            return cast(bytes, self._channel.recv(size))
        except _SSH_CHANNEL_ERRORS as e:
            raise ConnectionResetError(f"SSH channel to the signer failed: {e!r}") from e

    def shutdown(self, how: int) -> None:
        try:
            self._channel.shutdown(how)
        except _SSH_CHANNEL_ERRORS as e:
            raise ConnectionResetError(f"SSH channel to the signer failed: {e!r}") from e

    def makefile(self, mode: str = "rb", buffering: Optional[int] = None) -> io.BufferedReader:
        # http.client reads responses through a file and writes with sendall.
        if mode != "rb":
            raise ValueError(f"an SSH channel file is read-only binary, not {mode!r}")
        with self._lock:
            self._files += 1
        size = buffering if buffering is not None and buffering > 0 else io.DEFAULT_BUFFER_SIZE
        return io.BufferedReader(_ChannelReader(self), size)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            close_now = self._files == 0
        if close_now:
            self._close_channel()

    def _file_closed(self) -> None:
        with self._lock:
            self._files -= 1
            close_now = self._closed and self._files == 0
        if close_now:
            self._close_channel()

    def _close_channel(self) -> None:
        try:
            self._channel.close()
        except Exception:
            pass


class _ChannelReader(io.RawIOBase):
    """The raw reader under a file made by _ChannelSocket.makefile."""

    def __init__(self, sock: _ChannelSocket):
        super().__init__()
        self._sock: Optional[_ChannelSocket] = sock

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        if self._sock is None:
            raise ValueError("I/O operation on closed file")
        data = self._sock.recv(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def close(self) -> None:
        if self.closed:
            return
        super().close()
        sock, self._sock = self._sock, None
        if sock is not None:
            sock._file_closed()


class _ChannelHTTPConnection(urllib3.connection.HTTPConnection):
    """An HTTP connection to the signer whose socket is an SSH channel of
    its own on the client's authenticated SSH connection (_ChannelSocket).
    Nothing is dialed or looked up, and a host other than the tunnel's
    placeholder is refused."""

    def __init__(
        self, *args: Any, open_signer_channel: Callable[[Optional[float]], Any], **kwargs: Any
    ):
        super().__init__(*args, **kwargs)
        self._open_signer_channel = open_signer_channel
        # When the connection was last put back in its pool; None while in use.
        self.idle_since: Optional[float] = None

    def connect(self) -> None:
        if self.host != _TUNNEL_HOST:
            raise urllib3.exceptions.NewConnectionError(
                self, f"refusing to open an SSH channel for host {self.host!r}"
            )
        # The connect timeout bounds the channel's opening, as it bounds a
        # dial; the channel is then left with it, as a dialed socket is.
        timeout = self.timeout if isinstance(self.timeout, (int, float)) else None
        try:
            channel = self._open_signer_channel(timeout)
        except TimeoutError as e:
            raise urllib3.exceptions.ConnectTimeoutError(
                self, f"SSH channel to the signer timed out. (connect timeout={timeout})"
            ) from e
        except OSError as e:
            raise urllib3.exceptions.NewConnectionError(
                self, f"Failed to establish a new connection: {e}"
            ) from e
        sock = _ChannelSocket(channel)
        sock.settimeout(timeout)
        self.sock = cast(Any, sock)


class _ChannelConnectionPool(urllib3.connectionpool.HTTPConnectionPool):
    """The connections of a client made by connect_ssh, each an SSH channel
    (_ChannelHTTPConnection). A connection idle in the pool for
    _TUNNEL_IDLE_TIMEOUT or longer is closed rather than reused, so no
    request is sent on a connection the node's HTTP server is closing."""

    ConnectionCls = _ChannelHTTPConnection

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        *,
        open_signer_channel: Callable[[Optional[float]], Any],
        **kwargs: Any,
    ):
        super().__init__(host, port, **kwargs)
        self.conn_kw["open_signer_channel"] = open_signer_channel

    def _get_conn(self, timeout: Optional[float] = None) -> Any:
        conn = cast(_ChannelHTTPConnection, super()._get_conn(timeout))
        idle_since = conn.idle_since
        conn.idle_since = None
        if (
            conn.sock is not None
            and idle_since is not None
            and time.monotonic() - idle_since >= _TUNNEL_IDLE_TIMEOUT
        ):
            conn.close()
        return conn

    def _put_conn(self, conn: Any) -> None:
        if conn is not None:
            # Concurrent requests open more channels than the pool keeps;
            # an extra one is closed on return, without urllib3's "pool is
            # full" warning, which is expected here.
            if self.pool is not None and self.pool.full():
                conn.close()
                return
            conn.idle_since = time.monotonic()
        super()._put_conn(conn)


class _ChannelAdapter(requests.adapters.HTTPAdapter):
    """Carries the requests of a client made by connect_ssh to the signer,
    each connection an SSH channel opened in process. Mounted for the
    tunnel's placeholder base URL only, with the default adapter's retries
    and two idle connections; a proxy is never used."""

    def __init__(self, open_signer_channel: Callable[[Optional[float]], Any]):
        # Set first: the base constructor makes the pool manager.
        self._open_signer_channel = open_signer_channel
        # An idle connection holds one of the node's API connection slots,
        # which every client shares: keep as few as Go's transport does.
        # More may be open at once; the extra ones close after use.
        super().__init__(pool_maxsize=2)

    def init_poolmanager(
        self,
        connections: int,
        maxsize: int,
        block: bool = requests.adapters.DEFAULT_POOLBLOCK,
        **pool_kwargs: Any,
    ) -> None:
        super().init_poolmanager(connections, maxsize, block, **pool_kwargs)
        # Only http: the placeholder base URL is the only one mounted here.
        self.poolmanager.pool_classes_by_scheme = {
            "http": cast(
                Any,
                functools.partial(
                    _ChannelConnectionPool, open_signer_channel=self._open_signer_channel
                ),
            )
        }

    def send(
        self,
        request: requests.PreparedRequest,
        stream: bool = False,
        timeout: Any = None,
        verify: Any = True,
        cert: Any = None,
        proxies: Optional[Mapping[str, str]] = None,
    ) -> requests.Response:
        # The request goes over the SSH connection: an environment proxy
        # setting would send it elsewhere, and a proxy credential requests
        # adds on a redirect is not the signer's.
        request.headers.pop("Proxy-Authorization", None)
        return super().send(
            request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=None
        )


@dataclass
class _SendOptions:
    """The options of send_prepared and its conveniences."""

    no_wait: bool = False
    wait_rounds: int = 0
    refresh_validity: bool = False
    cosigner_client: Optional["SignerClient"] = None
    cosigner_component_key: str = ""
    cosigner_resolver: Optional[Any] = None

    def __post_init__(self) -> None:
        self.wait_rounds = _require_uint(self.wait_rounds, "wait_rounds")


class SignerClient:
    """
    Client for apsigner signing service.

    Use class methods to create:
        # From config (recommended)
        client = SignerClient.from_env()

        # Explicit SSH tunnel, authenticated by the enrolled client key
        client = SignerClient.connect_ssh(
            host="signer.example.com",
            ssh_key_path="~/aplane/apclient/.ssh/id_ed25519",
            known_hosts_path="~/aplane/apclient/.ssh/known_hosts",
        )

        # Sign transactions
        signed_txn = client.sign_transaction(txn)

        # Close when done (important for SSH)
        client.close()

    Or use as context manager:
        with SignerClient.connect_ssh(...) as client:
            signed_txn = client.sign_transaction(txn)
    """

    def __init__(
        self,
        base_url: str,
        timeout: Optional[int] = None,
        tunnel: Optional[Any] = None,
        max_fee_increase: Optional[int] = None,
    ):
        """
        Initialize signer client (use class methods instead).

        A client made by connect_ssh or from_env is given an SSH tunnel,
        which the signer authenticated by the client's enrolled key, and a
        placeholder base_url: each of its HTTP connections is an SSH channel
        on that tunnel, and nothing listens locally. The client itself
        carries no credential. A client made directly with no tunnel sends
        plain HTTP to base_url, which must then be the end of a connection
        to the signer that the caller owns.

        Args:
            base_url: HTTP endpoint (set automatically by class methods)
            timeout: Optional explicit request timeout in seconds. If omitted,
                endpoint-specific defaults are used.
            tunnel: SSH tunnel instance (managed internally); with one, the
                requests to the placeholder base URL go over its channels
            max_fee_increase: Optional ceiling, in microAlgos, on the total fee
                the signer may add to a request. Every sign, plan and simulate
                call through this client fails and returns nothing when the
                signer's fee raises across the request's positions add up to
                more than this. On a sign or simulate call the signer has
                already answered by then; its signature is discarded. Each request is
                held to the ceiling in force when it started. Any integral
                value is accepted. Zero means the signer may not raise
                any fee. There is no default: None accepts a reported raise of
                any size. Also settable as the ``max_fee_increase`` attribute.
        """
        if not base_url:
            raise SignerError("base_url is required")
        self.max_fee_increase = max_fee_increase
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout if timeout and timeout > 0 else None
        self._tunnel = tunnel
        self.session = requests.Session()
        # Set by close().
        self._closed = False
        self._key_cache: Dict[str, KeyInfo] = {}  # Cache key info by address
        self._key_cache_revision: Optional[int] = None
        self._approval_wait_seconds: Optional[int] = None
        self._approval_wait_fetched_at: Optional[float] = None
        self._approval_wait_known = False
        # Set by from_env: the endpoint registry it read and the connection
        # options it was given, from which a cosigned send that names no
        # cosigner finds one (_default_cosigner_resolver).
        self._endpoint_registry: Optional[ClientEndpointRegistry] = None
        self._cosigner_connection: Dict[str, Any] = {}
        self._cosigner_resolver: Optional[EndpointCosignerResolver] = None
        self._cosigner_resolver_lock = threading.Lock()

    @property
    def session(self) -> requests.Session:
        """The requests session every signer call goes through. On a client
        connected with connect_ssh or from_env, a session set here gets the
        tunnel's channel adapter mounted and redirects refused, so its
        requests never leave the SSH connection."""
        return self._session

    @session.setter
    def session(self, session: requests.Session) -> None:
        tunnel = getattr(self, "_tunnel", None)
        if tunnel is not None:
            session.mount(f"{_TUNNEL_BASE_URL}/", _ChannelAdapter(tunnel.open_channel))
            # A redirect would be followed through requests' default
            # adapter, off the tunnel; the signer never sends one.
            session.max_redirects = 0
        if not hasattr(self, "_default_session"):
            self._default_session = session
        self._session = session

    @session.deleter
    def session(self) -> None:
        # Puts back the session the client was made with, as
        # mock.patch.object(client, "session") expects on exit.
        self._session = self._default_session

    @property
    def max_fee_increase(self) -> Optional[int]:
        """Ceiling, in microAlgos, on the signer's total fee increase; None is unbounded."""
        return self._max_fee_increase

    @max_fee_increase.setter
    def max_fee_increase(self, value: Optional[int]) -> None:
        self._max_fee_increase = _check_max_fee_increase(value)

    @classmethod
    def connect_ssh(
        cls,
        host: str,
        ssh_key_path: str,
        ssh_port: int = DEFAULT_SSH_PORT,
        timeout: Optional[int] = None,
        known_hosts_path: str = "",
        trust_on_first_use: bool = False,
        ssh_setup_timeout: float = DEFAULT_SSH_SETUP_TIMEOUT,
        max_fee_increase: Optional[int] = None,
    ) -> "SignerClient":
        """
        Connect to remote apsigner via SSH tunnel.

        Opens an authenticated SSH connection to the remote host and carries
        each HTTP connection to the signer's REST API over an SSH channel of
        its own on it, opened in process. Nothing listens on a local port, so
        no other process on the machine can send requests through the
        client's connection. The enrolled client key is the only credential;
        a key the signer has not enrolled fails the handshake with
        AuthenticationError (enroll it with request_enrollment first).

        There is no port argument for the REST API: the signer's SSH server
        forwards every channel to its own REST listener.

        Args:
            host: Remote host running apsigner
            ssh_key_path: Path to the APlane client SSH private key
            ssh_port: SSH port on remote (default: 1127)
            timeout: Optional explicit request timeout in seconds
            known_hosts_path: Path to known_hosts file for host key verification (required)
            trust_on_first_use: If true, auto-trust unknown host keys (default: false)
            ssh_setup_timeout: Maximum seconds for TCP connection and SSH authentication
            max_fee_increase: Optional ceiling, in microAlgos, on the total fee
                the signer may add to a request (see SignerClient). No default.

        Returns:
            SignerClient instance with active SSH tunnel

        Raises:
            SignerError: If paramiko is not installed or known_hosts_path is empty
            SignerUnavailableError: If SSH connection fails
        """
        import os

        # Checked here so a bad value is refused before any connection is
        # attempted; the constructor is the one place that sets it.
        fee_ceiling = _check_max_fee_increase(max_fee_increase)
        ssh_key_path = os.path.expanduser(ssh_key_path)
        known_hosts_path = os.path.expanduser(known_hosts_path)

        # The call's time limit, when there is one, bounds the setup too.
        remaining = _time_remaining()
        if remaining is not None:
            if remaining <= 0:
                raise _time_limit_error("before the SSH connection was opened")
            if isinstance(ssh_setup_timeout, (int, float)) and not isinstance(
                ssh_setup_timeout, bool
            ):
                ssh_setup_timeout = min(ssh_setup_timeout, remaining)

        try:
            tunnel = _SSHTunnel(
                ssh_host=host,
                ssh_port=ssh_port,
                ssh_pkey_path=ssh_key_path,
                known_hosts_path=known_hosts_path,
                trust_on_first_use=trust_on_first_use,
                setup_timeout=ssh_setup_timeout,
            )
            tunnel.start()
        except SignerError:
            raise
        except Exception as e:
            raise SignerUnavailableError(f"SSH tunnel failed: {e}")

        # Requests name a placeholder host; each connection is a channel on
        # the tunnel.
        client = cls(_TUNNEL_BASE_URL, timeout, tunnel=tunnel, max_fee_increase=fee_ceiling)

        # Verify connection
        if not client.health():
            client.close()
            raise SignerUnavailableError(
                "Connected via SSH but signer not responding"
            )

        return client

    @classmethod
    def from_env(
        cls,
        data_dir: Optional[str] = None,
        timeout: Optional[int] = None,
        endpoint: Optional[str] = None,
        trust_on_first_use: bool = False,
        ssh_setup_timeout: float = DEFAULT_SSH_SETUP_TIMEOUT,
        max_fee_increase: Optional[int] = None,
    ) -> "SignerClient":
        """
        Connect using the endpoint registry from a data directory.

        Data directory contents:
            - endpoints.yaml: Signer and cosigner routing
            - .ssh/id_ed25519: SSH key, the client's credential

        Args:
            data_dir: Client data directory. Required unless APCLIENT_DATA
                environment variable is set.
            timeout: Optional explicit request timeout in seconds
            endpoint: Optional signer or cosigner endpoint alias
            trust_on_first_use: Explicitly trust an unknown SSH host key
            ssh_setup_timeout: Maximum seconds for TCP connection and SSH authentication
            max_fee_increase: Optional ceiling, in microAlgos, on the total fee
                the signer may add to a request (see SignerClient). No default.

        Returns:
            SignerClient instance

        Raises:
            SignerError: if neither data_dir nor APCLIENT_DATA is set

        Example:
            # Reads APCLIENT_DATA from environment
            client = SignerClient.from_env()

            # Or pass explicitly
            client = SignerClient.from_env(data_dir="/custom/path")
        """
        data_dir = _resolve_data_dir(data_dir)

        load_config(data_dir)
        registry = load_client_endpoint_registry(data_dir)
        _, selected = resolve_client_endpoint(registry, endpoint)

        host, ssh_port = client_endpoint_ssh_host_port(selected)
        if not os.path.exists(selected.identity_file):
            raise SignerError(f"SSH key not found at {selected.identity_file}")
        client = cls.connect_ssh(
            host=host,
            ssh_key_path=selected.identity_file,
            ssh_port=ssh_port,
            timeout=timeout,
            known_hosts_path=selected.known_hosts_path,
            trust_on_first_use=trust_on_first_use,
            ssh_setup_timeout=ssh_setup_timeout,
            max_fee_increase=max_fee_increase,
        )
        client._endpoint_registry = registry
        client._cosigner_connection = {
            "timeout": timeout,
            "trust_on_first_use": trust_on_first_use,
            "ssh_setup_timeout": ssh_setup_timeout,
        }
        return client

    def _default_cosigner_resolver(self) -> Optional["EndpointCosignerResolver"]:
        """The resolver a cosigned send uses when it is given no cosigner:
        an EndpointCosignerResolver over the endpoint registry from_env read,
        with the connection options from_env was given. It is made on first
        use and closed with this client. None for a client not made from a
        data directory, and once this client is closed: none is made again,
        so a closed client opens no cosigner connections."""
        with self._cosigner_resolver_lock:
            if self._endpoint_registry is None or self._closed:
                return None
            if self._cosigner_resolver is None:
                self._cosigner_resolver = EndpointCosignerResolver(
                    registry=self._endpoint_registry, **self._cosigner_connection
                )
            return self._cosigner_resolver

    def close(self):
        """Close the client and any SSH tunnel, and the connections to
        cosigners it found from its endpoint registry."""
        with self._cosigner_resolver_lock:
            self._closed = True
            # Without the registry no default resolver is made again.
            self._endpoint_registry = None
            resolver, self._cosigner_resolver = self._cosigner_resolver, None
        if resolver is not None:
            resolver.close()
        # The pooled connections first, then the tunnel, which closes any
        # channel still open and the SSH transport.
        try:
            self.session.close()
        except Exception:
            pass
        if self._tunnel:
            try:
                self._tunnel.stop()
            except Exception:
                pass
            self._tunnel = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def _timeout_for(self, default_timeout: float) -> float:
        """A request's timeout: the endpoint's default, or the client's
        timeout when shorter, cut to what remains of the call's time limit.
        A time limit that has passed raises SendTimeoutError before anything
        is sent."""
        timeout = default_timeout
        if self.timeout and self.timeout < default_timeout:
            timeout = self.timeout
        return _bounded_timeout(timeout, "before the request was sent")

    def health(self) -> bool:
        """Check if signer is healthy and reachable."""
        try:
            resp = self.session.get(
                f"{self.base_url}/health", timeout=self._timeout_for(HEALTH_TIMEOUT)
            )
            return resp.status_code == 200
        except (requests.RequestException, SendTimeoutError):
            return False

    def get_status(self) -> StatusResponse:
        """
        Fetch authenticated signer status and keyset revision.

        /status is authenticated but does not require unlock. A locked state
        in a 200 response is returned as normal data.
        """
        try:
            resp = self.session.get(
                f"{self.base_url}/status", timeout=self._timeout_for(STATUS_TIMEOUT)
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 503:
            raise SignerUnavailableError(self._error_message(resp, "Signer unavailable"))

        if resp.status_code != 200:
            raise self._signer_http_error(
                resp,
                f"Failed to get signer status: HTTP {resp.status_code}",
            )

        data = _read_answer(resp, _STATUS_RESPONSE_SHAPE, "status")
        status = StatusResponse(
            node_role=data["node_role"],
            role=data["role"],
            agent_changes=data["agent_changes"],
            state=data["state"],
            signer_locked=data["signer_locked"],
            key_count=data["key_count"],
            keyset_revision=data["keyset_revision"],
            build_version=data["build_version"],
            approval_wait_seconds=data["approval_wait_seconds"],
            warnings=list(data["warnings"]),
            notes=list(data["notes"]),
            rotating=[
                RotatingAccountStatus(
                    **dict({"account": ""}, **_declared_fields(RotatingAccountStatus, entry))
                )
                for entry in data["rotating"]
            ],
        )
        self._cache_approval_wait(status.approval_wait_seconds)
        return status

    def _cache_approval_wait(self, seconds: int) -> None:
        self._approval_wait_seconds = (
            seconds if seconds > 0 and seconds <= MAX_DISCOVERED_APPROVAL_WAIT else None
        )
        self._approval_wait_fetched_at = time.monotonic()
        self._approval_wait_known = True

    def _cached_approval_wait(self) -> Optional[int]:
        if (
            not self._approval_wait_known
            or not self._approval_wait_seconds
            or self._approval_wait_fetched_at is None
        ):
            return None
        if time.monotonic() - self._approval_wait_fetched_at > APPROVAL_WAIT_REFRESH:
            return None
        return self._approval_wait_seconds

    def _needs_approval_wait_discovery(self) -> bool:
        if not self._approval_wait_known or self._approval_wait_fetched_at is None:
            return True
        return time.monotonic() - self._approval_wait_fetched_at > APPROVAL_WAIT_REFRESH

    def _discover_approval_wait(self) -> None:
        if not self._needs_approval_wait_discovery():
            return
        try:
            self.get_status()
        except SignerError:
            # /status discovery failure must not fail /sign; use fallback.
            pass

    def _sign_request_timeout(self) -> float:
        wait = self._cached_approval_wait()
        default = wait + SIGN_APPROVAL_SLACK if wait is not None else DEFAULT_SIGN_REQUEST_TIMEOUT
        return self._timeout_for(default)

    def list_keys(self, refresh: bool = False) -> List[KeyInfo]:
        """
        List available signing keys.

        Args:
            refresh: If True, bypass cache and fetch fresh data

        Returns:
            List of KeyInfo with address, key_type, etc.
        """
        if not refresh and self._key_cache:
            return list(self._key_cache.values())

        try:
            resp = self.session.get(
                f"{self.base_url}/keys", timeout=self._timeout_for(INVENTORY_TIMEOUT)
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code != 200:
            raise self._signer_http_error(resp, f"Failed to list keys: HTTP {resp.status_code}")

        data = _read_answer(resp, _KEYS_RESPONSE_SHAPE, "keys")
        for index, k in enumerate(data["keys"]):
            # An address spelled other than canonically would be another
            # account to every lookup, so a list holding one is refused, as
            # the Go and TypeScript SDKs refuse it. Every other string is kept
            # exactly as sent: a witness key's record carries its Witness Key
            # ID there, which is not an address, and is only ever matched by
            # an exact lookup.
            address = k.get("address", "")
            canonical = _canonical_address(address)
            if canonical is not None and canonical != address:
                raise SignerError(
                    f'signer key list refused: key {index} address "{address}" is a '
                    f"non-canonical spelling of address {canonical}"
                )
        records = [
            KeyInfo(
                address=k.get("address", ""),
                key_type=k.get("key_type", ""),
                public_key_hex=k.get("public_key_hex", ""),
                authorization_kind=k.get("authorization_kind", ""),
                signing_flow=k.get("signing_flow", ""),
                cosigner_component_key_type=k.get("cosigner_component_key_type", ""),
                logic_sig_resources=_parse_lsig_resource_profile(k.get("logic_sig_resources")),
                is_generic_lsig=k.get("is_generic_lsig", False),
                is_witness_key=k.get("is_witness_key", False),
                host=_parse_host(k.get("host")),
                signing_args=_parse_runtime_args(k.get("signing_args")),
                # Read by its shape, parameters left out is {}: none.
                parameters=k.get("parameters") or None,
                template_provenance_status=k.get("template_provenance_status", ""),
                template_provenance_note=k.get("template_provenance_note", ""),
                valid_rekey_target=k.get("valid_rekey_target", False),
                label=k.get("label", ""),
                generated_by=k.get("generated_by", ""),
            )
            for k in data["keys"]
        ]

        self._key_cache.clear()
        self._key_cache_revision = None
        for key_info in records:
            # One record per address. Should the signer list an address
            # twice, the first spendable row is the one kept, the row
            # _find_spendable_key picks from the list itself, so a lookup
            # answers the same from a fresh list and from the cache.
            kept = self._key_cache.get(key_info.address)
            if kept is not None and (not kept.is_witness_key or key_info.is_witness_key):
                continue
            self._key_cache[key_info.address] = key_info

        return records

    def list_keys_if_keyset_changed(self) -> List[KeyInfo]:
        """
        Return cached keys when /status.keyset_revision is unchanged.

        This is the SDK-facing cache invalidation contract for preparation
        helpers that need fresh signer inventory before deciding signability.
        """
        status = self.get_status()
        if status.signer_locked:
            raise SignerUnavailableError("signer is locked")
        if (
            self._key_cache
            and self._key_cache_revision is not None
            and self._key_cache_revision == status.keyset_revision
        ):
            return list(self._key_cache.values())

        keys = self.list_keys(refresh=True)
        self._key_cache_revision = status.keyset_revision
        return keys

    def get_key_info(self, address: str) -> Optional[KeyInfo]:
        """
        Get key info for a specific address.

        Args:
            address: The Algorand address to look up

        Returns:
            KeyInfo if found, None otherwise
        """
        if address not in self._key_cache:
            self.list_keys(refresh=True)
        return self._key_cache.get(address)

    def resolve_auth_address(
        self,
        address: str,
        account_info_lookup: Callable[[str], Any],
    ) -> ResolvedAuthAddress:
        """
        Resolve sender -> effective signer and verify signer key ownership.

        account_info_lookup is usually algod_client.account_info. It may return
        a dict/object containing auth-addr/auth_addr/authAddr, or a string auth
        address. Empty auth address means the account signs for itself.
        """
        if account_info_lookup is None:
            raise ValueError("account_info_lookup is required")
        # The signer lists addresses canonically, and the Go SDK refuses any
        # other spelling; one that differs would not be the account it names.
        _refuse_alternate_spelling(address, "address")

        try:
            account_info = account_info_lookup(address)
        except Exception as e:
            raise SignerError(f"failed to query account info: {e}") from e

        return self._resolve_auth(address, account_info, self.list_keys_if_keyset_changed())

    def _resolve_auth(
        self, address: str, account_info: Any, keys: List[KeyInfo]
    ) -> ResolvedAuthAddress:
        """resolve_auth_address from an account read and a key list the
        caller already has, so a call that resolves several senders reads
        each once. The caller has refused another spelling of ``address``."""
        # The chain's answer is compared in canonical form.
        auth_addr = _address_key(_extract_auth_address(account_info))
        signing_addr = address
        if auth_addr and auth_addr != address:
            signing_addr = auth_addr

        # A rotating account is authorized by its current stage, which the
        # signer derives from the account's key and never lists. The signer
        # holds the account itself and signs for it at any stage. One
        # exception: a rotating account rekeyed to an ordinary key the signer
        # holds has left rotation, and that key signs for it like any rekey.
        own = _find_spendable_key(keys, address)
        left_rotation = (
            signing_addr != address and _find_spendable_key(keys, signing_addr) is not None
        )
        if own is not None and own.signing_flow == SIGNING_FLOW_ROTATING1 and not left_rotation:
            return ResolvedAuthAddress(
                address=address,
                auth_address=address,
                is_rekeyed=False,
                key_info=own,
                chain_auth_address=auth_addr if auth_addr != address else "",
            )

        key_info = _find_spendable_key(keys, signing_addr)
        if key_info is None:
            if signing_addr == address:
                raise KeyNotFoundError(f"{address} is not available for signing")
            raise KeyNotFoundError(
                f"account is rekeyed to {auth_addr} but that address is not signable"
            )

        return ResolvedAuthAddress(
            address=address,
            auth_address=signing_addr,
            is_rekeyed=signing_addr != address,
            key_info=key_info,
            chain_auth_address=signing_addr if signing_addr != address else "",
        )

    def _fit_rotating_window(self, txn: transaction.Transaction, sender: str) -> None:
        """Shorten a rotating sender's validity window to what its stage
        program accepts, so every prepare_* helper builds a transaction a
        rotating account can send.

        It is called after resolve_auth_address, whose inventory read it
        reuses: it asks the signer nothing, so it reports no signer failure.
        """
        own = _find_spendable_key(list(self._key_cache.values()), sender)
        if own is None or own.signing_flow != SIGNING_FLOW_ROTATING1:
            return
        if txn.last_valid_round - txn.first_valid_round > ROTATING_MAX_VALIDITY_WINDOW:
            txn.last_valid_round = txn.first_valid_round + ROTATING_MAX_VALIDITY_WINDOW

    def prepare_payment(
        self,
        algod_client: Any,
        *,
        sender: str,
        receiver: str,
        amount: int,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared ALGO payment transaction.

        ``amount`` and ``fee`` are in microAlgos. A set ``fee`` is the flat fee
        the transaction pays.
        """
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not sender:
            raise ValueError("sender is required")
        if not receiver:
            raise ValueError("receiver is required")
        _require_canonical_address(sender, "sender")
        _require_canonical_address(receiver, "receiver")
        amount = _require_uint(amount, "amount")

        params = algod_client.suggested_params()
        _apply_prep_fee(params, fee)

        sender_info = algod_client.account_info(sender)
        txn = transaction.PaymentTxn(
            sender=sender,
            sp=params,
            receiver=receiver,
            amt=amount,
            note=note,
        )
        txn_fee = int(getattr(txn, "fee", 0))
        available = _account_amount(sender_info) - _account_min_balance(sender_info)
        required = amount + txn_fee
        if available < required:
            raise SignerError(f"insufficient funds: available {available}, required {required}")

        resolved = self.resolve_auth_address(sender, lambda _: sender_info)
        self._fit_rotating_window(txn, sender)
        return PreparedTransaction(
            transaction=txn,
            auth_address=resolved.auth_address,
            checks=[
                PreparedCheck(
                    name="payment_balance",
                    status="ok",
                    data={
                        "amount": amount,
                        "fee": txn_fee,
                        "available": available,
                    },
                ),
                _spendable_algo_check(sender_info),
            ],
        )

    def prepare_asa_transfer(
        self,
        algod_client: Any,
        *,
        sender: str,
        receiver: str,
        asset_id: int,
        amount: int,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared ASA transfer transaction.

        ``amount`` is in the asset's base units, not adjusted for its
        decimals. ``fee`` is in microAlgos.
        """
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not sender:
            raise ValueError("sender is required")
        if not receiver:
            raise ValueError("receiver is required")
        _require_canonical_address(sender, "sender")
        _require_canonical_address(receiver, "receiver")
        if asset_id is None:
            raise ValueError("asset_id is required")
        asset_id = _require_uint(asset_id, "asset_id", positive=True)
        amount = _require_uint(amount, "amount")

        params = algod_client.suggested_params()
        _apply_prep_fee(params, fee)

        sender_info = algod_client.account_info(sender)
        receiver_info = algod_client.account_info(receiver)
        sender_holding = _account_asset_holding(sender_info, asset_id)
        if sender_holding is None:
            raise SignerError(f"sender is not opted into asset {asset_id}")
        sender_amount = _asset_holding_amount(sender_holding)
        if sender_amount < amount:
            raise SignerError(
                f"insufficient asset balance: available {sender_amount}, required {amount}"
            )
        if _account_asset_holding(receiver_info, asset_id) is None:
            raise SignerError(f"receiver is not opted into asset {asset_id}")

        txn = transaction.AssetTransferTxn(
            sender=sender,
            sp=params,
            receiver=receiver,
            amt=amount,
            index=asset_id,
            note=note,
        )

        # An asset transfer moves no ALGO but pays its fee from the sender's.
        txn_fee = int(txn.fee)
        available = _spendable_algo(sender_info)
        if available < txn_fee:
            raise SignerError(
                f"insufficient funds for asset transfer fee: available {available}, fee {txn_fee}"
            )

        resolved = self.resolve_auth_address(sender, lambda _: sender_info)
        self._fit_rotating_window(txn, sender)
        return PreparedTransaction(
            transaction=txn,
            auth_address=resolved.auth_address,
            checks=[
                PreparedCheck(
                    name="asa_transfer",
                    status="ok",
                    data={
                        "asset_id": asset_id,
                        "amount": amount,
                        "balance": sender_amount,
                        "fee": txn_fee,
                    },
                ),
                _spendable_algo_check(sender_info),
            ],
        )

    def prepare_asa_opt_in(
        self,
        algod_client: Any,
        *,
        sender: str,
        asset_id: int,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared ASA opt-in transaction."""
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not sender:
            raise ValueError("sender is required")
        _require_canonical_address(sender, "sender")
        if asset_id is None:
            raise ValueError("asset_id is required")
        asset_id = _require_uint(asset_id, "asset_id", positive=True)

        params = algod_client.suggested_params()
        _apply_prep_fee(params, fee)

        sender_info = algod_client.account_info(sender)
        txn = transaction.AssetTransferTxn(
            sender=sender,
            sp=params,
            receiver=sender,
            amt=0,
            index=asset_id,
            note=note,
        )
        # The balance is checked against the fee the built transaction pays.
        # The suggested fee is per byte, usually zero, and would check nothing.
        checks = _asa_opt_in_checks(sender_info, asset_id, int(txn.fee))
        resolved = self.resolve_auth_address(sender, lambda _: sender_info)
        self._fit_rotating_window(txn, sender)
        return PreparedTransaction(
            transaction=txn,
            auth_address=resolved.auth_address,
            checks=checks,
        )

    def prepare_asa_opt_out(
        self,
        algod_client: Any,
        *,
        sender: str,
        asset_id: int,
        close_to: str,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared ASA opt-out transaction."""
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not sender:
            raise ValueError("sender is required")
        if not close_to:
            raise ValueError("close_to is required")
        _require_canonical_address(sender, "sender")
        _require_canonical_address(close_to, "close_to")
        if sender == close_to:
            raise ValueError("close_to must differ from sender")
        if asset_id is None:
            raise ValueError("asset_id is required")
        asset_id = _require_uint(asset_id, "asset_id", positive=True)

        params = algod_client.suggested_params()
        _apply_prep_fee(params, fee)

        sender_info = algod_client.account_info(sender)
        close_info = algod_client.account_info(close_to)
        checks = _asa_opt_out_checks(sender_info, close_info, asset_id, close_to)
        txn = transaction.AssetTransferTxn(
            sender=sender,
            sp=params,
            receiver=sender,
            amt=0,
            index=asset_id,
            close_assets_to=close_to,
            note=note,
        )
        resolved = self.resolve_auth_address(sender, lambda _: sender_info)
        self._fit_rotating_window(txn, sender)
        return PreparedTransaction(
            transaction=txn,
            auth_address=resolved.auth_address,
            checks=checks,
        )

    def prepare_account_close(
        self,
        algod_client: Any,
        *,
        sender: str,
        close_to: str,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared account close transaction."""
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not sender:
            raise ValueError("sender is required")
        if not close_to:
            raise ValueError("close_to is required")
        _require_canonical_address(sender, "sender")
        _require_canonical_address(close_to, "close_to")
        if sender == close_to:
            raise ValueError("close_to must differ from sender")

        params = algod_client.suggested_params()
        _apply_prep_fee(params, fee)

        sender_info = algod_client.account_info(sender)
        txn = transaction.PaymentTxn(
            sender=sender,
            sp=params,
            receiver=close_to,
            amt=0,
            close_remainder_to=close_to,
            note=note,
        )
        # Checked against the fee the built transaction pays, not the
        # suggested per-byte fee.
        checks = _account_close_checks(sender_info, int(txn.fee))
        resolved = self.resolve_auth_address(sender, lambda _: sender_info)
        self._fit_rotating_window(txn, sender)
        return PreparedTransaction(
            transaction=txn,
            auth_address=resolved.auth_address,
            checks=checks,
        )

    def prepare_rekey(
        self,
        algod_client: Any,
        *,
        sender: str,
        rekey_to: str,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared self-payment rekey transaction."""
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not sender:
            raise ValueError("sender is required")
        if not rekey_to:
            raise ValueError("rekey_to is required")
        _require_canonical_address(sender, "sender")
        _require_canonical_address(rekey_to, "rekey_to")

        params = algod_client.suggested_params()
        _apply_prep_fee(params, fee)

        sender_info = algod_client.account_info(sender)
        target_info = {"address": rekey_to}
        if rekey_to != sender:
            target_info = algod_client.account_info(rekey_to)
        checks = _rekey_checks(target_info, rekey_to)
        txn = transaction.PaymentTxn(
            sender=sender,
            sp=params,
            receiver=sender,
            amt=0,
            note=note,
            rekey_to=rekey_to,
        )
        resolved = self.resolve_auth_address(sender, lambda _: sender_info)
        self._fit_rotating_window(txn, sender)
        # Resolution just refreshed the inventory, so the cache answers for
        # the target without another round trip.
        target = None if rekey_to == sender else self._key_cache.get(rekey_to)
        if target is not None:
            _rekey_target_flow_check(rekey_to, target.signing_flow)
        return PreparedTransaction(
            transaction=txn,
            auth_address=resolved.auth_address,
            checks=checks,
        )

    def prepare_keyreg(
        self,
        algod_client: Any,
        *,
        sender: str,
        mode: str,
        votekey: Optional[str] = None,
        selkey: Optional[str] = None,
        votefst: Optional[int] = None,
        votelst: Optional[int] = None,
        votekd: Optional[int] = None,
        sprfkey: Optional[str] = None,
        incentive_eligible: bool = False,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared key registration transaction.

        ``mode`` is required. An ``"online"`` registration needs the vote,
        selection and state proof keys, the vote rounds and the key dilution;
        an ``"offline"`` one takes none of them and takes the account offline,
        which can register keys again later. A nonparticipating registration, which can never be
        undone, isn't offered, and apsigner refuses one.

        ``incentive_eligible`` asks for consensus incentive eligibility, on an
        online registration only. Unless the account is already eligible, the
        fee is raised to the 2 ALGO the protocol requires; an explicit lower
        ``fee`` is refused. An eligible account stays eligible and pays no
        extra fee.
        """
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not sender:
            raise ValueError("sender is required")
        _require_canonical_address(sender, "sender")
        votefst, votelst, votekd = (
            None if number is None else _require_uint(number, field_name)
            for field_name, number in (("votefst", votefst), ("votelst", votelst), ("votekd", votekd))
        )
        _validate_keyreg_params(
            mode=mode,
            votekey=votekey,
            selkey=selkey,
            votefst=votefst,
            votelst=votelst,
            votekd=votekd,
            sprfkey=sprfkey,
            incentive_eligible=incentive_eligible,
        )

        params = algod_client.suggested_params()
        _apply_prep_fee(params, fee)

        sender_info = algod_client.account_info(sender)
        txn: transaction.KeyregTxn
        if mode == "offline":
            # A keyless registration; nonpart is never set.
            txn = transaction.KeyregOfflineTxn(sender=sender, sp=params, note=note)
        else:
            txn = transaction.KeyregTxn(
                sender=sender,
                sp=params,
                votekey=votekey,
                selkey=selkey,
                votefst=votefst,
                votelst=votelst,
                votekd=votekd,
                sprfkey=sprfkey,
                note=note,
            )
        charge_incentive_fee = incentive_eligible and not _account_incentive_eligible(sender_info)
        if charge_incentive_fee and txn.fee < _INCENTIVE_ELIGIBILITY_FEE:
            if fee is not None:
                raise SignerError(
                    "incentive eligibility needs a keyreg fee of at least "
                    f"{_INCENTIVE_ELIGIBILITY_FEE} microAlgos, but fee is set to {fee}"
                )
            txn.fee = _INCENTIVE_ELIGIBILITY_FEE
        available = max(_account_amount(sender_info) - _account_min_balance(sender_info), 0)
        if available < txn.fee:
            raise SignerError(
                f"insufficient funds for keyreg fee: available {available}, fee {txn.fee}"
            )

        message = ""
        if charge_incentive_fee:
            message = "the 2 ALGO incentive eligibility fee is included"
        elif incentive_eligible:
            message = (
                "the account is already incentive eligible and stays eligible, "
                "so no 2 ALGO fee is added"
            )
        data: Dict[str, Any] = {"mode": mode}
        if mode == "online":
            data.update(
                vote_first=votefst or 0,
                vote_last=votelst or 0,
                vote_key_dilution=votekd or 0,
                incentive_eligible=incentive_eligible,
                incentive_fee_charged=charge_incentive_fee,
            )
        resolved = self.resolve_auth_address(sender, lambda _: sender_info)
        self._fit_rotating_window(txn, sender)
        return PreparedTransaction(
            transaction=txn,
            auth_address=resolved.auth_address,
            checks=[PreparedCheck(name="keyreg", status="ok", message=message, data=data)],
        )

    def prepare_app_call(
        self,
        algod_client: Any,
        *,
        sender: str,
        app_id: int,
        on_complete: Any = transaction.OnComplete.NoOpOC,
        app_args: Optional[List[bytes]] = None,
        accounts: Optional[List[str]] = None,
        foreign_apps: Optional[List[int]] = None,
        foreign_assets: Optional[List[int]] = None,
        boxes: Optional[List[Any]] = None,
        approval_program: Optional[bytes] = None,
        clear_program: Optional[bytes] = None,
        local_schema: Optional[transaction.StateSchema] = None,
        global_schema: Optional[transaction.StateSchema] = None,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared raw app-call transaction."""
        return self._prepare_app_call(
            algod_client,
            sender=sender,
            app_id=app_id,
            on_complete=on_complete,
            app_args=app_args,
            accounts=accounts,
            foreign_apps=foreign_apps,
            foreign_assets=foreign_assets,
            boxes=boxes,
            approval_program=approval_program,
            clear_program=clear_program,
            local_schema=local_schema,
            global_schema=global_schema,
            note=note,
            fee=fee,
            app_call_info={"mode": "raw"},
        )

    def prepare_abi_app_call(
        self,
        algod_client: Any,
        *,
        sender: str,
        app_id: int,
        method_signature: str,
        args: Optional[List[Any]] = None,
        on_complete: Any = transaction.OnComplete.NoOpOC,
        accounts: Optional[List[str]] = None,
        foreign_apps: Optional[List[int]] = None,
        foreign_assets: Optional[List[int]] = None,
        boxes: Optional[List[Any]] = None,
        approval_program: Optional[bytes] = None,
        clear_program: Optional[bytes] = None,
        local_schema: Optional[transaction.StateSchema] = None,
        global_schema: Optional[transaction.StateSchema] = None,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared ABI method-call transaction."""
        if not method_signature:
            raise ValueError("method_signature is required")
        # Checked before the arguments are encoded, so a bad sender, ID or
        # reference is reported as one and never reaches the encoder: an
        # account argument is resolved against the sender.
        if not sender:
            raise ValueError("sender is required")
        _require_canonical_address(sender, "sender")
        if app_id is None:
            raise ValueError("app_id is required")
        app_id = _require_uint(app_id, "app_id", positive=True)
        accounts = _require_account_references(accounts)
        foreign_apps, foreign_assets, boxes = _require_app_references(
            foreign_apps, foreign_assets, boxes
        )
        method = abi.Method.from_signature(method_signature)
        app_args, resolved_accounts, resolved_apps, resolved_assets = _encode_abi_method_args(
            method,
            list(args or []),
            sender,
            app_id,
            accounts,
            foreign_apps,
            foreign_assets,
        )
        return self._prepare_app_call(
            algod_client,
            sender=sender,
            app_id=app_id,
            on_complete=on_complete,
            app_args=app_args,
            accounts=resolved_accounts,
            foreign_apps=resolved_apps,
            foreign_assets=resolved_assets,
            boxes=boxes,
            approval_program=approval_program,
            clear_program=clear_program,
            local_schema=local_schema,
            global_schema=global_schema,
            note=note,
            fee=fee,
            app_call_info={"mode": "abi", "method": method.get_signature()},
        )

    def _prepare_app_call(
        self,
        algod_client: Any,
        *,
        sender: str,
        app_id: int,
        on_complete: Any,
        app_args: Optional[List[bytes]],
        accounts: Optional[List[str]],
        foreign_apps: Optional[List[int]],
        foreign_assets: Optional[List[int]],
        boxes: Optional[List[Any]],
        approval_program: Optional[bytes],
        clear_program: Optional[bytes],
        local_schema: Optional[transaction.StateSchema],
        global_schema: Optional[transaction.StateSchema],
        note: Optional[bytes],
        fee: Optional[int],
        app_call_info: Dict[str, str],
    ) -> PreparedTransaction:
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not sender:
            raise ValueError("sender is required")
        _require_canonical_address(sender, "sender")
        if app_id is None:
            raise ValueError("app_id is required")
        app_id = _require_uint(app_id, "app_id", positive=True)
        accounts = _require_account_references(accounts)
        foreign_apps, foreign_assets, boxes = _require_app_references(
            foreign_apps, foreign_assets, boxes
        )
        on_complete = _require_on_complete(on_complete)
        local_schema = _require_state_schema(local_schema, "local_schema")
        global_schema = _require_state_schema(global_schema, "global_schema")

        params = algod_client.suggested_params()
        _apply_prep_fee(params, fee)

        sender_info = algod_client.account_info(sender)
        txn = transaction.ApplicationCallTxn(
            sender=sender,
            sp=params,
            index=app_id,
            on_complete=on_complete,
            app_args=app_args,
            accounts=accounts,
            foreign_apps=foreign_apps,
            foreign_assets=foreign_assets,
            note=note,
            boxes=boxes,
            approval_program=approval_program,
            clear_program=clear_program,
            local_schema=local_schema,
            global_schema=global_schema,
        )

        resolved = self.resolve_auth_address(sender, lambda _: sender_info)
        self._fit_rotating_window(txn, sender)
        return PreparedTransaction(
            transaction=txn,
            auth_address=resolved.auth_address,
            app_call_info=app_call_info,
            checks=_app_call_checks(
                app_id,
                on_complete,
                app_args,
                accounts,
                foreign_apps,
                foreign_assets,
                boxes,
                app_call_info,
            ),
        )

    def prepare_app_deploy(
        self,
        algod_client: Any,
        *,
        sender: str,
        approval_program: bytes,
        clear_program: bytes,
        global_schema: Optional[transaction.StateSchema] = None,
        local_schema: Optional[transaction.StateSchema] = None,
        extra_pages: Optional[int] = 0,
        app_args: Optional[List[bytes]] = None,
        accounts: Optional[List[str]] = None,
        foreign_apps: Optional[List[int]] = None,
        foreign_assets: Optional[List[int]] = None,
        boxes: Optional[List[Any]] = None,
        opt_in: bool = False,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
    ) -> PreparedTransaction:
        """Build a prepared application create transaction."""
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not sender:
            raise ValueError("sender is required")
        _require_canonical_address(sender, "sender")
        if not approval_program:
            raise ValueError("approval_program is required")
        if not clear_program:
            raise ValueError("clear_program is required")
        # None is "the default", as for the schemas: no extra pages.
        extra_pages = 0 if extra_pages is None else _require_uint(extra_pages, "extra_pages")
        accounts = _require_account_references(accounts)
        foreign_apps, foreign_assets, boxes = _require_app_references(
            foreign_apps, foreign_assets, boxes
        )
        global_schema = _require_state_schema(global_schema, "global_schema")
        local_schema = _require_state_schema(local_schema, "local_schema")

        params = algod_client.suggested_params()
        _apply_prep_fee(params, fee)

        sender_info = algod_client.account_info(sender)
        txn = transaction.ApplicationCreateTxn(
            sender=sender,
            sp=params,
            on_complete=transaction.OnComplete.OptInOC if opt_in else transaction.OnComplete.NoOpOC,
            approval_program=approval_program,
            clear_program=clear_program,
            global_schema=global_schema or transaction.StateSchema(0, 0),
            local_schema=local_schema or transaction.StateSchema(0, 0),
            app_args=app_args,
            accounts=accounts,
            foreign_apps=foreign_apps,
            foreign_assets=foreign_assets,
            note=note,
            extra_pages=extra_pages,
            boxes=boxes,
        )
        resolved = self.resolve_auth_address(sender, lambda _: sender_info)
        self._fit_rotating_window(txn, sender)
        return PreparedTransaction(
            transaction=txn,
            auth_address=resolved.auth_address,
            app_call_info={"mode": "raw"},
            checks=[
                PreparedCheck(
                    name="app_deploy",
                    status="ok",
                    data={
                        "extra_pages": extra_pages,
                        "approval_program_len": len(approval_program),
                        "clear_program_len": len(clear_program),
                        "opt_in": opt_in,
                    },
                )
            ],
        )

    def prepare_sweep_group(
        self,
        algod_client: Any,
        *,
        asa_transfers: Optional[List[Dict[str, Any]]] = None,
        payments: Optional[List[Dict[str, Any]]] = None,
    ) -> PreparedGroup:
        """Build a sweep group from normalized ASA transfers and payments."""
        asa_transfers = asa_transfers or []
        payments = payments or []
        if not asa_transfers and not payments:
            raise ValueError("sweep group must not be empty")
        prepared: List[PreparedTransaction] = []
        for index, transfer in enumerate(asa_transfers):
            try:
                prepared.append(self.prepare_asa_transfer(algod_client, **transfer))
            except Exception as e:
                raise SignerError(f"ASA transfer {index}: {e}") from e
        for index, payment in enumerate(payments):
            try:
                prepared.append(self.prepare_payment(algod_client, **payment))
            except Exception as e:
                raise SignerError(f"payment {index}: {e}") from e

        checks = [
            PreparedCheck(
                name="sweep_group",
                status="ok",
                data={
                    "asa_transfer_count": len(asa_transfers),
                    "payment_count": len(payments),
                },
            )
        ]
        if asa_transfers:
            checks.append(_validate_asa_transfer_group(prepared[: len(asa_transfers)]))
        checks.append(_validate_group_algo_balance(prepared))
        return PreparedGroup(prepared, checks=checks)

    def prepare_payment_group(
        self,
        algod_client: Any,
        payments: List[Dict[str, Any]],
    ) -> PreparedGroup:
        """Build an ordered group of prepared ALGO payment transactions."""
        if not payments:
            raise ValueError("payments must not be empty")
        prepared = []
        for index, payment in enumerate(payments):
            try:
                prepared.append(self.prepare_payment(algod_client, **payment))
            except Exception as e:
                raise SignerError(f"payment {index}: {e}") from e
        group_checks = [
            PreparedCheck(
                name="payment_group",
                status="ok",
                data={"count": len(payments)},
            ),
            _validate_group_algo_balance(prepared),
        ]
        return PreparedGroup(
            prepared,
            checks=group_checks,
        )

    def prepare_asa_transfer_group(
        self,
        algod_client: Any,
        transfers: List[Dict[str, Any]],
    ) -> PreparedGroup:
        """Build an ordered group of prepared ASA transfer transactions."""
        if not transfers:
            raise ValueError("transfers must not be empty")
        prepared = []
        for index, transfer in enumerate(transfers):
            try:
                prepared.append(self.prepare_asa_transfer(algod_client, **transfer))
            except Exception as e:
                raise SignerError(f"ASA transfer {index}: {e}") from e
        group_checks = [
            PreparedCheck(
                name="asa_transfer_group",
                status="ok",
                data={"count": len(transfers)},
            ),
            _validate_asa_transfer_group(prepared),
            _validate_group_algo_balance(prepared),
        ]
        return PreparedGroup(
            prepared,
            checks=group_checks,
        )

    def prepare_payment_app_call_group(
        self,
        payment: PreparedTransaction,
        app_call: PreparedTransaction,
    ) -> PreparedGroup:
        """Return the payment-first group shape for payment plus app-call."""
        if payment.transaction is None:
            raise ValueError("payment transaction is required")
        if app_call.transaction is None:
            raise ValueError("app call transaction is required")
        return PreparedGroup(
            [payment, app_call],
            checks=[
                PreparedCheck(
                    name="payment_app_call_order",
                    status="ok",
                    data={"payment_index": 0, "app_call_index": 1},
                )
            ],
        )

    def list_key_types(self) -> List[KeyTypeInfo]:
        """
        List available key types supported by the signer.

        Returns:
            List of KeyTypeInfo describing each available key type
        """
        try:
            resp = self.session.get(
                f"{self.base_url}/keytypes", timeout=self._timeout_for(INVENTORY_TIMEOUT)
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code != 200:
            raise self._signer_http_error(
                resp,
                f"Failed to list key types: HTTP {resp.status_code}",
            )

        data = _read_answer(resp, _KEY_TYPES_RESPONSE_SHAPE, "key types")
        result = []
        for kt in data["key_types"]:
            creation_params = None
            if kt.get("creation_params"):
                creation_params = [
                    CreationParam(
                        name=p.get("name", ""),
                        label=p.get("label", ""),
                        description=p.get("description", ""),
                        param_type=p.get("type", ""),
                        required=p.get("required", False),
                        max_length=p.get("max_length", 0),
                        input_modes=[
                            InputModeInfo(
                                name=mode.get("name", ""),
                                label=mode.get("label", ""),
                                transform=mode.get("transform", ""),
                                byte_length=mode.get("byte_length", 0),
                                input_type=mode.get("input_type", ""),
                            )
                            for mode in p.get("input_modes") or []
                        ]
                        or None,
                        min_items=p.get("min_items", 0),
                        max_items=p.get("max_items", 0),
                        options=p.get("options") or None,
                        min=p.get("min"),
                        max=p.get("max"),
                        example=p.get("example", ""),
                        placeholder=p.get("placeholder", ""),
                        default=p.get("default", ""),
                    )
                    for p in kt["creation_params"]
                ]

            result.append(
                KeyTypeInfo(
                    key_type=kt.get("key_type", ""),
                    family=kt.get("family", ""),
                    display_name=kt.get("display_name", ""),
                    description=kt.get("description", ""),
                    authorization_kind=kt.get("authorization_kind", ""),
                    mnemonic_word_count=kt.get("mnemonic_word_count", 0),
                    mnemonic_import=kt.get("mnemonic_import", False),
                    mnemonic_scheme=kt.get("mnemonic_scheme", ""),
                    signing_flow=kt.get("signing_flow", ""),
                    cosigner_component_key_types=list(kt.get("cosigner_component_key_types") or []),
                    per_key_contract=kt.get("per_key_contract", False),
                    boundary_schema=kt.get("boundary_schema", ""),
                    host=_parse_host(
                        kt.get("host")
                    ),
                    valid_rekey_target=kt.get("valid_rekey_target", False),
                    creation_params=creation_params,
                    runtime_args=_parse_runtime_args(kt.get("runtime_args")),
                )
            )

        return result

    def list_cosigners(self) -> List[CosignerReference]:
        """
        List every cosigner reference the operator imported, whether or not
        an account uses it. A generation names one by its component_key_id in
        the "cosigner" parameter. Only an agent may list them: a client's
        request is refused with a SignerError whose code is
        ERR_CODE_FORBIDDEN.

        Returns:
            List of CosignerReference
        """
        try:
            resp = self.session.get(
                f"{self.base_url}/cosigners", timeout=self._timeout_for(INVENTORY_TIMEOUT)
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 403:
            raise self._forbidden_locked_error(resp)

        if resp.status_code != 200:
            raise self._signer_http_error(
                resp,
                f"Failed to list cosigners: HTTP {resp.status_code}",
            )

        data = _read_answer(resp, _COSIGNERS_RESPONSE_SHAPE, "cosigners")
        return [
            CosignerReference(
                name=item["name"],
                component_key_type=item["component_key_type"],
                component_key_id=item["component_key_id"],
            )
            for item in data["cosigners"]
        ]

    def get_policy_context(self) -> PolicyContext:
        """
        Read the context the node evaluates policy in: its role, rules
        version, networks and ASA set, with the digests a policy change names
        as its base. Only an agent may read it: a client's request is refused
        with a SignerError whose code is ERR_CODE_FORBIDDEN.

        Returns:
            PolicyContext
        """
        try:
            resp = self.session.get(
                f"{self.base_url}/policy/context", timeout=self._timeout_for(INVENTORY_TIMEOUT)
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 403:
            raise self._forbidden_locked_error(resp)

        if resp.status_code != 200:
            raise self._signer_http_error(
                resp,
                f"Failed to get policy context: HTTP {resp.status_code}",
            )

        data = _read_answer(resp, _POLICY_CONTEXT_RESPONSE_SHAPE, "policy context")
        return PolicyContext(
            node_role=data["node_role"],
            rules_version=data["rules_version"],
            networks=[
                PolicyNetwork(network=item["network"], genesis_hash=item["genesis_hash"])
                for item in data["networks"]
            ],
            assets=[
                PolicyAsset(
                    network=item["network"],
                    genesis_hash=item["genesis_hash"],
                    asset_id=item["asset_id"],
                    name=item["name"],
                    unit_name=item["unit_name"],
                    decimals=item["decimals"],
                    origin=item["origin"],
                )
                for item in data["assets"]
            ],
            context_sha256=data["context_sha256"],
            policy_set_sha256=data["policy_set_sha256"],
            snapshot_sha256=data["snapshot_sha256"],
        )

    def get_default_policy(self, snapshot: Optional[str] = None) -> PolicyDocument:
        """
        Read the node default policy document, which governs every key with
        no document of its own.

        Args:
            snapshot: Optional policy snapshot (a PolicyContext's
                snapshot_sha256) to pin the read to: when the node's policy
                has moved on it is refused with a SignerError whose code is
                ERR_CODE_POLICY_SNAPSHOT_CHANGED

        Returns:
            PolicyDocument with the document's exact text
        """
        return self._get_policy_document("/policy/default", snapshot)

    def get_key_policy(self, selector: str, snapshot: Optional[str] = None) -> PolicyDocument:
        """
        Read the policy document that governs a key the node holds: the key's
        own document, or the node default when it has none (source tells
        which). Only an agent may read it, and only for a key it generated:
        any other key is refused with ERR_CODE_FORBIDDEN, and a key the node
        does not hold with ERR_CODE_NOT_FOUND.

        Args:
            selector: The key's address on a signer, or its Witness Key ID on
                a cosigner
            snapshot: Optional policy snapshot to pin the read to, as in
                get_default_policy

        Returns:
            PolicyDocument with the document's exact text
        """
        if not selector:
            raise ValueError("selector is required")
        return self._get_policy_document(f"/policy/keys/{quote(selector, safe='')}", snapshot)

    def _get_policy_document(self, path: str, snapshot: Optional[str]) -> PolicyDocument:
        """The one read of /policy/default and /policy/keys/{selector}."""
        try:
            resp = self.session.get(
                f"{self.base_url}{path}",
                params={"snapshot": snapshot} if snapshot else None,
                timeout=self._timeout_for(INVENTORY_TIMEOUT),
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 403:
            raise self._forbidden_locked_error(resp)

        if resp.status_code != 200:
            raise self._signer_http_error(
                resp,
                f"Failed to get policy document: HTTP {resp.status_code}",
            )

        data = _read_answer(resp, _POLICY_DOCUMENT_RESPONSE_SHAPE, "policy document")
        return PolicyDocument(
            selector=data["selector"],
            source=data["source"],
            document=data["document"],
            sha256=data["sha256"],
            snapshot_sha256=data["snapshot_sha256"],
        )

    def lookup_asset(self, network: str, asset_id: int) -> AssetObservation:
        """
        Ask the node's own algod for the network about an asset the node's
        ASA set could add, and return what it reports. The node keeps
        nothing. An asset the set already has is refused with
        ERR_CODE_ASSET_IN_SET, one the algod does not have with
        ERR_CODE_NOT_FOUND, and a lookup past the caller's budget (20 a
        minute) with ERR_CODE_RATE_LIMITED, each a plain SignerError. Only an
        agent may look one up.

        Args:
            network: The network token, such as "testnet"
            asset_id: The asset's ID

        Returns:
            AssetObservation, whose total is a decimal string
        """
        asset_id = _require_uint(asset_id, "asset_id")
        try:
            # The signer bounds its read at 15 seconds; the inventory timeout
            # leaves room for the exchange around it.
            resp = self.session.post(
                f"{self.base_url}/assets/lookup",
                json={"network": network, "asset_id": asset_id},
                timeout=self._timeout_for(INVENTORY_TIMEOUT),
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 403:
            raise self._forbidden_locked_error(resp)

        if resp.status_code != 200:
            raise self._signer_http_error(resp, f"Asset lookup failed: HTTP {resp.status_code}")

        data = _read_answer(resp, _ASSET_LOOKUP_RESPONSE_SHAPE, "asset lookup")
        asset = data["asset"] if data["asset"] is not None else _zero_object(_ASSET_OBSERVATION_SHAPE)
        return AssetObservation(
            network=asset["network"],
            genesis_hash=asset["genesis_hash"],
            asset_id=asset["asset_id"],
            name=asset["name"],
            unit_name=asset["unit_name"],
            decimals=asset["decimals"],
            total=asset["total"],
            default_frozen=asset["default_frozen"],
            url=asset["url"],
            creator=asset["creator"],
            manager=asset["manager"],
            reserve=asset["reserve"],
            freeze=asset["freeze"],
            clawback=asset["clawback"],
        )

    def prepare_generate_key(
        self,
        key_type: str,
        parameters: Optional[Dict[str, str]] = None,
        label: Optional[str] = None,
    ) -> GeneratePreparation:
        """
        Ask the signer what generate_key with the same arguments would create,
        judged by the same rules, and create nothing. The answer has no
        address, and grants nothing: the generation repeats every check.

        Args:
            key_type: Type of key to generate (e.g., "native.ed25519", "aplane.falcon1024.v1")
            parameters: Optional creation parameters (type-specific)
            label: Optional label for the key, unique on the node

        Returns:
            GeneratePreparation with key_type, parameters, host and warnings
        """
        try:
            resp = self.session.post(
                f"{self.base_url}/admin/generate/prepare",
                json=_generate_request_body(key_type, parameters, label),
                timeout=self._timeout_for(MUTATION_TIMEOUT),
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 403:
            raise self._forbidden_locked_error(resp)

        if resp.status_code == 400:
            raise self._signer_http_error(resp, "Bad request")

        if resp.status_code != 200:
            raise self._signer_http_error(
                resp, f"Key generation preparation failed: HTTP {resp.status_code}"
            )

        data = _read_answer(resp, _GENERATE_PREPARATION_SHAPE, "key generation preparation")
        return GeneratePreparation(
            key_type=data["key_type"],
            parameters=data["parameters"] or None,
            host=_parse_host(data["host"]),
            warnings=list(data["warnings"]),
        )

    def generate_key(
        self,
        key_type: str,
        parameters: Optional[Dict[str, str]] = None,
        label: Optional[str] = None,
    ) -> GenerateResult:
        """
        Generate a new key on the signer.

        Args:
            key_type: Type of key to generate (e.g., "native.ed25519", "aplane.falcon1024.v1")
            parameters: Optional creation parameters (type-specific)
            label: Optional label recorded on the key, unique on the node: one
                another aplane key holds is refused with ERR_CODE_LABEL_IN_USE.
                An agent's generation must give one.

        Returns:
            GenerateResult with address, key_type, and parameters
        """
        try:
            resp = self.session.post(
                f"{self.base_url}/admin/generate",
                json=_generate_request_body(key_type, parameters, label),
                timeout=self._timeout_for(MUTATION_TIMEOUT),
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 403:
            raise self._forbidden_locked_error(resp)

        if resp.status_code == 400:
            raise self._signer_http_error(resp, "Bad request")

        if resp.status_code != 200:
            raise self._signer_http_error(resp, f"Key generation failed: HTTP {resp.status_code}")

        # A 200 may have changed the keyset, whatever its body says: the next
        # list_keys fetches fresh.
        self._key_cache.clear()
        self._key_cache_revision = None

        data = _read_answer(resp, _GENERATE_RESULT_SHAPE, "key generation")
        # Only the address is required: the signer leaves key_type out when
        # it is empty (omitempty), and the other SDKs accept that.
        if not data["address"]:
            raise SignerError("Key generation response missing address")

        return GenerateResult(
            address=data["address"],
            key_type=data["key_type"],
            public_key_hex=data["public_key_hex"],
            is_witness_key=data["is_witness_key"],
            parameters=data["parameters"] or None,
            warnings=list(data["warnings"]),
        )

    def delete_key(self, address: str) -> None:
        """
        Delete a key from the signer.

        Args:
            address: Algorand address of the key to delete
        """
        try:
            resp = self.session.delete(
                f"{self.base_url}/admin/keys",
                params={"address": address},
                timeout=self._timeout_for(MUTATION_TIMEOUT),
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 403:
            raise self._forbidden_locked_error(resp)

        if resp.status_code == 404:
            raise KeyDeletionError(self._error_message(resp, f"Key not found: {address}"))

        if resp.status_code != 200:
            raise self._signer_http_error(resp, f"Key deletion failed: HTTP {resp.status_code}")

        # A 200 may have changed the keyset, whatever its body says.
        self._key_cache.clear()
        self._key_cache_revision = None

        # The signer answers {}; an empty or unreadable body is not an answer
        # it sends.
        _read_answer(resp, _DELETE_KEY_RESPONSE_SHAPE, "key deletion")

    def _safe_json(self, resp: requests.Response) -> dict:
        """
        Parse JSON response safely.

        Returns the parsed JSON as a dict, or an empty dict if:
        - Response has no content
        - Response content is not valid JSON (e.g., plain text error)
        - Response content is JSON but not an object

        This prevents JSONDecodeError when the server returns plain text
        error messages instead of JSON.
        """
        if not resp.content:
            return {}
        try:
            data = resp.json()
        except (ValueError, RecursionError):
            return {}
        # A JSON error body that is not an object carries no code and no
        # message.
        return data if isinstance(data, dict) else {}

    def _error_message(self, resp: requests.Response, fallback: str) -> str:
        """Return signer error text from top-level JSON error, text, or fallback."""
        _, message = self._error_parts(resp, fallback)
        return message

    def _error_parts(self, resp: requests.Response, fallback: str) -> tuple[str, str]:
        """Return (code, message) for a non-2xx signer response.

        ``code`` is the stable machine-readable wire error code, empty when
        the body is not a JSON error envelope.
        """
        data = self._safe_json(resp)
        error = data.get("error")
        if isinstance(error, str) and error.strip():
            code = data.get("code")
            return (code if isinstance(code, str) else "", error)
        text = (resp.text or "").strip()
        if text:
            return ("", text)
        return ("", fallback)

    def _signer_http_error(self, resp: requests.Response, fallback: str) -> SignerError:
        """Build a SignerError carrying the stable wire error code."""
        code, message = self._error_parts(resp, fallback)
        return SignerError(message, code=code)

    def _bad_request_error(self, resp: requests.Response) -> SignerError:
        """Classify a 400 at signing/planning endpoints.

        Only the not_found wire code maps to KeyNotFoundError; message text is
        never inspected.
        """
        code, message = self._error_parts(resp, "Bad request")
        if code == ERR_CODE_NOT_FOUND:
            return KeyNotFoundError(message, code=code)
        return SignerError(f"Bad request: {message}", code=code)

    def _forbidden_locked_error(self, resp: requests.Response) -> SignerError:
        """Classify a 403 at endpoints that report a locked signer.

        Only the locked wire code maps to the locked error; any other code,
        including an empty one, is a generic SignerError.
        """
        code, message = self._error_parts(resp, "Forbidden")
        if code == ERR_CODE_LOCKED:
            return SignerUnavailableError("Signer is locked", code=code)
        return SignerError(message, code=code)

    def _forbidden_rejected_error(self, resp: requests.Response, fallback: str) -> SignerError:
        """Classify a 403 at endpoints that report a rejected request.

        A locked code maps to the locked error and a forbidden code to the
        rejection error; any other code, including an empty one, is a
        generic SignerError.
        """
        code, message = self._error_parts(resp, fallback)
        if code == ERR_CODE_LOCKED:
            return SignerUnavailableError("Signer is locked", code=code)
        if code == ERR_CODE_FORBIDDEN:
            return SigningRejectedError(message, code=code)
        return SignerError(message, code=code)

    def cancel_sign_request(self, request_id: str) -> CancelSignResponse:
        """
        Ask apsigner to cancel a live synchronous /sign request.

        Cancellation is idempotent for client behavior. A successful HTTP
        response returns state "canceled" or "not_found".
        """
        _validate_sign_request_id(request_id, required=True)
        try:
            resp = self.session.post(
                f"{self.base_url}/sign/cancel",
                json={"request_id": request_id},
                timeout=self._timeout_for(SIGN_CANCEL_TIMEOUT),
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code != 200:
            raise self._signer_http_error(resp, f"Sign cancel failed: HTTP {resp.status_code}")

        data = _read_answer(resp, _CANCEL_SIGN_RESPONSE_SHAPE, "sign cancel")
        return CancelSignResponse(state=data["state"])

    def request_components(self, request: Any) -> ComponentResponse:
        request_body = _compact_payload(request)
        if not isinstance(request_body, dict):
            raise ValueError("component request must be a mapping or dataclass")
        if not request_body.get("request_id"):
            request_body["request_id"] = _new_sign_request_id()
        try:
            _validate_component_request(request_body)
        except ValueError as e:
            raise ValueError(f"invalid component request: {e}") from e
        kind = request_body["targets"][0]["kind"]
        encoded = _encode_request_body(request_body, "component request")
        if kind != COMPONENT_TARGET_KIND_COSIGNER:
            self._discover_approval_wait()
        # Worked out before the request is posted: a time limit that has
        # passed is a plain stop, with nothing to cancel.
        timeout = self._timeout_for(COMPONENT_SIGN_TIMEOUT)
        if kind != COMPONENT_TARGET_KIND_COSIGNER:
            timeout = max(timeout, self._sign_request_timeout())
        try:
            resp = self.session.post(
                f"{self.base_url}/sign/component",
                data=encoded,
                headers=_JSON_HEADERS,
                timeout=timeout,
            )
        except requests.RequestException as e:
            timed_out = _timed_out("waiting for the component request's answer", e)
            if kind != COMPONENT_TARGET_KIND_COSIGNER:
                self._best_effort_cancel_sign_request(request_body["request_id"])
            # The request may have reached the signer, which may have released
            # its component.
            raise _AnswerLostError(
                f"Failed to connect: {e}", request_id=request_body["request_id"], timeout=timed_out
            ) from e
        except BaseException as e:
            # A KeyboardInterrupt or the like ends the call as it is, after
            # canceling the approval it left pending, and names the request.
            if kind != COMPONENT_TARGET_KIND_COSIGNER:
                self._best_effort_cancel_sign_request(request_body["request_id"])
            _mark_interrupt(
                e,
                f"aplanesdk: component request {request_body['request_id']} was pending; "
                "a signature may have been released (aplane_request_id)",
                aplane_request_id=request_body["request_id"],
            )
            raise
        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")
        if resp.status_code == 403:
            raise self._forbidden_rejected_error(resp, "Component signing request rejected")
        if resp.status_code == 503:
            raise SignerUnavailableError(self._error_message(resp, "Signer unavailable"))
        if resp.status_code == 400:
            raise self._bad_request_error(resp)
        if resp.status_code != 200:
            raise self._signer_http_error(resp, f"Component signing failed: HTTP {resp.status_code}")
        data = _approval_answer(
            resp,
            "failed to decode component response",
            _COMPONENT_RESPONSE_SHAPE,
            request_id=request_body["request_id"],
        )
        try:
            return _checked_component_response(data, request_body)
        except SignerError:
            raise
        except Exception as e:
            raise _check_fault("invalid component response: ", e, request_body["request_id"]) from e

    def request_assemble(
        self,
        request: Any,
    ) -> AssemblyResponse:
        """
        Send a discriminated transaction assembly request to /sign/assemble.
        """
        request_body = _compact_payload(request)
        if not isinstance(request_body, dict):
            raise ValueError("assembly request must be a mapping or dataclass")
        if request_body.get("passthrough"):
            request_body["passthrough"] = [
                {
                    "target_index": item["target_index"],
                    "signed_txn_hex": item["signed_txn_hex"],
                }
                for item in request_body["passthrough"]
            ]
        if not request_body.get("request_id"):
            request_body["request_id"] = _new_sign_request_id()
        try:
            _validate_assembly_request(request_body)
        except ValueError as e:
            raise ValueError(f"invalid assembly request: {e}") from e
        encoded = _encode_request_body(request_body, "assembly request")
        # Worked out before the request is posted: a time limit that has
        # passed is a plain stop.
        timeout = self._timeout_for(COSIGNED_ASSEMBLY_TIMEOUT)

        try:
            resp = self.session.post(
                f"{self.base_url}/sign/assemble",
                data=encoded,
                headers=_JSON_HEADERS,
                timeout=timeout,
            )
        except requests.RequestException as e:
            # Assembly releases the whole group, so a request that may have
            # reached the signer has an unknown outcome.
            raise _AnswerLostError(
                f"Failed to connect: {e}",
                request_id=request_body["request_id"],
                timeout=_timed_out("waiting for the assembly request's answer", e),
            ) from e
        except BaseException as e:
            _mark_interrupt(
                e,
                f"aplanesdk: assembly request {request_body['request_id']} was pending; "
                "the signed group may have been released (aplane_request_id)",
                aplane_request_id=request_body["request_id"],
            )
            raise

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 403:
            raise self._forbidden_rejected_error(resp, "Assembly request rejected")

        if resp.status_code == 503:
            raise SignerUnavailableError(self._error_message(resp, "Signer unavailable"))

        if resp.status_code != 200:
            raise self._signer_http_error(
                resp,
                f"Assembly failed: HTTP {resp.status_code}",
            )

        data = _approval_answer(
            resp,
            "failed to decode assembly response",
            _ASSEMBLY_RESPONSE_SHAPE,
            request_id=request_body["request_id"],
        )
        try:
            return _checked_assembly_response(data, request_body)
        except SignerError:
            raise
        except Exception as e:
            raise _check_fault("invalid assembly response: ", e, request_body["request_id"]) from e

    def _best_effort_cancel_sign_request(self, request_id: str) -> None:
        # The cancel keeps its own timeout when the call's time limit is what
        # ended the request.
        with _no_time_limit():
            try:
                self.cancel_sign_request(request_id)
            except Exception:
                pass

    def _post_approval(self, path: str, request_id: str, body: Dict[str, Any]) -> requests.Response:
        """Post an approval-bearing request and return the signer's answer.

        It waits as long as the signer's approval wait allows. When the
        exchange fails, timing out included, it sends a best-effort
        /sign/cancel for request_id and raises _AnswerLostError: the signer
        may have acted on the request. A body that cannot be encoded is a
        plain ValueError, raised before anything is sent, and so is the
        SendTimeoutError of a time limit that passed before it was posted.
        When the time limit ends the wait, the mark carries the
        SendTimeoutError.
        """
        encoded = _encode_request_body(body, "sign request")
        self._discover_approval_wait()
        timeout = self._sign_request_timeout()
        try:
            return self.session.post(
                f"{self.base_url}{path}",
                data=encoded,
                headers=_JSON_HEADERS,
                timeout=timeout,
            )
        except requests.RequestException as e:
            timed_out = _timed_out("waiting for approval", e)
            self._best_effort_cancel_sign_request(request_id)
            raise _AnswerLostError(
                f"Failed to connect: {e}", request_id=request_id, timeout=timed_out
            ) from e
        except BaseException as e:
            # Anything else, a KeyboardInterrupt among them, ends the call as
            # it is: it is not turned into an SDK error. The approval it left
            # pending is canceled first, as on a timeout, and the exception
            # names the request.
            self._best_effort_cancel_sign_request(request_id)
            _mark_interrupt(
                e,
                f"aplanesdk: sign request {request_id} was pending; a signature may have "
                "been released (aplane_request_id)",
                aplane_request_id=request_id,
            )
            raise

    def _signing_http_error(self, resp: requests.Response, operation: str) -> SignerError:
        """Classify a non-200 answer of a signing endpoint, keeping its code."""
        if resp.status_code == 401:
            return AuthenticationError("Not authenticated: connect through an enrolled SSH key")
        if resp.status_code == 400:
            return self._bad_request_error(resp)
        if resp.status_code == 403:
            return self._forbidden_rejected_error(resp, f"{operation}: request rejected")
        code, message = self._error_parts(resp, f"HTTP {resp.status_code}")
        if resp.status_code == 503:
            return SignerUnavailableError(message, code=code)
        return SignerError(f"{operation}: {message}", code=code)

    def _build_sign_requests(
        self,
        txns: List[Optional[transaction.Transaction]],
        auth_addresses: List[Optional[str]],
        lsig_args_map: Optional[Dict[str, Dict[str, bytes]]] = None,
        passthrough: Optional[Dict[int, bytes]] = None,
        lsig_resources: Optional[Dict[int, LogicSigResourceUsage]] = None,
        allow_foreign: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        Build the request entries for /sign and /plan.

        It refuses early what the signer could not use (an auth address that
        is not an address, a passthrough that is not bytes or not a canonical
        signed transaction) and matches the LogicSig args against the
        positions. What it decodes to do that goes no further: the slots a
        response is checked against are decoded from the entries actually
        sent.

        Args:
            txns: List of transactions
            auth_addresses: Auth address for each transaction
            lsig_args_map: Optional mapping of address -> lsig_args
            passthrough: Optional mapping of group index -> pre-signed
                transaction, the raw msgpack bytes of one signed transaction
            lsig_resources: Optional mapping of group index -> independent
                LogicSig program-byte, argument-byte, and opcode-cost demand
                for foreign or passthrough transactions.

        Returns:
            The request entries, ready to send

        Raises:
            ValueError: If a passthrough index is out of range or a
                non-passthrough, non-foreign entry has a missing auth_address.
        """
        # Validate passthrough indices
        if passthrough:
            for idx in passthrough:
                if idx < 0 or idx >= len(txns):
                    raise ValueError(
                        f"passthrough index {idx} out of range for {len(txns)} transactions"
                    )

        # Validate lsig_resources indices and values
        if lsig_resources:
            for idx, resources in lsig_resources.items():
                if idx < 0 or idx >= len(txns):
                    raise ValueError(
                        f"lsig_resources index {idx} out of range for {len(txns)} transactions"
                    )
                if not isinstance(resources, LogicSigResourceUsage) or not (
                    0 < resources.program_bytes <= 16_000
                    and resources.argument_bytes >= 0
                    and 0 < resources.max_opcode_cost <= 320_000
                ):
                    raise ValueError(
                        f"lsig_resources[{idx}] is invalid"
                    )

        # Build request array
        sign_requests: List[Dict[str, Any]] = []
        # Checked whole and first, so an entry no position uses is refused too.
        encoded_lsig_args = _encode_lsig_args_map(lsig_args_map)
        matched_lsig_args: set = set()
        for i, (txn, auth_addr) in enumerate(zip(txns, auth_addresses)):
            # Passthrough: include pre-signed transaction as-is
            if passthrough and i in passthrough:
                signed_bytes = _caller_signed_bytes(passthrough[i], f"passthrough[{i}]")
                try:
                    slot = _decode_passthrough_slot(signed_bytes)
                except SignerError as e:
                    raise ValueError(f"invalid passthrough[{i}]: {e}") from e
                # A passthrough position's authorizer is whoever signed it:
                # the signer its bytes name, or the sender when they name
                # none. An auth address given for the position counts too.
                # The sender of a rekeyed account is not its authorizer.
                if auth_addr:
                    matched_lsig_args.add(auth_addr)
                matched_lsig_args.add(slot.signer or slot.txn.sender)
                request = {"signed_txn_hex": signed_bytes.hex()}
                if lsig_resources and i in lsig_resources:
                    request["lsig_resources"] = _wire_lsig_resources(
                        lsig_resources[i]
                    )
                sign_requests.append(request)
                continue

            # A sign or foreign position matches its auth address, or its
            # sender when none is given.
            if auth_addr:
                matched_lsig_args.add(auth_addr)
            elif txn is not None:
                matched_lsig_args.add(txn.sender)

            if auth_addr and lsig_resources and i in lsig_resources:
                raise ValueError(
                    f"lsig_resources[{i}] is allowed only for foreign or passthrough transactions"
                )

            # Foreign mode: txn_bytes_hex without auth_address
            if not auth_addr:
                if not allow_foreign:
                    raise SignerError(
                        "foreign entries are only supported on /plan; use "
                        f"plan_group() first, then resubmit slot {i} as passthrough"
                    )
                if txn is None:
                    raise ValueError(f"transaction is required for foreign-mode entry at index {i}")
                txn_bytes_hex = encode_transaction(txn)
                req: Dict[str, Any] = {"txn_bytes_hex": txn_bytes_hex}
                if lsig_resources and i in lsig_resources:
                    req["lsig_resources"] = _wire_lsig_resources(lsig_resources[i])
                sign_requests.append(req)
                continue

            if txn is None:
                raise ValueError(f"transaction is required for sign-mode entry at index {i}")
            try:
                _sign_slot(txn, auth_addr)
            except ValueError as e:
                raise ValueError(f"transaction {i + 1}: {e}") from e

            txn_bytes_hex = encode_transaction(txn)

            req = {
                "txn_bytes_hex": txn_bytes_hex,
                "auth_address": auth_addr,
            }

            # Add LogicSig args if provided
            # Each position gets its own copy.
            if encoded_lsig_args.get(auth_addr):
                req["lsig_args"] = dict(encoded_lsig_args[auth_addr])

            sign_requests.append(req)

        # Args keyed under an address that authorizes no position are a
        # mistake, and dropping them would sign without them; an optional arg
        # left out can select a different authorization branch. A position's
        # authorizer is its auth address, never its sender when the two
        # differ. A key that is the authorizer of a passthrough or foreign
        # position is fine: the same map can serve several calls over one
        # group. An entry with no args is ignored.
        unmatched = sorted(
            repr(address)
            for address, args in encoded_lsig_args.items()
            if args and address not in matched_lsig_args
        )
        if unmatched:
            raise ValueError(
                "lsig args are keyed by auth address, and no transaction in the "
                f"request has auth address {', '.join(unmatched)}"
            )

        return sign_requests

    def _sign_request(
        self,
        txns: List[Optional[transaction.Transaction]],
        auth_addresses: List[Optional[str]],
        lsig_args_map: Optional[Dict[str, Dict[str, bytes]]] = None,
        passthrough: Optional[Dict[int, bytes]] = None,
        lsig_resources: Optional[Dict[int, LogicSigResourceUsage]] = None,
        request_id: Optional[str] = None,
    ) -> List[bytes]:
        """
        Send signing request to the /sign endpoint.

        For pure sign-mode requests (no passthrough), the server handles:
        - Dummy transaction creation for large LogicSigs
        - Fee pooling across the group
        - Group ID computation

        When passthrough entries are present, the caller is responsible for
        pre-assigning group IDs on all transactions. The server cannot mutate
        pre-signed passthrough transactions, so dummy insertion and group ID
        computation are skipped for the entire group.

        Args:
            txns: List of transactions to sign
            auth_addresses: Auth address for each transaction
            lsig_args_map: Optional mapping of address -> lsig_args
            passthrough: Optional mapping of group index -> pre-signed
                transaction, the raw msgpack bytes of one signed transaction.
                Passthrough transactions are included as-is in the group (the
                server does not re-sign them). Use this for multi-party
                workflows where another signer has already signed their
                transaction. All indices must be in range [0, len(txns)).
            lsig_resources: Optional mapping of group index -> independent
                LogicSig resource demand for foreign or passthrough transactions.
            request_id: Optional caller-owned /sign request ID. Applications
                can use the same ID with cancel_sign_request() to cancel a
                pending approval from another thread.

        Returns:
            The signed group, one entry per transaction (any dummies added by
            the server included), each the raw msgpack bytes of one signed
            transaction.

        Raises:
            ValueError: If a passthrough index is out of range or a
                non-passthrough, non-foreign entry has a missing auth_address.
        """
        entries = self._build_sign_requests(
            txns, auth_addresses, lsig_args_map, passthrough, lsig_resources, False
        )
        data = self.sign_requests(entries, request_id=request_id)

        signed_hexes = data.signed
        if not signed_hexes:
            raise SignerError("Server returned no signed transactions")
        for h in signed_hexes:
            if not h:
                raise SignerError(
                    "Server returned empty signed transaction slot; use /plan "
                    "for foreign or partial groups"
                )
        return _signed_group_from_hex(signed_hexes)

    def sign_requests(
        self,
        sign_entries: List[Dict[str, Any]],
        *,
        request_id: Optional[str] = None,
    ) -> GroupSignResponse:
        """
        Send raw signing request entries to /sign.

        Higher-level helpers build these entries from algosdk transactions;
        adapters can use this method directly when they already own transaction
        encoding.
        """
        if request_id is None:
            request_id = _new_sign_request_id()
        _validate_sign_request_id(request_id, required=True)
        _validate_sign_entries(sign_entries)
        # The slots the response is checked against are decoded here, from the
        # very entries that are sent.
        try:
            slots = _decode_request_slots(sign_entries)
        except SignerError as e:
            raise SignerError(f"invalid sign request: {e}") from e
        # The request is held to the ceiling in force now, whatever is set on
        # the client while the signer waits for approval.
        max_fee_increase = self.max_fee_increase
        request_body = {
            "request_id": request_id,
            "requests": sign_entries,
        }

        resp = self._post_approval("/sign", request_id, request_body)

        # Handle errors
        # Note: Use _safe_json() to handle both JSON and plain text error responses
        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 400:
            raise self._bad_request_error(resp)

        if resp.status_code == 403:
            raise self._forbidden_rejected_error(resp, "Signing request rejected by operator")

        if resp.status_code == 503:
            error = self._error_message(resp, "Signer unavailable")
            raise SignerUnavailableError(error)

        if resp.status_code != 200:
            raise self._signer_http_error(resp, f"Signing failed: HTTP {resp.status_code}")

        # Parse successful response
        data = _approval_answer(
            resp,
            "Server returned invalid JSON",
            _GROUP_SIGN_RESPONSE_SHAPE,
            "verify signer response: the answer could not be read",
            request_id=request_id,
        )

        signed = data.get("signed") or []
        mutations = data.get("mutations")
        # Every sign path goes through here, so a truncated, altered or padded
        # group can never be returned for submission or simulation.
        try:
            _validate_sign_response(slots, signed, mutations, max_fee_increase)
        except SignerError as e:
            raise _verification_error("verify signer response: ", e) from e
        except Exception as e:
            # A fault in the check itself, after a 200: the signature is out
            # and its group unchecked.
            raise _check_fault("verify signer response: ", e, request_id) from e

        return GroupSignResponse(signed=signed, mutations=mutations)

    def plan_group(
        self,
        txns: List[Optional[transaction.Transaction]],
        auth_addresses: Optional[List[Optional[str]]] = None,
        lsig_args_map: Optional[Dict[str, Dict[str, bytes]]] = None,
        passthrough: Optional[Dict[int, bytes]] = None,
        lsig_resources: Optional[Dict[int, LogicSigResourceUsage]] = None,
    ) -> dict:
        """
        Preview group building without signing or approval.

        Sends the same request as sign_transactions() to the /plan endpoint.
        The server performs group building (dummy insertion, fee pooling,
        group ID computation) and returns the planned group as unsigned
        transactions plus a mutation report.

        Use cases:
        - Transaction simulation (feed planned group to algod /simulate)
        - Fee visibility before committing to approval
        - Multi-party signing coordination (use foreign entries with lsig_resources)
        - Scripting dry-runs and debugging group mutations

        Args:
            txns: List of algosdk Transaction objects. Passthrough indices
                may use None as a placeholder.
            auth_addresses: List of auth addresses (one per txn),
                defaults to each txn's sender. Passthrough and foreign indices
                may be None.
            lsig_args_map: Optional mapping of address -> lsig_args
            passthrough: Optional mapping of group index -> pre-signed
                transaction, the raw msgpack bytes of one signed transaction
            lsig_resources: Optional mapping of group index -> independent
                LogicSig resource demand for foreign transactions
                (auth_address is None).

        Returns:
            Dict with:
            - "transactions": list of TX-prefixed hex-encoded unsigned txns
            - "mutations": dict describing server modifications (or None)

        Raises:
            SignerError: On server errors
            AuthenticationError: On auth failure
            ValueError: On invalid input
        """
        if auth_addresses is None:
            auth_addresses = [txn.sender if txn else None for txn in txns]

        if len(auth_addresses) != len(txns):
            raise ValueError("auth_addresses length must match txns length")

        entries = self._build_sign_requests(
            txns, auth_addresses, lsig_args_map, passthrough, lsig_resources
        )

        return self.plan_requests(entries)

    def plan_requests(self, sign_entries: List[Dict[str, Any]]) -> dict:
        """Preview raw per-slot signer requests without address-keyed rebuilding."""
        _validate_sign_entries(sign_entries)
        try:
            slots = _decode_request_slots(sign_entries)
        except SignerError as e:
            raise SignerError(f"invalid plan request: {e}") from e
        max_fee_increase = self.max_fee_increase
        request_body = {"requests": sign_entries}

        try:
            resp = self.session.post(
                f"{self.base_url}/plan",
                json=request_body,
                timeout=self._timeout_for(GROUP_PLAN_TIMEOUT),
            )
        except requests.RequestException as e:
            raise _connection_error(e)

        if resp.status_code == 401:
            raise AuthenticationError("Not authenticated: connect through an enrolled SSH key")

        if resp.status_code == 400:
            raise self._bad_request_error(resp)

        if resp.status_code == 403:
            raise self._signer_http_error(resp, "Forbidden")

        if resp.status_code != 200:
            raise self._signer_http_error(resp, f"Plan failed: HTTP {resp.status_code}")

        data = _read_answer(resp, _PLAN_RESPONSE_SHAPE, "plan")

        try:
            _validate_plan_response(
                slots, data["transactions"], data["mutations"], max_fee_increase
            )
        except Exception as e:
            raise _verification_error("verify signer plan: ", e) from e

        return {"transactions": data["transactions"], "mutations": data["mutations"]}

    def simulate_prepared_group(
        self,
        algod_client: Any,
        prepared_group: PreparedGroup,
        *,
        request_id: Optional[str] = None,
    ) -> SimulationResult:
        """Sign normally, then simulate the exact group through client algod."""
        if algod_client is None:
            raise ValueError("algod_client is required")
        response = self.sign_requests(prepared_group.to_sign_requests(), request_id=request_id)
        foreign_count = int((response.mutations or {}).get("foreign_count", 0))
        if foreign_count:
            raise SignerError(
                "signed simulation requires a complete group; signer returned "
                f"{foreign_count} foreign transaction(s)"
            )
        return _simulate_signed_group(
            algod_client, _signed_group_from_hex(response.signed), response.mutations
        )

    def simulate_prepared_transaction(
        self,
        algod_client: Any,
        prepared: PreparedTransaction,
        *,
        request_id: Optional[str] = None,
    ) -> SimulationResult:
        """Sign and simulate one prepared transaction."""
        return self.simulate_prepared_group(
            algod_client,
            PreparedGroup([prepared]),
            request_id=request_id,
        )

    def sign_transaction(
        self,
        txn: transaction.Transaction,
        auth_address: Optional[str] = None,
        lsig_args: Optional[Dict[str, bytes]] = None,
        *,
        request_id: Optional[str] = None,
    ) -> List[bytes]:
        """
        Sign a transaction via apsigner.

        The server automatically handles:
        - Dummy transaction creation for large LogicSigs (e.g., Falcon-1024)
        - Fee pooling (distributes fees across the group)
        - Group ID computation

        Args:
            txn: algosdk Transaction object
            auth_address: Key to sign with (defaults to txn.sender)
            lsig_args: Optional runtime args for generic LogicSigs,
                       e.g., {"preimage": b"secret"}
            request_id: Optional caller-owned /sign request ID. Use the same
                ID with cancel_sign_request() to cancel a pending approval from
                another thread.

        Returns:
            The signed group, one entry per transaction, each the raw msgpack
            bytes of one signed transaction. The first entry is the
            transaction given; any after it are resource dummies the server
            appended. Submit the whole list: with submit_signed_group, which
            submits and waits, or with algosdk as
            algod_client.send_raw_transaction(signed_group_base64(signed)).
        """
        if not auth_address:
            auth_address = txn.sender

        lsig_args_map = {auth_address: lsig_args} if lsig_args is not None else None

        return self._sign_request([txn], [auth_address], lsig_args_map, request_id=request_id)

    def sign_transactions(
        self,
        txns: List[Optional[transaction.Transaction]],
        auth_addresses: Optional[List[Optional[str]]] = None,
        lsig_args_map: Optional[Dict[str, Dict[str, bytes]]] = None,
        passthrough: Optional[Dict[int, bytes]] = None,
        lsig_resources: Optional[Dict[int, LogicSigResourceUsage]] = None,
        *,
        request_id: Optional[str] = None,
    ) -> List[bytes]:
        """
        Sign multiple transactions as a group.

        Without passthrough, the server automatically handles:
        - Group ID computation (for 2+ transactions)
        - Dummy transaction creation for large LogicSigs
        - Fee pooling across the group

        Note: Without passthrough, transactions should NOT have group IDs
        pre-assigned. The server computes the group ID after adding any
        required dummies.

        When passthrough entries are present, the caller must pre-assign group
        IDs on all transactions before signing. The server cannot mutate
        pre-signed passthrough transactions, so dummy insertion and group ID
        computation are skipped for the entire group.

        Args:
            txns: List of algosdk Transaction objects. Passthrough indices
                may use None as a placeholder since only the pre-signed bytes
                are sent for those positions.
            auth_addresses: List of auth addresses (one per txn),
                           defaults to each txn's sender. Passthrough indices
                           may be None.
            lsig_args_map: Optional mapping of address -> lsig_args.
                           Example: {"HASHLOCK_ADDR...": {"preimage": b"secret"}}
            passthrough: Optional mapping of group index -> pre-signed
                transaction, the raw msgpack bytes of one signed transaction.
                These transactions are included as-is in the group without
                re-signing. Use for multi-party workflows. All indices must be
                in range [0, len(txns)). A value that is not bytes is refused
                before anything is sent.
            lsig_resources: Optional mapping of group index -> independent
                LogicSig resource demand for foreign or passthrough transactions.
            request_id: Optional caller-owned /sign request ID. Use the same
                ID with cancel_sign_request() to cancel a pending approval from
                another thread.

        Returns:
            The signed group, one entry per transaction in group order: the
            transactions given, passthrough positions included, then any
            resource dummies the server appended. Each entry is the raw
            msgpack bytes of one signed transaction. Submit it with
            submit_signed_group, which submits and waits, or with algosdk as
            algod_client.send_raw_transaction(signed_group_base64(group)).
        """
        if auth_addresses is None:
            auth_addresses = [txn.sender if txn else None for txn in txns]

        if len(auth_addresses) != len(txns):
            raise ValueError("auth_addresses length must match txns length")

        return self._sign_request(
            txns, auth_addresses, lsig_args_map, passthrough, lsig_resources, request_id=request_id
        )

    # -------------------------------------------------------------------------
    # Unified sending
    # -------------------------------------------------------------------------

    def send_prepared(
        self,
        algod_client: Any,
        group: Any,
        *,
        no_wait: bool = False,
        wait_rounds: int = 0,
        refresh_validity: bool = False,
        cosigner_client: Optional["SignerClient"] = None,
        cosigner_component_key: str = "",
        cosigner_resolver: Optional[Any] = None,
        timeout: Optional[float] = None,
    ) -> SendResult:
        """Sign a prepared transaction or group, check it, submit it, track it.

        The signing flow is chosen from the signer's own record of each key,
        never from the caller. A group of ordinary and bounded accounts goes
        through /sign; a group with a cosigned account goes through the
        cosigned sequence, which needs the cosigner when a position requires
        its signature: ``cosigner_client`` (with ``cosigner_component_key``)
        or ``cosigner_resolver``, or, for a client made by from_env, the
        cosigner endpoints.yaml lists (EndpointCosignerResolver). A rotating
        account's transaction,
        which must be alone and ungrouped, goes through the rotating
        sequence: prepare, check, simulate unsigned, then sign. A rotating
        account is signed for by another key only when the chain says it is
        rekeyed to that key. An unknown flow, or a pre-signed or foreign
        position, is refused before anything is signed.

        Every position must be one whose key this signer holds, and must name
        it in ``auth_address``, as the prepare_* helpers do; send_transactions
        does that for transactions built with algosdk. The signed result
        is checked against what was prepared, exactly those bytes are
        submitted, and by default the call waits for confirmation.

        Args:
            algod_client: the algod client to submit through
            group: a PreparedGroup, or one PreparedTransaction
            no_wait: return as soon as the node accepts the group, with
                outcome SEND_OUTCOME_SUBMITTED, instead of waiting for
                confirmation
            wait_rounds: how many rounds algosdk's wait_for_confirmation
                waits for the first transaction to confirm; zero means
                DEFAULT_SEND_WAIT_ROUNDS (10)
            refresh_validity: let a rotating account's send rebuild the
                transaction's validity rounds when they are stale or the
                window is too long. That changes the transaction's ID, so it
                is off by default; do not set it when something outside the
                transaction, such as an app argument or a proof, binds its
                rounds. Other accounts ignore it.
            cosigner_client, cosigner_component_key, cosigner_resolver: a
                cosigned account's cosigner, used only when a position needs
                one, and in place of the one endpoints.yaml lists. The caller
                owns these clients; a send never closes them.
            timeout: a limit, in seconds, on signing and submission; None
                (the default) sets none. Every request to a signer or the
                node up to the submission is held to what remains, and the
                steps check it between requests. When it passes before any
                approval-bearing request is posted, SendTimeoutError is
                raised: nothing was signed or canceled. While such a request
                waits, a best-effort /sign/cancel is sent and
                SignOutcomeUnknownError is raised with the SendTimeoutError
                as its error. When it has passed after signing and before
                the submission, SubmissionError is raised with submitted
                False and nothing is posted; after the submission and before
                the confirmation wait, with submitted True. It does not
                cover the wait itself: algosdk's wait_for_confirmation cannot
                be interrupted, and wait_rounds bounds it. Nor does it
                interrupt a call already blocked outside HTTP.

        Raises:
            UnsupportedSigningFlowError, UnsupportedGroupError,
            KeyNotFoundError: refused before any signature is requested.
            SignOutcomeUnknownError: an approval-bearing request ended with
                no usable answer: none arrived, it could not be read, or the
                checks faulted on it. A signature may have been released;
                ``request_id`` names the request.
            SubmissionError: the group was signed, and submitting it or
                waiting for it failed; the error keeps the signed bytes,
                their IDs and algosdk's error.
            RotatingPreflightError: a rotating spend failed its unsigned
                simulation; nothing was signed.
            SignerError: the signer refused, or the SDK refused the signer's
                answer (MaxFeeIncreaseError among them); nothing was
                submitted.

        A rotating send may prepare and seek approval again, a bounded number
        of times, when the signer says an attempt released no signature. No
        send ever builds a replacement for a transaction whose outcome is
        unknown.
        """
        options = _SendOptions(
            no_wait=no_wait,
            wait_rounds=wait_rounds,
            refresh_validity=refresh_validity,
            cosigner_client=cosigner_client,
            cosigner_component_key=cosigner_component_key,
            cosigner_resolver=cosigner_resolver,
        )
        with _time_limit(timeout):
            return self._send_prepared(
                _limited_algod(algod_client), group, options, intent_built=False
            )

    def send_payment(
        self,
        algod_client: Any,
        *,
        sender: str,
        receiver: str,
        amount: int,
        note: Optional[bytes] = None,
        fee: Optional[int] = None,
        no_wait: bool = False,
        wait_rounds: int = 0,
        cosigner_client: Optional["SignerClient"] = None,
        cosigner_component_key: str = "",
        cosigner_resolver: Optional[Any] = None,
        timeout: Optional[float] = None,
    ) -> SendResult:
        """Build an ALGO payment with prepare_payment, then sign, submit and
        track it with send_prepared. It works the same way for every account
        type send_prepared supports. ``amount`` and ``fee`` are in
        microAlgos. ``timeout`` limits signing and submission, preparing
        included, as for send_prepared; it does not bound the confirmation
        wait.

        The SDK built the transaction, so a rotating account's send may
        rebuild its validity rounds without refresh_validity being set.
        """
        options = _SendOptions(
            no_wait=no_wait,
            wait_rounds=wait_rounds,
            cosigner_client=cosigner_client,
            cosigner_component_key=cosigner_component_key,
            cosigner_resolver=cosigner_resolver,
        )
        with _time_limit(timeout):
            algod_client = _limited_algod(algod_client)
            try:
                prepared = self.prepare_payment(
                    algod_client,
                    sender=sender,
                    receiver=receiver,
                    amount=amount,
                    note=note,
                    fee=fee,
                )
            except Exception as e:
                # Nothing was asked to sign yet.
                timed_out = None if isinstance(e, SignerError) else _timed_out("preparing", e)
                if timed_out is not None:
                    raise timed_out from e
                raise
            return self._send_prepared(algod_client, PreparedGroup([prepared]), options, True)

    def send_transactions(
        self,
        algod_client: Any,
        txns: List[transaction.Transaction],
        *,
        no_wait: bool = False,
        wait_rounds: int = 0,
        refresh_validity: bool = False,
        cosigner_client: Optional["SignerClient"] = None,
        cosigner_component_key: str = "",
        cosigner_resolver: Optional[Any] = None,
        timeout: Optional[float] = None,
    ) -> SendResult:
        """Send transactions built with algosdk's own constructors, such as
        ``transaction.PaymentTxn``, through send_prepared.

        For each distinct sender it reads the sender's account from the node
        and resolves the signing address as the prepare_* helpers do
        (resolve_auth_address: the sender, or the auth address the chain
        reports when it is rekeyed). It wraps each transaction, in the order
        given, in a PreparedTransaction that names its sender's signing
        address and sets nothing else, and sends the group with
        send_prepared. It runs none of the prepare_* preflight checks, such as
        balances and opt-ins.

        The call does not modify the transaction objects you pass in. It
        validates and submits the signer's returned group using the existing
        prepared-send flow. Use the transaction IDs in the result.

        Two rules on what you pass:

        - A rotating account accepts a validity window of at most
          ROTATING_MAX_VALIDITY_WINDOW (100) rounds, and algosdk's
          suggested_params() gives 1000, so a rotating sender's transaction
          built with the defaults is refused unless you set
          ``refresh_validity`` or build it with a window of 100 rounds or
          less.
        - A group ID you set is kept, and the SDK then refuses an answer in
          which the signer raised a fee, appended a transaction or changed
          the group ID (a rotating account's transaction that carries one is
          refused before anything is signed), so transactions whose accounts
          need a fee raise or resource dummies cannot be sent with one: leave
          the group ID unset and let the signer group them.

        The options, the result and the errors are send_prepared's; see its
        documentation for how a send behaves. An empty list is refused. The
        call itself reads each distinct sender's account once, and the
        signer's keys once, before it hands the group to send_prepared, which
        makes its own reads as documented there. A failed account lookup is a
        plain SignerError (or SendTimeoutError when the call's ``timeout``
        ended it) naming the transaction's position and sender. A failed
        resolution of a sender is raised as it is, the same object, with a
        note (``add_note``) naming the position and sender. A failed read of
        the signer's keys, such as a locked or unreachable signer, is raised
        as it is and names no transaction. All are raised before anything is
        signed.
        """
        options = _SendOptions(
            no_wait=no_wait,
            wait_rounds=wait_rounds,
            refresh_validity=refresh_validity,
            cosigner_client=cosigner_client,
            cosigner_component_key=cosigner_component_key,
            cosigner_resolver=cosigner_resolver,
        )
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not isinstance(txns, (list, tuple)):
            raise ValueError("txns must be a list of algosdk Transaction objects")
        if not txns:
            raise ValueError("txns is empty: there is no transaction to send")
        with _time_limit(timeout):
            algod_client = _limited_algod(algod_client)
            slots = []
            # Each distinct sender is read and resolved once here, against one
            # read of the signer's keys; the prepared send makes its own reads.
            keys: Optional[List[KeyInfo]] = None
            auth_by_sender: Dict[str, str] = {}
            for index, txn in enumerate(txns):
                if not isinstance(txn, transaction.Transaction):
                    raise ValueError(
                        f"transaction {index}: a {type(txn).__name__}, not an algosdk Transaction"
                    )
                sender = txn.sender
                if sender not in auth_by_sender:
                    # As resolve_auth_address does: the signer lists
                    # addresses canonically.
                    _refuse_alternate_spelling(sender, f"transaction {index}: sender")
                    try:
                        info = algod_client.account_info(sender)
                    except Exception as e:
                        raise _node_error(
                            f"transaction {index}: read the account of sender {sender}", e
                        ) from e
                    # The signer's keys are not this sender's: a failure to
                    # read them is raised as it is.
                    if keys is None:
                        keys = self.list_keys_if_keyset_changed()
                    try:
                        resolved = self._resolve_auth(sender, info, keys)
                    except Exception as e:
                        # The original error, its class and attributes kept,
                        # with a note naming the position and sender.
                        _add_note(e, f"transaction {index}, sender {sender}")
                        raise
                    auth_by_sender[sender] = resolved.auth_address
                slots.append(
                    PreparedTransaction(transaction=txn, auth_address=auth_by_sender[sender])
                )
            return self._send_prepared(algod_client, PreparedGroup(slots), options, False)

    def submit_signed_group(
        self,
        algod_client: Any,
        signed_group: List[bytes],
        *,
        no_wait: bool = False,
        wait_rounds: int = 0,
    ) -> SendResult:
        """Submit a signed group exactly as given and, unless told not to,
        wait for confirmation. It signs nothing.

        Use it to submit a group from sign_prepared_rotating, or to submit
        again the signed_group a SubmissionError kept: the same bytes can
        execute only once. It submits and waits as a send does, with
        algosdk's send_raw_transaction and wait_for_confirmation, and raises
        their failures as SubmissionError. ``signed_group`` is a list with
        one entry per transaction, in group order, each the raw msgpack
        bytes of one canonically encoded signed transaction; a group of
        several must carry the group ID computed over itself. An entry that
        is not bytes, such as a hex or base64 string, is refused with a
        ValueError naming its position, before anything is posted.
        """
        if algod_client is None:
            raise ValueError("algod_client is required")
        options = _SendOptions(no_wait=no_wait, wait_rounds=wait_rounds)
        if not isinstance(signed_group, (list, tuple)):
            raise ValueError(
                "signed_group must be a list of signed transactions, each one's raw bytes"
            )
        entries = [
            _caller_signed_bytes(entry, f"signed group position {index}")
            for index, entry in enumerate(signed_group, start=1)
        ]
        result = SendResult(signed_group=entries, original_count=len(entries))
        _describe_signed_group(result)
        _submit_and_track(algod_client, result, options)
        return result

    def _send_prepared(
        self,
        algod_client: Any,
        group: Any,
        options: "_SendOptions",
        intent_built: bool,
    ) -> SendResult:
        """send_prepared. intent_built says the SDK built the group's
        transactions itself, so it may rebuild their validity rounds."""
        if algod_client is None:
            raise ValueError("algod_client is required")
        if isinstance(group, PreparedTransaction):
            group = PreparedGroup([group])
        if not isinstance(group, PreparedGroup):
            raise ValueError("group must be a PreparedGroup or a PreparedTransaction")
        flow, left_rotation = self._classify_send(group)
        # A rotating account is signed for by another key only when the chain
        # says it is rekeyed to that key. Without this a caller could have an
        # ordinary key sign a rotating account's transaction, outside the
        # rotating rules: refused by the network today, but signed.
        for index in left_rotation:
            item = group.transactions[index]
            sender = cast(transaction.Transaction, item.transaction).sender
            try:
                info = algod_client.account_info(sender)
            except Exception as e:
                raise _node_error(
                    f"prepared transaction {index}: read the authorizer of rotating account "
                    f"{sender}",
                    e,
                ) from e
            if _address_key(_extract_auth_address(info)) != item.auth_address:
                raise UnsupportedGroupError(
                    f"prepared transaction {index}: it names auth address {item.auth_address}, "
                    f"but rotating account {sender} is not rekeyed to it"
                )

        # Nothing has been asked of the signer yet, so a time limit that has
        # passed is a plain stop, not an unknown outcome.
        _check_time_left("before anything was asked to sign")

        if flow == SIGNING_FLOW_ROTATING1:
            return self._send_rotating(
                algod_client,
                group.transactions[0],
                options,
                intent_built or options.refresh_validity,
            )

        # An unknown outcome from here on names the group's last valid round.
        # It is computed once, here, before anything is asked to sign, and a
        # position whose round is not an unsigned integer is refused. The
        # signer never changes a validity round (it may raise fees, append
        # dummies on the first transaction's window, and set the group ID),
        # so it is the signed group's round too.
        last_valid = _earliest_last_valid(
            [cast(transaction.Transaction, item.transaction) for item in group.transactions],
            "prepared transaction",
            start=0,
            error=ValueError,
        )
        result = SendResult(flow=flow, original_count=len(group.transactions))
        if flow == SIGNING_FLOW_COSIGNED2:
            try:
                signed = sign_prepared_cosigned_group(
                    user_client=self,
                    prepared_group=group,
                    cosigner_client=options.cosigner_client,
                    cosigner_resolver=options.cosigner_resolver,
                    cosigner_component_key=options.cosigner_component_key,
                )
            except Exception as e:
                # The sequence makes several approval-bearing requests. One
                # that ended with no answer may have released a signature, and
                # the last of them releases the whole group. The error names
                # that request.
                lost = _lost_answer(e)
                if lost is not None:
                    cause = _unknown_cause(e)
                    raise SignOutcomeUnknownError(
                        cause,
                        request_id=getattr(lost, "request_id", ""),
                        last_valid=last_valid,
                    ) from cause
                raise
            result.signed_group = list(signed.signed_group)
            result.mutations = copy.deepcopy(signed.plan_mutations)
            result.cosigned = signed
            released_by = (
                signed.bounded_assembly_response.request_id
                if signed.bounded_assembly_response is not None
                else ""
            )
            sign_entries: Optional[List[Dict[str, Any]]] = None
            # The /sign answer of the ordinary flow, as hex.
            signed_hex: Optional[List[str]] = None
        else:
            response, released_by, sign_entries = self._sign_for_send(group, last_valid)
            signed_hex = response.signed
            result.mutations = copy.deepcopy(response.mutations)

        try:
            if signed_hex is not None:
                result.signed_group = _signed_group_from_hex(signed_hex)
            _describe_signed_group(result)
        except SignerError:
            raise
        except Exception as e:
            # The group is signed and nothing is submitted yet: a fault in
            # describing it leaves the outcome unknown, as on the rotating
            # path. A refusal by the checks stays a refusal.
            raise SignOutcomeUnknownError(
                _verification_error("verify signed group: ", e),
                request_id=released_by,
                requests=sign_entries,
                last_valid=last_valid,
            ) from e
        _submit_and_track(algod_client, result, options)
        return result

    def _classify_send(self, group: PreparedGroup) -> tuple[str, List[int]]:
        """Pick the one signing flow for the whole group from the signer's
        records, or refuse a group unified sending does not cover. Nothing has
        been signed when it returns.

        The second value lists the positions whose sender is a rotating
        account and which name another held key: the caller must confirm on
        the chain that the account is rekeyed to that key before anything is
        signed.
        """
        if not group.transactions:
            raise ValueError("prepared group is empty")
        keys = self.list_keys_if_keyset_changed()
        flow = ""
        left_rotation: List[int] = []
        for index, item in enumerate(group.transactions):
            if item.signed_transaction:
                raise UnsupportedGroupError(
                    f"prepared transaction {index}: it is already signed; use the lower-level "
                    "signing calls for a pre-signed position"
                )
            if item.transaction is None:
                raise ValueError(f"prepared transaction {index}: transaction is required")
            if not item.auth_address:
                raise UnsupportedGroupError(
                    f"prepared transaction {index}: it names no auth address, so this signer "
                    "does not sign it"
                )
            auth = item.auth_address
            # Both are compared with the signer's records, which spell
            # addresses canonically. Another spelling of the same account would
            # be taken for another account, so it is refused, as the Go SDK's
            # address decoding refuses it.
            sender = item.transaction.sender
            _refuse_alternate_spelling(sender, f"prepared transaction {index}: sender")
            _refuse_alternate_spelling(auth, f"prepared transaction {index}: auth address")
            # A rotating account is recognised by its own record: once it has
            # rotated, its on-chain authorizer is a stage address the signer
            # does not list. It signs alone, and as itself.
            # A position that names another key the signer holds says the
            # account left rotation for that key. It is routed by that key
            # once the chain confirms the rekey.
            names_another_key = auth != sender and _find_spendable_key(keys, auth) is not None
            own = _find_spendable_key(keys, sender)
            own_rotating = own is not None and own.signing_flow == SIGNING_FLOW_ROTATING1
            if own_rotating and names_another_key:
                left_rotation.append(index)
            elif own_rotating:
                if len(group.transactions) != 1:
                    raise UnsupportedGroupError(
                        f"prepared transaction {index}: {sender} is a rotating account, which "
                        "sends one transaction alone; the signer forms its group"
                    )
                if auth != sender:
                    raise UnsupportedGroupError(
                        f"prepared transaction {index}: it names auth address {auth}, but "
                        f"{sender} is a rotating account and signs as itself"
                    )
                return SIGNING_FLOW_ROTATING1, []
            key = _find_spendable_key(keys, auth)
            if key is None:
                raise KeyNotFoundError(
                    f"prepared transaction {index}: {auth} is not available for signing"
                )
            if key.signing_flow == "":
                continue
            if key.signing_flow == SIGNING_FLOW_COSIGNED2:
                if _cosigned_position_needs_cosigned_flow(key, item.transaction):
                    flow = SIGNING_FLOW_COSIGNED2
                continue
            if key.signing_flow == SIGNING_FLOW_ROTATING1:
                raise UnsupportedGroupError(
                    f"prepared transaction {index}: it names rotating account {auth} as the "
                    "auth address of another sender; a rotating account signs only its own "
                    "transactions"
                )
            raise UnsupportedSigningFlowError(
                f"prepared transaction {index}: key {auth} requires signing flow "
                f"{key.signing_flow!r}; upgrade the SDK"
            )
        return flow, left_rotation

    def _sign_for_send(
        self, group: PreparedGroup, last_valid: int
    ) -> tuple[GroupSignResponse, str, List[Dict[str, Any]]]:
        """The ordinary /sign flow for a send: sign_requests, with an exchange
        that ended with no usable answer, or whose answer the checks faulted
        on, told apart from a refusal. Returns the response, the request ID
        and the entries sent. ``last_valid`` is the group's earliest last
        valid round, computed before anything was asked to sign."""
        sign_entries = group.to_sign_requests()
        request_id = _new_sign_request_id()
        try:
            return (
                self.sign_requests(sign_entries, request_id=request_id),
                request_id,
                sign_entries,
            )
        except SignerError as e:
            if _answer_lost(e):
                cause = _unknown_cause(e)
                raise SignOutcomeUnknownError(
                    cause,
                    request_id=request_id,
                    requests=sign_entries,
                    last_valid=last_valid,
                ) from cause
            raise

    # -------------------------------------------------------------------------
    # Rotating accounts
    # -------------------------------------------------------------------------

    def prepare_rotating(
        self,
        txn: transaction.Transaction,
        *,
        app_call_info: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> "PreparedRotating":
        """Ask the signer to prepare one transaction from a rotating account,
        and check the group it returns. Nothing is signed.

        ``timeout`` is a limit, in seconds, on the call; when it passes,
        SendTimeoutError is raised. None (the default) sets none.

        The transaction must be ungrouped, set no rekey_to, not close the
        account, and have a validity window of at most
        ROTATING_MAX_VALIDITY_WINDOW rounds. The signer may set rekey_to to
        the next stage's address, raise the fee, assign a group ID and append
        canonical resource dummies. Any other change, a report that disagrees
        with the bytes, or a fee raise above the client's max fee increase is
        an error.

        ``app_call_info`` is optional app-call metadata shown to the operator
        when the prepared spend is signed. The signer checks it against the
        spend's bytes and does not sign it.
        """
        with _time_limit(timeout):
            return self._prepare_rotating(txn, app_call_info)

    def _prepare_rotating(
        self, txn: transaction.Transaction, app_call_info: Optional[Dict[str, str]]
    ) -> "PreparedRotating":
        if not isinstance(txn, transaction.Transaction):
            raise ValueError("transaction is required")
        # The account is named to the signer as the transaction's sender.
        _require_canonical_address(txn.sender, "sender")
        _check_rotating_shape(txn)
        _check_rotating_window(txn)
        original = bytes.fromhex(encode_transaction(txn))
        # The prepared group is held to the ceiling in force now.
        max_fee_increase = self.max_fee_increase
        body = {"account": txn.sender, "txn_bytes_hex": original.hex()}
        try:
            resp = self.session.post(
                f"{self.base_url}/sign/rotating/prepare",
                json=body,
                timeout=self._timeout_for(GROUP_PLAN_TIMEOUT),
            )
        except requests.RequestException as e:
            raise _connection_error(e) from e
        if resp.status_code != 200:
            raise self._signing_http_error(resp, "Rotating prepare failed")
        # Read by the same rule as a sign answer, but preparing releases
        # nothing: an answer that cannot be read is a plain failure.
        try:
            data = _read_json(resp)
        except ValueError as e:
            raise SignerError(f"Server returned invalid JSON: {resp.text[:200]}") from e
        if not isinstance(data, dict):
            raise SignerError("failed to decode response: the prepare answer is not a JSON object")
        try:
            answer = _typed_answer(data, _ROTATING_PREPARE_RESPONSE_SHAPE)
        except _WireShapeError as e:
            raise SignerError(f"failed to decode response: {e}") from e
        return _new_prepared_rotating(original, answer, max_fee_increase, app_call_info)

    def simulate_prepared_rotating(
        self, algod_client: Any, prepared: "PreparedRotating"
    ) -> SimulationResult:
        """Simulate a prepared rotating group, unsigned, through the caller's
        algod, with the node taking each signer from the chain. It never
        signs. A failed simulation, and an answer without exactly one group
        result or with the wrong count of transaction results, is reported in
        the result's ``failed`` and ``failure_message`` fields, not raised.

        It checks the group's effects. It does not prove the stage's
        signatures will pass: the node runs the stage program only on the
        signed group.
        """
        if algod_client is None:
            raise ValueError("algod_client is required")
        if not isinstance(prepared, PreparedRotating):
            raise ValueError("prepared rotating group is required")
        try:
            prepared._verify()
        except SignerError as e:
            raise _verification_error("verify prepared rotating group: ", e) from e
        txns = prepared._decoded()
        unsigned = [transaction.SignedTransaction(txn, None) for txn in txns]
        response = _run_simulation(algod_client, unsigned, allow_empty_signatures=True)
        failure = _simulation_failure(response, len(unsigned))
        return SimulationResult(
            tx_ids=[txn.get_txid() for txn in txns],
            transactions=prepared.transactions,
            signed_group=[],
            response=response,
            mutations=prepared.mutations,
            failed=bool(failure),
            failure_message=failure,
        )

    def sign_prepared_rotating(
        self,
        prepared: "PreparedRotating",
        *,
        request_id: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> RotatingSignResult:
        """Ask the signer to sign a prepared rotating group, wait for operator
        approval, and check the signed group against the prepared one. It
        does not submit: see submit_signed_group.

        ``request_id`` is the sign request's ID, for cancel_sign_request and
        the signer's audit log; by default the SDK creates one. It is not an
        idempotency key.

        If the answer never arrives, cannot be read, or cannot be checked
        because the check itself fails, it raises SignOutcomeUnknownError,
        whose ``request_id`` names the request and whose ``rotating`` holds
        the prepared group. Calling sign_prepared_rotating
        again with that same prepared group is the safe recovery: it asks for
        the same transaction, with the same IDs, and builds no second spend.
        It needs approval again, and it succeeds only while the stage is still
        live and the window still acceptable. If that retry is refused, do not
        prepare a replacement until the first attempt's outcome is known;
        rotating_stage_changed in particular means a transaction from that
        stage has confirmed.

        ``timeout`` is a limit, in seconds, on the call; None (the default)
        sets none. When it passes before the sign request is posted,
        SendTimeoutError is raised and nothing was signed. When it passes
        while the request waits for approval, a best-effort /sign/cancel is
        sent and SignOutcomeUnknownError is raised, with the SendTimeoutError
        as its error.
        """
        with _time_limit(timeout):
            return self._sign_prepared_rotating(prepared, request_id)

    def _sign_prepared_rotating(
        self, prepared: "PreparedRotating", request_id: Optional[str]
    ) -> RotatingSignResult:
        if not isinstance(prepared, PreparedRotating):
            raise ValueError("prepared rotating group is required")
        # The binding is checked again at the signing boundary.
        try:
            last_valid = prepared._verify()
        except SignerError as e:
            raise _verification_error("verify prepared rotating group: ", e) from e
        if not request_id:
            request_id = _new_sign_request_id()
        _validate_sign_request_id(request_id, required=True)
        body: Dict[str, Any] = {
            "request_id": request_id,
            "account": prepared.account,
            "transactions": prepared.transactions,
        }
        if prepared._app_call_info:
            body["app_call_info"] = copy.deepcopy(prepared._app_call_info)

        try:
            resp = self._post_approval("/sign/rotating/sign", request_id, body)
            if resp.status_code != 200:
                raise self._signing_http_error(resp, "Rotating sign failed")
            answer = _rotating_sign_answer(
                _approval_answer(resp, "Server returned invalid JSON", request_id=request_id),
                request_id,
            )
        except (_AnswerLostError, _AnswerUnreadError) as e:
            cause = _unknown_cause(e)
            raise SignOutcomeUnknownError(
                cause,
                request_id=request_id,
                rotating=prepared,
                last_valid=last_valid,
            ) from cause
        except BaseException as e:
            # An interrupt while approval was pending leaves the same unknown
            # as a lost answer, and the same recovery: sign this group again.
            _mark_interrupt(e, _ROTATING_INTERRUPT_NOTE, aplane_rotating=prepared)
            raise
        try:
            result = prepared._verify_signed(answer)
        except SignerError as e:
            raise _verification_error("verify signer response: ", e) from e
        except Exception as e:
            # A fault in the check itself, after a 200: the signature is out
            # and its group unchecked. The outcome is unknown, and the caller
            # needs the request and the prepared group to sign it again.
            raise SignOutcomeUnknownError(
                _verification_error("verify signer response: ", e),
                request_id=request_id,
                rotating=prepared,
                last_valid=last_valid,
            ) from e
        result.request_id = request_id
        result._last_valid = last_valid
        return result

    def _send_rotating(
        self,
        algod_client: Any,
        item: PreparedTransaction,
        options: "_SendOptions",
        refresh: bool,
    ) -> SendResult:
        """The rotating1 flow for one transaction: prepare, check the prepared
        group, simulate it unsigned, then sign and submit exactly those bytes.
        A failed check or simulation happens before any key is used.

        ``refresh`` says the validity rounds may be rebuilt: always for a
        transaction the SDK built from an intent, and for a supplied one only
        when the caller set refresh_validity. A supplied transaction is
        otherwise sent as given.

        An attempt is repeated, at most _ROTATING_SEND_ATTEMPTS times, only
        when the signer said that attempt released no signature: it has not
        found the live stage yet, the account's authorizer moved between
        prepare and sign, or the window was not current at signing. Every
        attempt needs approval again. A sign whose answer never arrived, and
        any failure after submission, ends the send: it never builds a
        replacement spend on its own.
        """
        if _encode_lsig_args_or_none(item.lsig_args):
            raise UnsupportedGroupError(
                "a rotating account takes no LogicSig arguments from the caller"
            )
        # prepare_rotating refuses a spend of the wrong shape, or with a
        # window over the limit, before it asks the signer anything.
        txn = copy.deepcopy(cast(transaction.Transaction, item.transaction))
        attempt = 1
        while True:
            last_attempt = attempt == _ROTATING_SEND_ATTEMPTS
            # The signer signs only while the window is current. Checking here
            # saves the operator an approval that could not lead to a
            # signature.
            try:
                current_round = _last_round(algod_client.status())
            except Exception as e:
                raise _node_error("read current round", e) from e
            if not _rotating_window_current(txn, current_round):
                if not refresh:
                    _check_rotating_window(txn)
                    first, last = _txn_rounds(txn)
                    raise SignerError(
                        f"validity rounds {first}-{last} are not current at round "
                        f"{current_round}: a rotating account signs only while first valid is "
                        f"at most {ROTATING_MAX_LEAD} rounds ahead and at least "
                        f"{ROTATING_MIN_REMAINING} rounds remain (rebuild the transaction, or "
                        "set refresh_validity)"
                    )
                txn = _refresh_rotating_validity(algod_client, txn, widen=False)

            try:
                prepared = self.prepare_rotating(txn, app_call_info=item.app_call_info)
            except SignerError as e:
                if e.code == ERR_CODE_ROTATING_STAGE_UNPROVEN and not last_attempt:
                    backoff = attempt * _ROTATING_UNPROVEN_BACKOFF
                    remaining = _time_remaining()
                    if remaining is not None and remaining <= backoff:
                        # The wait to retry would outlast the time limit.
                        time.sleep(max(remaining, 0))
                        raise SendTimeoutError(
                            f"{e} (and the wait to retry ended: "
                            f"{_time_limit_error('before preparing again')})",
                            code=e.code,
                        ) from e
                    time.sleep(backoff)
                    attempt += 1
                    continue
                raise

            try:
                signed = self._simulate_and_sign_rotating(algod_client, prepared)
            except SignerError as e:
                if e.code == ERR_CODE_ROTATING_STAGE_CHANGED and not last_attempt:
                    attempt += 1
                    continue
                if e.code == ERR_CODE_ROTATING_WINDOW_NOT_CURRENT and refresh and not last_attempt:
                    # The same window length would leave the operator no more
                    # time, so the retry takes the longest.
                    txn = _refresh_rotating_validity(algod_client, txn, widen=True)
                    attempt += 1
                    continue
                raise

            try:
                return self._submit_rotating(algod_client, prepared, signed, txn, attempt, options)
            except BaseException as e:
                _mark_interrupt(e, _ROTATING_INTERRUPT_NOTE, aplane_rotating=prepared)
                raise

    def _simulate_and_sign_rotating(
        self, algod_client: Any, prepared: "PreparedRotating"
    ) -> RotatingSignResult:
        """Simulate a prepared rotating group unsigned, then sign it. An
        interrupt carries the prepared group."""
        try:
            try:
                simulation = self.simulate_prepared_rotating(algod_client, prepared)
            except SendTimeoutError:
                raise
            except SignerError as e:
                raise SignerError(
                    f"simulate prepared rotating group; nothing was signed: {e}"
                ) from e
            if simulation.failed:
                raise RotatingPreflightError(prepared, simulation.failure_message)
            # Nothing has been asked to sign yet, so a time limit that has
            # passed is a plain stop, not an unknown outcome.
            _check_time_left("before the prepared rotating group was sent to be signed")
            return self.sign_prepared_rotating(prepared)
        except BaseException as e:
            _mark_interrupt(e, _ROTATING_INTERRUPT_NOTE, aplane_rotating=prepared)
            raise

    def _submit_rotating(
        self,
        algod_client: Any,
        prepared: "PreparedRotating",
        signed: RotatingSignResult,
        txn: transaction.Transaction,
        attempt: int,
        options: "_SendOptions",
    ) -> SendResult:
        """Submit a signed rotating group exactly as signed, and track it."""
        try:
            result = SendResult(
                flow=SIGNING_FLOW_ROTATING1,
                signed_group=list(signed.signed_group),
                original_count=1,
                mutations=prepared.mutations,
                rotating=RotatingSendDetails(
                    stage=signed.stage,
                    target=signed.target,
                    rekey_to=prepared.rekey_to,
                    attempts=attempt,
                    transaction=copy.deepcopy(txn),
                    request_id=signed.request_id,
                ),
            )
            _describe_signed_group(result)
        except SignerError:
            raise
        except Exception as e:
            # The stage has signed and nothing is submitted yet: as in
            # sign_prepared_rotating, a fault here leaves the outcome unknown,
            # and the recovery is to sign the same prepared group again.
            raise SignOutcomeUnknownError(
                _verification_error("verify signed group: ", e),
                request_id=signed.request_id,
                rotating=prepared,
                last_valid=signed._last_valid,
            ) from e
        _submit_and_track(algod_client, result, options)
        return result


# -----------------------------------------------------------------------------
# Cosigner discovery
# -----------------------------------------------------------------------------

# Time limits of one discovery sweep: per endpoint, and for the whole sweep.
_COSIGNER_ENDPOINT_TIMEOUT = 10.0
_COSIGNER_SWEEP_TIMEOUT = 30.0
# How many endpoints a sweep probes at once.
_COSIGNER_SWEEP_WORKERS = 4
# The endpoint registry's limit on cosigner endpoints.
_MAX_COSIGNER_ENDPOINTS = 12
_WITNESS_KEY_ID_DOMAIN = b"APLANE_WITNESS_KEY_ID_V1"

# The state of a cosigner endpoint after a sweep, as a discovery error names it.
_ENDPOINT_OK = "ok"
_ENDPOINT_UNREACHABLE = "unreachable"
_ENDPOINT_LOCKED = "locked"
_ENDPOINT_AUTHENTICATION_FAILED = "authentication failed"
_ENDPOINT_INVALID_METADATA = "invalid cosigner metadata"
_ENDPOINT_CONFIGURATION_INVALID = "configuration invalid"


def witness_key_id(key_type: str, public_key: bytes) -> str:
    """The 52-character Witness Key ID of a witness key: base32 (RFC 4648 alphabet,
    uppercase, no padding) of SHA-512/256 over the domain
    APLANE_WITNESS_KEY_ID_V1, the key type (UTF-8) and the raw public key,
    each prefixed by its length as a 4-byte big-endian integer. Key types are
    opaque here: the public key's length is not checked against one."""
    encoded = bytearray()
    for value in (_WITNESS_KEY_ID_DOMAIN, key_type.encode("utf-8"), bytes(public_key)):
        encoded += len(value).to_bytes(4, "big")
        encoded += value
    return base64.b32encode(encoding.checksum(bytes(encoded))).decode().rstrip("=")


_GO_SHORT_ESCAPES = {
    "\a": "\\a",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
    "\v": "\\v",
}


def _go_quote(value: str) -> str:
    """value in double quotes, escaped as Go's %q (strconv.Quote) escapes it,
    so a discovery message reads the same in every SDK: \\" and \\\\; the
    short escapes \\a \\b \\f \\n \\r \\t \\v; \\xNN (lowercase hex) for every
    other C0 control and DEL; \\uNNNN or \\UNNNNNNNN for every other character
    that is not printable (C1 controls among them); every printable
    character as it is. A lone surrogate, which Go would hold as invalid
    UTF-8, is \\xNN per byte, as Go writes those."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"' or ch == "\\":
            out.append("\\" + ch)
        elif 0xD800 <= code <= 0xDFFF:
            raw = (
                bytes([code - 0xDC00])
                if 0xDC80 <= code <= 0xDCFF
                else ch.encode("utf-8", "surrogatepass")
            )
            out.extend(f"\\x{byte:02x}" for byte in raw)
        elif ch.isprintable():
            # Python's printable set is Go's strconv.IsPrint: letters, marks,
            # numbers, punctuation, symbols and the ASCII space.
            out.append(ch)
        elif ch in _GO_SHORT_ESCAPES:
            out.append(_GO_SHORT_ESCAPES[ch])
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        elif code < 0x10000:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    out.append('"')
    return "".join(out)


def _witness_public_key_hex(value: Any) -> Optional[str]:
    """A witness public key's hex as it is held and compared: lowercase. None
    when it is not hex, or is empty."""
    if not isinstance(value, str) or not value or _HEX.fullmatch(value) is None:
        return None
    return value.lower()


class _ProbeFailed(Exception):
    """Why a cosigner endpoint could not be used: one of the endpoint states."""

    def __init__(self, state: str, detail: str = ""):
        super().__init__(detail)
        self.state = state


@dataclass
class _CosignerProbe:
    """One cosigner endpoint after a sweep."""

    alias: str
    state: str
    client: Optional["SignerClient"] = None
    # The witness keys it lists: (key type, lowercase public key hex, the
    # record's address, which is the key's Witness Key ID).
    keys: List[tuple] = field(default_factory=list)
    detail: str = ""
    # The SSH host key mismatch error's text, when it gave one.
    host_key_mismatch: str = ""


def _cosigner_resolution_order(targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Targets in the order their cosigners are resolved: by component key
    type, then lowercase public key hex, then position. A failure is reported
    for the first required key in that order."""
    return sorted(
        targets,
        key=lambda target: (
            str(target.get("cosigner_component_key_type") or ""),
            str(target.get("cosigner_public_key_hex") or "").lower(),
            target["target_index"],
        ),
    )


def _client_connection_open(client: Any) -> bool:
    """Whether a signer client can still be used: not closed, and its SSH
    tunnel, when it has one, still up. A client with no tunnel is open until
    it is closed. A local check; no request is made."""
    if client is None or getattr(client, "_closed", False):
        return False
    tunnel = getattr(client, "_tunnel", None)
    return tunnel is None or bool(getattr(tunnel, "active", True))


class EndpointCosignerResolver:
    """Finds a cosigned account's cosigner in the client's endpoint registry
    (endpoints.yaml), and resolves each cosigned target to that endpoint's
    client and the witness key's Witness Key ID.

    On first use it connects to every endpoint with role ``cosigner`` (at
    most 12), each with its own identity file and known_hosts path, as a
    signer endpoint is connected, and reads its /keys: at most 4 endpoints at
    once, 10 seconds per endpoint and 30 seconds for the whole sweep. A
    record counts when it is a witness key with a key type; its public key
    must be hex and its address the Witness Key ID derived from its key type
    and public key, or the endpoint's listing is invalid as a whole. The
    sweep is kept; a required key it does not hold, or holds only through a
    connection that has since closed or whose SSH link is down, makes one
    fresh sweep per resolve call.

    A witness key must be listed by exactly one endpoint that answered. When
    none or more than one does, when no cosigner endpoint is configured, or
    when any cosigner endpoint's SSH host key differs from the pinned one,
    resolving raises CosignerDiscoveryError.

    It is a cosigner resolver: pass it as ``cosigner_resolver``, or call it
    with a target, or call resolve(). The connections it opens belong to it:
    close it when done (it is a context manager). A SignerClient made by
    from_env makes one of its own when a cosigned send names no cosigner,
    and closes it with itself.

    Args:
        data_dir: the client data directory whose endpoints.yaml is read; by
            default APCLIENT_DATA, as SignerClient.from_env reads it
        registry: an endpoint registry already loaded, in place of data_dir
        timeout, trust_on_first_use, ssh_setup_timeout: the connection
            options of each cosigner client, as for SignerClient.from_env
    """

    def __init__(
        self,
        data_dir: Optional[str] = None,
        *,
        registry: Optional[ClientEndpointRegistry] = None,
        timeout: Optional[int] = None,
        trust_on_first_use: bool = False,
        ssh_setup_timeout: float = DEFAULT_SSH_SETUP_TIMEOUT,
    ):
        if registry is None:
            registry = load_client_endpoint_registry(_resolve_data_dir(data_dir))
        elif data_dir is not None:
            raise ValueError("pass data_dir or registry, not both")
        if not isinstance(registry, ClientEndpointRegistry):
            raise ValueError("registry must be a ClientEndpointRegistry")
        if (
            isinstance(ssh_setup_timeout, bool)
            or not isinstance(ssh_setup_timeout, (int, float))
            or not math.isfinite(ssh_setup_timeout)
            or ssh_setup_timeout <= 0
        ):
            raise SignerError("SSH setup timeout must be positive")
        self._registry = registry
        self._timeout = timeout
        self._trust_on_first_use = trust_on_first_use
        self._ssh_setup_timeout = ssh_setup_timeout
        self._lock = threading.RLock()
        # The last sweep, by alias; None before one, and after a sweep that
        # failed.
        self._probes: Optional[Dict[str, _CosignerProbe]] = None
        self._closed = False
        self._sweeps = 0
        # How an endpoint is connected; a test replaces it.
        self._connect: Callable[[ClientEndpointConfig], "SignerClient"] = self._connect_endpoint

    def __call__(self, target: Dict[str, Any]) -> tuple:
        """Resolve a cosigned target, as a cosigner resolver: the target's
        cosigner_public_key_hex and cosigner_component_key_type name the
        witness key. Returns (client, component_key)."""
        return self.resolve(
            target.get("cosigner_public_key_hex", ""),
            target.get("cosigner_component_key_type", ""),
        )

    def resolve(self, cosigner_public_key_hex: str, component_key_type: str) -> tuple:
        """The (client, component key) for the witness key of
        component_key_type with public key cosigner_public_key_hex (hex,
        either case): the one endpoint that lists it, and the Witness Key ID
        it lists it under. Raises CosignerDiscoveryError otherwise."""
        public_key = _witness_public_key_hex(cosigner_public_key_hex)
        if public_key is None:
            raise CosignerDiscoveryError(
                f"cosigner discovery: the account's cosigner public key "
                f"{_go_quote(str(cosigner_public_key_hex))} is not valid hex"
            )
        if not component_key_type or not isinstance(component_key_type, str):
            raise CosignerDiscoveryError("cosigner discovery: the account names no cosigner key type")
        key_type = component_key_type
        with self._lock:
            if self._closed:
                raise CosignerDiscoveryError("cosigner discovery: the resolver is closed")
            swept = False
            if self._probes is None:
                self._sweep()
                swept = True
            while True:
                probes = cast(Dict[str, _CosignerProbe], self._probes)
                listing = self._listing(probes, key_type, public_key)
                if listing or swept:
                    return self._choose(probes, listing, key_type, public_key)
                # A key the kept sweep does not hold: one fresh sweep.
                self._sweep()
                swept = True

    def close(self) -> None:
        """Close every connection the resolver opened. It cannot be used
        after."""
        with self._lock:
            self._closed = True
            probes, self._probes = self._probes or {}, None
        for probe in probes.values():
            if probe.client is not None:
                probe.client.close()

    def __enter__(self) -> "EndpointCosignerResolver":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    @staticmethod
    def _listing(probes: Dict[str, _CosignerProbe], key_type: str, public_key: str) -> List[str]:
        """The aliases of the live endpoints that list the key, sorted: those
        that answered, and whose connection is still open. A key an endpoint
        lists twice counts once. A kept connection that has since closed, or
        whose SSH link is down, does not list it, so it counts as a miss."""
        return [
            alias
            for alias in sorted(probes)
            if probes[alias].state == _ENDPOINT_OK
            and _client_connection_open(probes[alias].client)
            and any(key[0] == key_type and key[1] == public_key for key in probes[alias].keys)
        ]

    @staticmethod
    def _choose(
        probes: Dict[str, _CosignerProbe], listing: List[str], key_type: str, public_key: str
    ) -> tuple:
        key_id = witness_key_id(key_type, bytes.fromhex(public_key))
        if len(listing) > 1:
            names = ", ".join(f'"{alias}"' for alias in listing)
            raise CosignerDiscoveryError(
                f"cosigner discovery: Witness Key ID {key_id} ({key_type}) is listed by "
                f"endpoints {names}; each witness key needs exactly one endpoint"
            )
        if not listing:
            states = ", ".join(
                f"{_go_quote(alias)} {probes[alias].state}" for alias in sorted(probes)
            )
            raise CosignerDiscoveryError(
                f"cosigner discovery: no endpoint lists Witness Key ID {key_id} "
                f"({key_type}); endpoints: {states}"
            )
        probe = probes[listing[0]]
        address = next(
            key[2] for key in probe.keys if key[0] == key_type and key[1] == public_key
        )
        return cast("SignerClient", probe.client), address

    def _sweep(self) -> None:
        """Probe every cosigner endpoint and keep the result. An endpoint the
        last sweep found live keeps its connection and is read again; if that
        read fails, it is connected afresh. A connection the last sweep kept
        and this one does not is closed. A host key mismatch anywhere ends
        the sweep with that error, and so does the call's own time limit
        passing; then nothing is kept and every connection is closed."""
        endpoints = {
            alias: endpoint
            for alias, endpoint in self._registry.endpoints.items()
            if endpoint.role == "cosigner"
        }
        if not endpoints:
            raise CosignerDiscoveryError(
                f"cosigner discovery: {CLIENT_ENDPOINTS_FILE} lists no cosigner endpoint"
            )
        if len(endpoints) > _MAX_COSIGNER_ENDPOINTS:
            raise CosignerDiscoveryError(
                f"cosigner discovery: {CLIENT_ENDPOINTS_FILE} lists {len(endpoints)} cosigner "
                f"endpoints; the limit is {_MAX_COSIGNER_ENDPOINTS}"
            )
        if _time_limit_passed():
            raise _CosignerDiscoveryTimeoutError(
                f"cosigner discovery: {_time_limit_error('before cosigner discovery')}"
            )
        self._sweeps += 1
        previous, self._probes = self._probes or {}, None
        aliases = sorted(endpoints)
        sweep_deadline = time.monotonic() + _COSIGNER_SWEEP_TIMEOUT
        outer = _CALL_DEADLINE.get()
        aborted = threading.Event()

        def probe(alias: str) -> _CosignerProbe:
            now = time.monotonic()
            if aborted.is_set():
                return _CosignerProbe(alias, _ENDPOINT_UNREACHABLE, detail="not probed")
            if now >= sweep_deadline:
                return _CosignerProbe(
                    alias, _ENDPOINT_UNREACHABLE, detail="the sweep's time ran out first"
                )
            at = min(now + _COSIGNER_ENDPOINT_TIMEOUT, sweep_deadline)
            deadline = (at, at - now)
            if outer is not None and outer[0] < at:
                deadline = outer
            earlier = previous.get(alias)
            # A kept connection is read again only while it is open; one that
            # is not is closed below, and the endpoint connected afresh.
            reuse = (
                earlier.client
                if earlier is not None and _client_connection_open(earlier.client)
                else None
            )
            token = _CALL_DEADLINE.set(deadline)
            try:
                result = self._probe(alias, endpoints[alias], reuse)
            finally:
                _CALL_DEADLINE.reset(token)
            if result.host_key_mismatch:
                aborted.set()
            return result

        workers = min(_COSIGNER_SWEEP_WORKERS, len(aliases))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(contextvars.copy_context().run, probe, alias) for alias in aliases
            ]
            results = [future.result() for future in futures]
        live = {id(result.client) for result in results if result.client is not None}
        for earlier in previous.values():
            if earlier.client is not None and id(earlier.client) not in live:
                earlier.client.close()
        mismatch = next((result for result in results if result.host_key_mismatch), None)
        if mismatch is not None or _time_limit_passed():
            for result in results:
                if result.client is not None:
                    result.client.close()
            if mismatch is not None:
                raise CosignerDiscoveryError(
                    f"cosigner discovery: endpoint {_go_quote(mismatch.alias)}: "
                    f"{mismatch.host_key_mismatch}"
                )
            raise _CosignerDiscoveryTimeoutError(
                f"cosigner discovery: {_time_limit_error('during cosigner discovery')}"
            )
        self._probes = {result.alias: result for result in results}

    def _probe(
        self, alias: str, endpoint: ClientEndpointConfig, reuse: Optional["SignerClient"]
    ) -> _CosignerProbe:
        """Read the witness keys one endpoint lists: through its live
        connection from the last sweep when there is one and it still
        answers, else through a new one. A connection it does not keep is
        closed by the sweep."""
        if reuse is not None:
            try:
                return _CosignerProbe(
                    alias, _ENDPOINT_OK, client=reuse, keys=_read_witness_keys(reuse)
                )
            except Exception as e:
                if _time_limit_passed():
                    state = e.state if isinstance(e, _ProbeFailed) else _ENDPOINT_UNREACHABLE
                    return _CosignerProbe(alias, state, detail=str(e))
        client: Optional["SignerClient"] = None
        try:
            client = self._connect(endpoint)
            keys = _read_witness_keys(client)
        except _SSHHostKeyMismatchError as e:
            return _CosignerProbe(alias, _ENDPOINT_CONFIGURATION_INVALID, host_key_mismatch=str(e))
        except Exception as e:
            if client is not None:
                client.close()
            state = e.state if isinstance(e, _ProbeFailed) else _ENDPOINT_UNREACHABLE
            return _CosignerProbe(alias, state, detail=str(e))
        return _CosignerProbe(alias, _ENDPOINT_OK, client=client, keys=keys)

    def _connect_endpoint(self, endpoint: ClientEndpointConfig) -> "SignerClient":
        """Connect to a cosigner endpoint as a signer endpoint is connected,
        with its own identity file and known_hosts path."""
        try:
            parsed = urlparse(endpoint.url)
            port = parsed.port
        except ValueError as e:
            raise _ProbeFailed(_ENDPOINT_CONFIGURATION_INVALID, f"invalid url: {e}") from e
        if parsed.scheme != "ssh" or not parsed.hostname:
            raise _ProbeFailed(
                _ENDPOINT_CONFIGURATION_INVALID,
                f"url {_go_quote(str(endpoint.url))} is not ssh://host[:port]",
            )
        try:
            return SignerClient.connect_ssh(
                host=parsed.hostname,
                ssh_key_path=endpoint.identity_file,
                ssh_port=port or DEFAULT_SSH_PORT,
                timeout=self._timeout,
                known_hosts_path=endpoint.known_hosts_path,
                trust_on_first_use=self._trust_on_first_use,
                ssh_setup_timeout=self._ssh_setup_timeout,
            )
        except _SSHHostKeyMismatchError:
            raise
        except _SSHConfigError as e:
            raise _ProbeFailed(_ENDPOINT_CONFIGURATION_INVALID, str(e)) from e
        except AuthenticationError as e:
            raise _ProbeFailed(_ENDPOINT_AUTHENTICATION_FAILED, str(e)) from e
        except Exception as e:
            raise _ProbeFailed(_ENDPOINT_UNREACHABLE, str(e)) from e


def _read_witness_keys(client: "SignerClient") -> List[tuple]:
    """The witness keys a cosigner endpoint lists in /keys, as
    (key type, lowercase public key hex, Witness Key ID). Raises _ProbeFailed
    with the endpoint's state when they cannot be read; one record that fails
    its checks makes the whole listing invalid."""
    try:
        resp = client.session.get(
            f"{client.base_url}/keys", timeout=client._timeout_for(INVENTORY_TIMEOUT)
        )
    except (requests.RequestException, SendTimeoutError) as e:
        raise _ProbeFailed(_ENDPOINT_UNREACHABLE, str(e)) from e
    if resp.status_code != 200:
        code, message = client._error_parts(resp, f"HTTP {resp.status_code}")
        # A 401 is the connection's identity refused, whatever code it
        # carries; only then may the locked code say the signer is locked.
        if resp.status_code == 401:
            raise _ProbeFailed(_ENDPOINT_AUTHENTICATION_FAILED, message)
        if code == ERR_CODE_LOCKED:
            raise _ProbeFailed(_ENDPOINT_LOCKED, message)
        if resp.status_code == 403:
            raise _ProbeFailed(_ENDPOINT_AUTHENTICATION_FAILED, message)
        if resp.status_code >= 500:
            raise _ProbeFailed(_ENDPOINT_UNREACHABLE, message)
        raise _ProbeFailed(_ENDPOINT_CONFIGURATION_INVALID, message)
    try:
        data = _read_answer(resp, _KEYS_RESPONSE_SHAPE, "keys")
    except SignerError as e:
        raise _ProbeFailed(_ENDPOINT_INVALID_METADATA, str(e)) from e
    keys = []
    for index, record in enumerate(data["keys"]):
        address = record["address"]
        canonical = _canonical_address(address)
        if canonical is not None and canonical != address:
            raise _ProbeFailed(
                _ENDPOINT_INVALID_METADATA,
                f"key {index} address {_go_quote(address)} is a non-canonical spelling of "
                f"{canonical}",
            )
        if not record["is_witness_key"] or not record["key_type"]:
            continue
        public_key = _witness_public_key_hex(record["public_key_hex"])
        if public_key is None:
            raise _ProbeFailed(
                _ENDPOINT_INVALID_METADATA,
                f"witness key {_go_quote(address)} has no hex public key",
            )
        key_id = witness_key_id(record["key_type"], bytes.fromhex(public_key))
        if address != key_id:
            raise _ProbeFailed(
                _ENDPOINT_INVALID_METADATA,
                f"witness key {_go_quote(address)} is not the Witness Key ID {key_id} of its "
                "key",
            )
        keys.append((record["key_type"], public_key, address))
    return keys


def _component_signatures_by_index(
    response: ComponentResponse,
    schemes: Dict[int, str],
) -> Dict[int, Dict[str, str]]:
    """The cosigner signatures by target index. request_components has checked
    the response covers exactly the requested targets as cosigner components;
    each signature must also be in the scheme the account names for its
    cosigner."""
    signatures = {}
    for item in response.components:
        index = item["target_index"]
        want = schemes.get(index, "")
        if want and item.get("signature_scheme") != want:
            raise SignerError(
                f"cosigner signature for target {index} used scheme "
                f"{item.get('signature_scheme')!r}, want {want!r}"
            )
        signatures[index] = {"signature": item["signature"], "request_id": response.request_id}
    return signatures


def _component_request_for_indices(
    group_bytes_hex: List[str],
    indices: List[int],
    component_key: str,
    dummy_positions: Optional[List[int]] = None,
    app_call_info: Optional[Dict[int, Optional[Dict[str, str]]]] = None,
) -> ComponentRequest:
    dummy_positions = list(dummy_positions or [])
    app_call_info = dict(app_call_info or {})
    target_set = set(indices)
    targets = []
    for index in indices:
        target: Dict[str, Any] = {
            "target_index": index,
            "kind": COMPONENT_TARGET_KIND_COSIGNER,
            "component_key": component_key,
        }
        if app_call_info.get(index):
            target["app_call_info"] = app_call_info[index]
        targets.append(target)
    return ComponentRequest(
        group_bytes_hex=list(group_bytes_hex),
        targets=targets,
        contextual_positions=[
            {"target_index": index, "app_call_info": app_call_info.get(index)}
            for index in range(len(group_bytes_hex) - len(dummy_positions))
            if index not in target_set
        ] or None,
        dummy_positions=[{"target_index": index} for index in dummy_positions] or None,
    )


def _sign_cosigned_dummies(
    first_original: transaction.Transaction,
    group_id: Optional[bytes],
    dummies: List[transaction.Transaction],
    start_index: int,
) -> List[CosignedPassthroughItem]:
    """Sign the resource dummies a plan appended, after checking each is canonical."""
    _validate_canonical_dummies(first_original, group_id, dummies)
    passthrough = []
    for offset, txn in enumerate(dummies):
        signed_hex = _sign_canonical_dummy(txn).hex()
        passthrough.append(
            CosignedPassthroughItem(
                target_index=start_index + offset,
                signed_txn_hex=signed_hex,
                authorization=CosignedPassthroughAuthorization(
                    logic_sig_resources=_cosigned_dummy_lsig_resources()
                ),
            )
        )
    return passthrough


def _encode_lsig_args(args: Any) -> Dict[str, str]:
    """LogicSig runtime arguments as the signer takes them: each value as hex.

    args must be a mapping of name to bytes. A str, a number or another
    value is refused: float has a hex() of its own that is not its bytes, and
    a str would otherwise fail with an error that does not name the argument.
    """
    if not isinstance(args, Mapping):
        raise ValueError(
            f"lsig_args must be a mapping of name to bytes, not {type(args).__name__}"
        )
    encoded: Dict[str, str] = {}
    for name, value in args.items():
        if not isinstance(name, str):
            raise ValueError(
                f"lsig_args name {name!r} must be a str, not {type(name).__name__}"
            )
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise ValueError(
                f"lsig_args[{name!r}] must be bytes, not {type(value).__name__}"
            )
        # A view of wider items would be sent in the host's byte order.
        if isinstance(value, memoryview) and value.itemsize != 1:
            raise ValueError(
                f"lsig_args[{name!r}] must be a view of bytes, not of {value.itemsize}-byte items"
            )
        encoded[name] = bytes(value).hex()
    return encoded


def _encode_lsig_args_map(lsig_args_map: Any) -> Dict[str, Dict[str, str]]:
    """A map of auth address to LogicSig arguments, each entry encoded.

    Every entry is checked, whether or not a position uses it. An entry that
    is None has no arguments.
    """
    if lsig_args_map is None:
        return {}
    if not isinstance(lsig_args_map, Mapping):
        raise ValueError(
            "lsig_args_map must be a mapping of auth address to arguments, "
            f"not {type(lsig_args_map).__name__}"
        )
    encoded: Dict[str, Dict[str, str]] = {}
    for address, args in lsig_args_map.items():
        if not isinstance(address, str):
            raise ValueError(
                f"lsig_args_map key {address!r} must be an address str, "
                f"not {type(address).__name__}"
            )
        if args is not None:
            encoded[address] = _encode_lsig_args(args)
    return encoded


def _encode_lsig_args_or_none(args: Any) -> Optional[Dict[str, str]]:
    """The arguments to send for one position, or None when there are none.

    No arguments are sent as no field. Only None means absent: any other
    value is checked, a falsy one of the wrong type included.
    """
    if args is None:
        return None
    return _encode_lsig_args(args) or None


def _resolve_cosigner_for_target(
    target: Dict[str, Any],
    cosigner_client: Optional[SignerClient],
    cosigner_component_key: str,
    cosigner_resolver: Optional[Any],
    user_client: Optional[SignerClient] = None,
) -> tuple:
    """The (client, component key) of a target's cosigner: from the caller's
    resolver, else the caller's client, else, for a user client made from a
    data directory, from its endpoint registry (EndpointCosignerResolver).
    With none of these it fails as a resolver would, asking for a cosigner."""
    if cosigner_resolver is None and cosigner_client is None and isinstance(
        user_client, SignerClient
    ):
        cosigner_resolver = user_client._default_cosigner_resolver()
    if cosigner_resolver is not None:
        try:
            resolved = cosigner_resolver(target)
        except Exception as e:
            # The resolver's own error, which is never an unknown outcome,
            # even when it was raised from one of the SDK's lost-answer
            # marks: marked here, and otherwise passed on unchanged.
            setattr(e, _RESOLVER_ERROR_MARK, True)
            raise
        if isinstance(resolved, dict):
            client = resolved.get("client")
            component_key = resolved.get("component_key", "")
        else:
            client, component_key = resolved
        if client is None:
            raise SignerError(
                f"cosigner resolver returned no client for prepared transaction "
                f"{target['target_index']}"
            )
        return client, component_key or ""
    if cosigner_client is None:
        raise SignerError("cosigner_client or cosigner_resolver is required")
    return cosigner_client, cosigner_component_key


def _rekeys(txn: Any) -> bool:
    """Whether a transaction sets a rekey-to address (the zero address is
    none)."""
    rekey_to = getattr(txn, "rekey_to", None)
    if not rekey_to:
        return False
    try:
        return bool(encoding.decode_address(rekey_to) != bytes(32))
    except Exception:
        return True


def _decode_canonical_group(group_bytes_hex: List[str]) -> List[transaction.Transaction]:
    if not group_bytes_hex:
        raise SignerError("canonical group is empty")
    if len(group_bytes_hex) > constants.tx_group_limit:
        raise SignerError(
            f"canonical group size {len(group_bytes_hex)} exceeds max "
            f"{constants.tx_group_limit}"
        )
    result = []
    for index, encoded in enumerate(group_bytes_hex):
        try:
            raw = _strict_hex(encoded)
        except ValueError as e:
            raise SignerError(f"transaction {index} is invalid hex: {e}") from e
        try:
            result.append(_decode_canonical_txn(raw))
        except SignerError as e:
            raise SignerError(f"transaction {index}: {e}") from e

    if len(result) == 1:
        if _group_id_bytes(result[0]) is not None:
            raise SignerError("singleton transaction must not have a group ID")
        return result
    _validate_canonical_group_id(result)
    return result


def _bounded_fee_ceiling(info: HostInfo) -> Optional[int]:
    """Return an account's on-chain fee ceiling, or None for a plain host.

    A bounded host has one, in its bounds; a plain host has no bounds; a
    contract this SDK does not know fails closed.
    """
    if info.contract == HOST_CONTRACT_BOUNDED2:
        if info.bounds is None:
            raise SignerError(f"host contract {info.contract} has no bounds")
        return info.bounds.max_fee
    if info.contract == HOST_CONTRACT_PLAIN1:
        if info.bounds is not None:
            raise SignerError(
                f"host contract {info.contract} has bounds, which a plain host never has"
            )
        return None
    raise SignerError(
        f"host contract {info.contract!r} is not supported by this SDK; upgrade it"
    )


def _validate_bounded_target_fees(
    planned: List[transaction.Transaction],
    max_fees: Dict[int, int],
) -> None:
    for index, max_fee in max_fees.items():
        if index < 0 or index >= len(planned):
            raise SignerError(f"cosigned target index {index} is outside planned group")
        if isinstance(max_fee, bool) or not isinstance(max_fee, int) or max_fee < 0:
            raise SignerError(f"bounded target {index} has invalid advertised max_fee")
        fee = planned[index].fee
        if fee > max_fee:
            raise SignerError(
                f"bounded target {index} fee {fee} exceeds advertised " f"max_fee {max_fee}"
            )


def _verify_bounded_assembled_group(group_bytes_hex: List[str], signed_group: List[str]) -> None:
    if len(signed_group) != len(group_bytes_hex):
        raise SignerError(
            f"assembled group has {len(signed_group)} transaction(s), "
            f"want {len(group_bytes_hex)}"
        )
    for index, (signed_hex, canonical_hex) in enumerate(zip(signed_group, group_bytes_hex)):
        _verify_signed_transaction_matches_canonical(
            "assembled transaction", index, signed_hex, canonical_hex
        )


def _verify_signed_transaction_matches_canonical(
    label: str,
    index: int,
    signed_hex: str,
    canonical_hex: str,
) -> None:
    """Require a signed slot to sign exactly the canonical bytes at its position.

    The signed bytes must themselves be canonical, with nothing after the
    signed transaction.
    """
    try:
        signed_bytes = _strict_hex(signed_hex)
    except ValueError as e:
        raise SignerError(f"{label} {index}: invalid hex: {e}") from e
    try:
        decoded = _decode_canonical_signed_txn(signed_bytes)
    except SignerError as e:
        raise SignerError(f"{label} {index}: {e}") from e
    encoded = encode_transaction(decoded.transaction)
    if encoded != canonical_hex.lower():
        raise SignerError(f"{label} {index} does not match the submitted canonical bytes")


def _bounded_cosigner_public_key(key: KeyInfo) -> str:
    if key.host and key.host.cosigner:
        if key.host.cosigner.public_key_hex:
            return key.host.cosigner.public_key_hex
    return (key.parameters or {}).get("cosigner_public_key", "")


def _bounded_cosigner_component_key_type(key: KeyInfo) -> str:
    if key.cosigner_component_key_type:
        return key.cosigner_component_key_type
    if key.host and key.host.cosigner:
        return key.host.cosigner.component_key_type
    return ""


def _request_bounded_primary_passthrough(
    user_client: SignerClient,
    group_bytes_hex: List[str],
    original_count: int,
    bounded_indices: set,
    target_resources: Dict[int, Optional[LogicSigResourceUsage]],
    primary_targets: List[Dict[str, Any]],
) -> tuple:
    """Sign the group's ordinary positions with the user signer (/sign) and
    check each signed one against the frozen group. Returns the response, the
    passthrough items, and the request's ID ("" when there is no ordinary
    position, so no request)."""
    if not primary_targets:
        return None, [], ""
    primary_by_index = {target["target_index"]: target for target in primary_targets}
    requests_data = []
    for index, txn_hex in enumerate(group_bytes_hex):
        if index >= original_count:
            requests_data.append(
                {
                    "txn_bytes_hex": txn_hex,
                    "lsig_resources": _wire_lsig_resources(
                        _cosigned_dummy_lsig_resources()
                    ),
                }
            )
        elif index in bounded_indices:
            resources = _require_lsig_resources(
                target_resources.get(index),
                f"cosigned target {index}",
            )
            requests_data.append(
                {
                    "txn_bytes_hex": txn_hex,
                    "lsig_resources": _wire_lsig_resources(resources),
                }
            )
        else:
            target = primary_by_index.get(index)
            if target is None:
                raise ValueError(f"group position {index} has no cosigned or primary target")
            request = {
                "txn_bytes_hex": txn_hex,
                "auth_address": target["auth_address"],
            }
            for field in ("lsig_args", "app_call_info"):
                if target.get(field):
                    request[field] = target[field]
            requests_data.append(request)
    request_id = _new_sign_request_id()
    response = user_client.sign_requests(requests_data, request_id=request_id)
    passthrough = []
    try:
        for index in sorted(primary_by_index):
            if index >= len(response.signed) or not response.signed[index]:
                raise SignerError(
                    f"primary signer returned no signed transaction for target {index}"
                )
            _verify_signed_transaction_matches_canonical(
                "primary passthrough",
                index,
                response.signed[index],
                group_bytes_hex[index],
            )
            passthrough.append(
                CosignedPassthroughItem(
                    target_index=index,
                    signed_txn_hex=response.signed[index],
                )
            )
    except SignerError:
        raise
    except Exception as e:
        # The primary /sign has released its signatures: a fault in checking
        # them leaves the outcome unknown.
        raise _check_fault("verify primary passthrough: ", e, request_id) from e
    return response, passthrough, request_id


def _cosigned_position_needs_cosigned_flow(key: KeyInfo, txn: Any) -> bool:
    """Whether a cosigned2 key's transaction requires the cosigned2 component flow.

    Paths outside host.cosigner.required_on (rekey-only spends and Corridor
    listed rekeys) sign directly through /sign unless another transaction from
    the same sender needs the flow (_cosigned_flow_senders); missing required_on
    fails closed into cosigned2.
    """
    required_on = key.host.cosigner.required_on if (key.host and key.host.cosigner) else None
    if not required_on:
        return True
    if _rekeys(txn):
        return COMPONENT_PATH_SPENDING_REKEY in required_on
    return COMPONENT_PATH_SPEND in required_on


def _cosigned_flow_senders(prepared: List[Any], signer_keys: Any) -> set:
    """The senders with a transaction that needs the cosigned2 flow.

    Each of their transactions is a base target, a path without a cosigner (a
    listed rekey) included: the sender's first transaction carries the
    cosigner's one signature for them all, so the signer takes them only
    together, where the cosigner judges each.
    """
    senders = set()
    for item in prepared:
        if item.transaction is None or not item.auth_address:
            continue
        key = _find_spendable_key(signer_keys, item.auth_address)
        if (
            key is not None
            and key.signing_flow == SIGNING_FLOW_COSIGNED2
            and _cosigned_position_needs_cosigned_flow(key, item.transaction)
        ):
            senders.add(item.transaction.sender)
    return senders


def sign_prepared_cosigned_group(
    *,
    user_client: SignerClient,
    prepared_group: PreparedGroup,
    cosigner_client: Optional[SignerClient] = None,
    cosigner_resolver: Optional[Any] = None,
    cosigner_component_key: str = "",
    assembly_request_id: str = "",
) -> CosignedSignResult:
    """
    Canonicalize a prepared group locally, classify cosigned and primary slots,
    then sign and assemble it through cosigned component endpoints (cosigned2).

    The signer /plan endpoint owns canonical group sizing, dummy insertion,
    and authorization-fee pooling before component signatures are collected.
    The cosigner is asked only for targets whose base component needs it: a
    listed rekey takes none, and assembles without a cosigner signature.

    A target's cosigner comes from ``cosigner_resolver``, else
    ``cosigner_client`` with ``cosigner_component_key``, else, when the user
    client was made by from_env, from its endpoint registry
    (EndpointCosignerResolver). Every target sure to need the cosigner is
    resolved before anything is asked to sign, so a failure there is a plain
    error with nothing signed; a target whose path is outside required_on, or
    a rekey of an account with a rekey list, is resolved after its base
    component, only if its path needs the cosigner.
    """
    if user_client is None:
        raise SignerError("user_client is required")
    prepared = prepared_group.transactions
    if not prepared:
        raise ValueError("prepared group is empty")

    requests_data: List[Dict[str, Any]] = []
    targets: List[Dict[str, Any]] = []
    primary_targets: List[Dict[str, Any]] = []
    target_resources: Dict[int, Optional[LogicSigResourceUsage]] = {}
    target_max_fees: Dict[int, int] = {}
    may_skip_cosigner: set = set()
    # One read of the signer's keys for the whole call, refreshed when the
    # signer's keyset revision has changed: the lookup the prepare helpers make.
    signer_keys = user_client.list_keys_if_keyset_changed()
    cosigned_senders = _cosigned_flow_senders(prepared, signer_keys)
    for index, item in enumerate(prepared):
        if item.signed_transaction:
            raise ValueError(
                f"prepared transaction {index}: passthrough entries are not "
                "supported in prepared cosigned groups"
            )
        if item.transaction is None:
            raise ValueError(f"prepared transaction {index}: transaction is required")
        # The key's flow, resources and fee ceiling decide how the position
        # is signed, so they come from the signer's own record of the key,
        # the spendable key for the position's auth address, never from the
        # caller.
        if not item.auth_address:
            raise ValueError(f"prepared transaction {index}: auth address is required")
        key = _find_spendable_key(signer_keys, item.auth_address)
        if key is None:
            raise KeyNotFoundError(
                f"prepared transaction {index}: {item.auth_address} is not "
                "available for signing"
            )
        if key.signing_flow == SIGNING_FLOW_COSIGNED2 and item.transaction.sender in cosigned_senders:
            # The key must publish resources for the position's path; the
            # signer plans the group, and the base component reports what it
            # planned for the target.
            _require_lsig_resources(
                _selected_prepared_resources(key, item.transaction),
                f"prepared transaction {index}: host",
            )
            requests_data.append(_prepared_sign_request(item, index))
            if key.host is None:
                raise ValueError(
                    f"prepared transaction {index}: host metadata is required"
                )
            required_on = list(key.host.cosigner.required_on) if (key.host.cosigner and key.host.cosigner.required_on) else []
            if not required_on:
                raise ValueError(
                    f"prepared transaction {index}: host cosigner required_on metadata is required"
                )
            ceiling = _bounded_fee_ceiling(key.host)
            if ceiling is not None:
                target_max_fees[index] = ceiling
            # A target whose path is outside required_on, or a rekey of an
            # account with a rekey list, which may take the listed path, may
            # need no cosigner; only the signer's base component says whether
            # the cosigner is needed.
            if not _cosigned_position_needs_cosigned_flow(key, item.transaction) or (
                _rekeys(item.transaction) and key.host.rekey_list is not None
            ):
                may_skip_cosigner.add(index)
            targets.append(
                {
                    "target_index": index,
                    "cosigned_account": item.auth_address,
                    "cosigner_public_key_hex": _bounded_cosigner_public_key(key),
                    "cosigner_component_key_type": _bounded_cosigner_component_key_type(key),
                    "cosigner_required_on": required_on,
                    "app_call_info": item.app_call_info,
                }
            )
            continue
        if key.signing_flow not in ("", SIGNING_FLOW_COSIGNED2):
            raise ValueError(
                f"prepared transaction {index}: signer key requires signing flow "
                f"{key.signing_flow!r}, which this SDK does not support; upgrade the SDK"
            )
        # The signer holds this position's key, so it is sent as the signer's
        # own: in sign mode on /plan, and as a contextual position with
        # auth_address on /sign/component. The signer sizes it from its records
        # in both and can put the group's authorization charge on it. Sent as
        # foreign with a size hint, it was immutable, and the cosigned targets
        # paid its charge.
        requests_data.append(_prepared_sign_request(item, index))
        primary_targets.append(
            {
                "target_index": index,
                "auth_address": item.auth_address,
                "lsig_args": _encode_lsig_args_or_none(item.lsig_args),
                "app_call_info": item.app_call_info,
            }
        )
    if not targets:
        raise ValueError("prepared group has no position that needs the cosigned flow; use send_prepared or /sign")

    def resolve_cosigner(target: Dict[str, Any]) -> tuple:
        return _resolve_cosigner_for_target(
            target, cosigner_client, cosigner_component_key, cosigner_resolver, user_client
        )

    # Every target that is sure to need its cosigner is resolved now, before
    # anything is asked to sign: a failure is then a plain error with nothing
    # signed. A target whose path is outside required_on, or a rekey on an
    # account with a rekey list, is resolved only once its base component
    # says it needs the cosigner. What the resolver
    # raises is its own error, never an unknown outcome, so it passes as it is.
    cosigners: Dict[int, tuple] = {}
    for up_front in _cosigner_resolution_order(
        [target for target in targets if target["target_index"] not in may_skip_cosigner]
    ):
        cosigners[up_front["target_index"]] = resolve_cosigner(up_front)

    plan_response = user_client.plan_requests(requests_data)
    frozen_group = list(plan_response.get("transactions") or [])
    planned = _decode_canonical_group(frozen_group)
    if len(planned) < len(prepared):
        raise SignerError(
            f"signer returned {len(planned)} cosigned group positions, "
            f"want at least {len(prepared)}"
        )
    # plan_requests has already checked the plan against the requests: only
    # reported fee raises and group assignment on original positions, and
    # canonical resource dummies after them.
    _validate_bounded_target_fees(planned, target_max_fees)
    target_indices = {target["target_index"] for target in targets}
    component_targets = []
    contextual_positions = []
    for index, request in enumerate(requests_data):
        if index in target_indices:
            component_targets.append(
                {
                    "target_index": index,
                    "kind": COMPONENT_TARGET_KIND_BASE,
                    "auth_address": request["auth_address"],
                    "lsig_args": request.get("lsig_args"),
                    "app_call_info": request.get("app_call_info"),
                }
            )
        else:
            position = {
                "target_index": index,
                "auth_address": request["auth_address"],
                "app_call_info": request.get("app_call_info"),
            }
            if request.get("lsig_args"):
                position["lsig_args"] = request["lsig_args"]
            contextual_positions.append(position)
    component_response = user_client.request_components(
        ComponentRequest(
            group_bytes_hex=frozen_group,
            targets=component_targets,
            contextual_positions=contextual_positions or None,
            dummy_positions=[
                {"target_index": index}
                for index in range(len(prepared), len(frozen_group))
            ] or None,
        )
    )
    # The ID of the last approval-bearing request that answered 200. From the
    # first answer on, a signature may be out, so a fault in the SDK is not a
    # refusal: it is marked as that request's lost answer (_fault_after_answer).
    answered = component_response.request_id
    target_by_index = {target["target_index"]: target for target in targets}
    components: Dict[int, Dict[str, Any]] = {}
    try:
        for component in component_response.components:
            target = target_by_index.get(component["target_index"])
            if (target is None or component.get("kind") != COMPONENT_TARGET_KIND_BASE
                    or component.get("auth_address") != target["cosigned_account"]):
                raise SignerError(
                    f"signer returned unexpected base component target "
                    f"{component['target_index']}"
                )
            if component["target_index"] in components:
                raise SignerError(
                    f"signer returned duplicate base component target "
                    f"{component['target_index']}"
                )
            components[component["target_index"]] = component
        for target in targets:
            if target["target_index"] not in components:
                raise SignerError(
                    f"signer returned no base component for target index "
                    f"{target['target_index']}"
                )
            # Budget the position as the signer planned it, which only the
            # signer can: whether a rekey target is listed is not public, and
            # the account's later transactions in the group leave the
            # cosigner's signature to its first.
            target_resources[target["target_index"]] = _parse_lsig_resource_usage(
                components[target["target_index"]].get("lsig_resources")
            )

        primary_response, passthrough, primary_request_id = _request_bounded_primary_passthrough(
            user_client,
            frozen_group,
            len(prepared),
            set(target_by_index),
            target_resources,
            primary_targets,
        )
    except Exception as e:
        fault = _fault_after_answer("cosigned signing: ", e, answered)
        if fault is None:
            raise
        raise fault from e
    if primary_request_id:
        answered = primary_request_id
    # The user side is complete, including ordinary primary positions. Only
    # now may the SDK disclose the frozen group to the cosigner endpoint, and
    # only for the targets that need it: a listed rekey takes no cosigner. A
    # target that might have needed none (see may_skip_cosigner) and does is
    # resolved only now. What the caller's resolver raises is its own error, not a
    # fault of the SDK's, so it passes as it is.
    for late in _cosigner_resolution_order(
        [
            target
            for target in targets
            if target["target_index"] not in cosigners
            and component_needs_cosigner_for(components[target["target_index"]], target["cosigner_required_on"])
        ]
    ):
        cosigners[late["target_index"]] = resolve_cosigner(late)
    # One request per witness key the accounts name (key type and lowercase
    # public key), sent to the cosigner resolved for its first target, whatever
    # the resolver returns for the others: the cosigner node refuses a request
    # that leaves out an account's first transaction in the group, so an
    # account's targets must travel together, and a resolver may return a new
    # client per call.
    cosigner_groups: Dict[tuple, Dict[str, Any]] = {}
    for target in targets:
        if not component_needs_cosigner_for(components[target["target_index"]], target["cosigner_required_on"]):
            continue
        client, component_key = cosigners[target["target_index"]]
        witness = (
            str(target.get("cosigner_component_key_type") or ""),
            str(target.get("cosigner_public_key_hex") or "").lower(),
        )
        cosigner_groups.setdefault(
            witness,
            {
                "client": client,
                "component_key": component_key,
                "indices": [],
            },
        )["indices"].append(target["target_index"])
    try:
        cosigner_component_responses = []
        cosigner_signatures: Dict[int, Dict[str, str]] = {}
        for group in cosigner_groups.values():
            response = group["client"].request_components(
                _component_request_for_indices(
                    frozen_group,
                    sorted(group["indices"]),
                    group["component_key"],
                    list(range(len(prepared), len(frozen_group))),
                    {
                        index: request.get("app_call_info")
                        for index, request in enumerate(requests_data)
                    },
                )
            )
            answered = response.request_id
            cosigner_component_responses.append(response)
            cosigner_signatures.update(_component_signatures_by_index(
                response,
                {
                    target["target_index"]: target.get("cosigner_component_key_type") or ""
                    for target in targets
                },
            ))

        passthrough.extend(
            _sign_cosigned_dummies(
                cast(transaction.Transaction, prepared[0].transaction),
                _group_id_bytes(planned[0]),
                planned[len(prepared) :],
                len(prepared),
            )
        )
        assembly_targets: List[AssemblyTarget] = []
        for target in targets:
            index = target["target_index"]
            component = components[index]
            cosigner = {"signature": "", "request_id": ""}
            if component_needs_cosigner_for(component, target["cosigner_required_on"]):
                found = cosigner_signatures.get(index)
                if found is None:
                    raise SignerError(f"missing cosigner component signature for target {index}")
                cosigner = found
            assembly_targets.append(
                AssemblyTarget(
                    target_index=index,
                    auth_address=component["auth_address"],
                    base_signatures=list(component.get("base_signatures") or []),
                    runtime_args=dict(component.get("runtime_args") or {}) or None,
                    assembly_receipt=component["assembly_receipt"],
                    base_source_request_id=component_response.request_id,
                    cosigner_signature=cosigner["signature"],
                    cosigner_source_request_id=cosigner["request_id"],
                )
            )
        assembly_response = user_client.request_assemble(
            AssemblyRequest(
                request_id=assembly_request_id,
                group_bytes_hex=list(frozen_group),
                targets=assembly_targets,
                passthrough=passthrough,
            )
        )
        answered = assembly_response.request_id
        try:
            _verify_bounded_assembled_group(frozen_group, assembly_response.signed_group)
        except SignerError:
            raise
        except Exception as e:
            # The assembly has released the whole group: a fault in checking it
            # leaves the outcome unknown.
            raise _check_fault("verify assembled group: ", e, answered) from e
        return CosignedSignResult(
            signed_group=_signed_group_from_hex(assembly_response.signed_group),
            cosigner_component_responses=cosigner_component_responses,
            primary_sign_response=primary_response,
            bounded_component_response=component_response,
            bounded_assembly_response=assembly_response,
            plan_mutations=plan_response.get("mutations"),
        )
    except Exception as e:
        fault = _fault_after_answer("cosigned signing: ", e, answered)
        if fault is None:
            raise
        raise fault from e


def simulate_prepared_cosigned_group(
    algod_client: Any,
    **sign_options: Any,
) -> CosignedSimulationResult:
    """Prepare and sign a cosigned group, then simulate through client algod."""
    if algod_client is None:
        raise ValueError("algod_client is required")
    signing = sign_prepared_cosigned_group(**sign_options)
    return CosignedSimulationResult(
        signing=signing,
        simulation=_simulate_signed_group(algod_client, signing.signed_group),
    )


# -----------------------------------------------------------------------------
# Unified sending: rotating accounts and the shared submission layer
# -----------------------------------------------------------------------------


# Every stage program of every rotating key type opens with the same prefix,
# which names its stage (aplane's internal/rotatingstage):
#
#   #pragma version 13      0d
#   pushbytes 0x<stage>     80 08 <stage, 8 bytes big-endian>
#   pop                     48
_ROTATING_STAGE_OFFSET = 3
_ROTATING_STAGE_SIZE = 8
_ROTATING_STAGE_PREFIX_SIZE = _ROTATING_STAGE_OFFSET + _ROTATING_STAGE_SIZE + 1


def _rotating_program_stage(program: bytes) -> Optional[int]:
    """The stage number a stage program's prefix holds, or None when the
    program does not open with the prefix. It reads the prefix only: the
    client cannot derive stage programs, so whether the program holds the
    account's keys for that stage is the ledger's to check."""
    if (
        len(program) < _ROTATING_STAGE_PREFIX_SIZE
        or program[0] != 0x0D
        or program[1] != 0x80
        or program[2] != _ROTATING_STAGE_SIZE
        or program[_ROTATING_STAGE_PREFIX_SIZE - 1] != 0x48
    ):
        return None
    end = _ROTATING_STAGE_OFFSET + _ROTATING_STAGE_SIZE
    return int.from_bytes(program[_ROTATING_STAGE_OFFSET:end], "big")


class PreparedRotating:
    """A rotating account's spend as the signer prepared it: the exact
    unsigned group it will sign, checked against the transaction the caller
    sent. Nothing has been signed and no one-time key has been used.

    Its fields are read-only by convention: they are private attributes
    behind properties without setters, and everything it hands out is a
    copy. Python does not stop a holder from changing the private
    attributes, so simulate_prepared_rotating and sign_prepared_rotating
    verify it again, which catches a change that breaks its binding to the
    original transaction. prepare_rotating makes it.
    """

    __slots__ = (
        "_account",
        "_original",
        "_stage",
        "_target",
        "_rekey_to",
        "_transactions",
        "_mutations",
        "_app_call_info",
        "_max_fee_increase",
    )

    def __init__(
        self,
        *,
        account: Any,
        original: bytes,
        stage: Any,
        target: Any,
        rekey_to: Any,
        transactions: Any,
        mutations: Any,
        app_call_info: Optional[Dict[str, str]],
        max_fee_increase: Optional[int],
    ) -> None:
        self._account = account
        # The TX-prefixed bytes of the transaction the caller sent.
        self._original = bytes(original)
        self._stage = stage
        self._target = target
        self._rekey_to = rekey_to
        # Hex, TX-prefixed, exactly as the signer returned them.
        self._transactions = copy.deepcopy(transactions)
        self._mutations = copy.deepcopy(mutations)
        self._app_call_info = copy.deepcopy(app_call_info)
        self._max_fee_increase = max_fee_increase

    @property
    def account(self) -> str:
        """The rotating account."""
        return cast(str, self._account)

    @property
    def stage(self) -> int:
        """The stage whose keys will sign."""
        return cast(int, self._stage)

    @property
    def target(self) -> int:
        """The stage the spend hands the account to: always stage + 1."""
        return cast(int, self._target)

    @property
    def rekey_to(self) -> str:
        """The next stage's address, as the signer reported it. The SDK
        cannot derive stage addresses; it binds this address to the prepared
        spend, and the signer derives it again from the seed before it
        signs."""
        return cast(str, self._rekey_to)

    @property
    def transactions(self) -> List[str]:
        """The prepared group, hex msgpack with the TX prefix: the spend
        first, then any resource dummies."""
        return list(self._transactions)

    @property
    def mutations(self) -> Optional[Dict[str, Any]]:
        """The signer's report of what it added to the spend (snake_case wire
        keys), checked against the prepared bytes. None when it added nothing
        but the rekey."""
        return cast(Optional[Dict[str, Any]], copy.deepcopy(self._mutations))

    @property
    def original(self) -> transaction.Transaction:
        """The transaction the caller sent to be prepared."""
        return _decode_canonical_txn(self._original)

    @property
    def tx_ids(self) -> List[str]:
        """The IDs of the prepared transactions. Signing does not change
        them."""
        return [txn.get_txid() for txn in self._decoded()]

    def __repr__(self) -> str:
        return (
            f"PreparedRotating(account={self._account!r}, stage={self._stage!r}, "
            f"target={self._target!r}, rekey_to={self._rekey_to!r}, "
            f"transactions={len(self._transactions or [])})"
        )

    def _decoded(self) -> List[transaction.Transaction]:
        txns = []
        for index, txn_hex in enumerate(self._transactions, start=1):
            try:
                raw = _strict_hex(txn_hex)
            except ValueError as e:
                raise SignerError(f"prepared transaction {index}: invalid hex: {e}") from e
            try:
                txns.append(_decode_canonical_txn(raw))
            except SignerError as e:
                raise SignerError(f"prepared transaction {index}: {e}") from e
        return txns

    def _verify(self) -> int:
        """Check the prepared group against the transaction the caller sent,
        and return the group's earliest last valid round.

        It is the client's authority boundary for a rotating spend: the signer
        may set rekey_to to the address it reports, raise the spend's fee,
        assign the canonical group ID and append canonical resource dummies,
        and nothing else.
        """
        try:
            original = _decode_canonical_txn(self._original)
        except SignerError as e:
            raise SignerError(f"original transaction: {e}") from e
        # The decoded sender is spelled canonically, so another spelling of
        # the account is refused here.
        if self._account != original.sender:
            raise SignerError(f"prepared account {self._account} is not the sender")
        stage = _require_uint(self._stage, "prepared stage", error=SignerError)
        target = _require_uint(self._target, "prepared target", error=SignerError)
        # Integers do not wrap here: a target past the uint64 range is refused
        # above, so the last stage has no stage after it.
        if target != stage + 1:
            raise SignerError(f"prepared target stage {target} is not the stage after {stage}")
        rekey_to = self._rekey_to
        if _canonical_address(rekey_to) is None:
            raise SignerError(f"invalid rekey_to: {rekey_to!r} is not an address")
        # Another spelling of an address decodes to the same bytes, and is
        # refused all the same, as the Go SDK's address decoding refuses it.
        _refuse_alternate_spelling(rekey_to, "invalid rekey_to:", error=SignerError)
        rekey_bytes = encoding.decode_address(rekey_to)
        if rekey_bytes == bytes(32) or rekey_bytes == encoding.decode_address(original.sender):
            raise SignerError("rekey_to must be another, non-zero address")
        if not self._transactions:
            raise SignerError("prepared group is empty")
        if not isinstance(self._transactions, list):
            raise SignerError("prepared group is not a list")
        txns = self._decoded()

        # The one change no ordinary sign response may make is applied to the
        # expectation, so the common check still refuses every unrequested
        # rekey.
        expected = copy.deepcopy(original)
        expected.rekey_to = rekey_to
        try:
            slot = _sign_slot(expected, self._account)
        except ValueError as e:
            raise SignerError(str(e)) from e
        returned: List[Optional[transaction.Transaction]] = list(txns)
        _validate_group_mutations([slot], returned, self._mutations, self._max_fee_increase)
        return _earliest_last_valid(txns, "prepared transaction")

    def _verify_signed(self, response: Any) -> RotatingSignResult:
        """Check that the signer signed exactly the prepared bytes: one
        canonically encoded signed transaction per prepared transaction, in
        order, the spend authorized by a stage program consistent with the
        reported stage that names the prepared stage in its prefix, and every
        dummy by the dummy program."""
        txns = self._decoded()
        if not isinstance(response, dict):
            raise SignerError("signer returned a malformed sign response")
        signed = response.get("signed")
        if not isinstance(signed, list) or any(not isinstance(item, str) for item in signed):
            raise SignerError("signer returned a malformed signed list")
        if len(signed) != len(txns):
            raise SignerError(
                f"signed group has {len(signed)} transaction(s), prepared {len(txns)}"
            )
        stage, target = response.get("stage"), response.get("target")
        if not (_same_uint(stage, self._stage) and _same_uint(target, self._target)):
            raise SignerError(
                f"signer reports stage {stage} to {target}, prepared {self._stage} to "
                f"{self._target}"
            )
        spend = txns[0]
        signed_group: List[bytes] = []
        for index, signed_hex in enumerate(signed):
            position = index + 1
            try:
                raw = _strict_hex(signed_hex)
            except ValueError as e:
                raise SignerError(f"signed transaction {position}: invalid hex: {e}") from e
            signed_group.append(raw)
            try:
                stxn = _decode_canonical_signed_txn(raw)
            except SignerError as e:
                raise SignerError(f"signed transaction {position}: {e}") from e
            if encode_transaction(stxn.transaction) != encode_transaction(txns[index]):
                raise SignerError(
                    f"signed transaction {position} differs from the prepared transaction"
                )
            if index > 0:
                if raw != _sign_canonical_dummy(txns[index]):
                    raise SignerError(
                        f"signed transaction {position} is not the canonical signed "
                        "resource dummy"
                    )
                continue
            # The spend is signed by the current stage's program. Its address
            # is the account itself at stage 0 and the account's authorizer
            # after. It is never the next stage's address, which is the rekey
            # target.
            if not isinstance(stxn, transaction.LogicSigTransaction) or not stxn.lsig.logic:
                raise SignerError("spend is not authorized by a stage program")
            stage_address = stxn.lsig.address()
            try:
                _validate_authorization(stxn, stage_address)
            except SignerError as e:
                raise SignerError(f"spend {e}") from e
            if (stage_address == spend.sender) != (self._stage == 0):
                raise SignerError(
                    f"spend's stage program does not fit stage {self._stage} of the account"
                )
            if stage_address == spend.rekey_to:
                raise SignerError("spend is authorized by the next stage's program")
            # The program names its stage, which must be the stage that signs.
            embedded = _rotating_program_stage(bytes(stxn.lsig.logic))
            if embedded is None:
                raise SignerError(
                    "spend's program carries no stage number, so it is not a stage program"
                )
            if embedded != self._stage:
                raise SignerError(
                    f"spend's stage program is stage {embedded}'s, not the prepared stage "
                    f"{self._stage}"
                )

        txid = spend.get_txid()
        if response.get("txid") != txid:
            raise SignerError(
                f"signer reports transaction ID {response.get('txid')}, the spend's is {txid}"
            )
        group = _group_id_bytes(spend)
        group_id = base64.b64encode(group).decode() if group else ""
        reported = response.get("group_id")
        # A lone spend may be reported with the zero group ID.
        zero_group = base64.b64encode(bytes(32)).decode()
        if reported != group_id and not (group_id == "" and reported == zero_group):
            raise SignerError(f"signer reports group ID {reported!r}, the spend's is {group_id!r}")
        return RotatingSignResult(
            signed_group=signed_group,
            stage=cast(int, self._stage),
            target=cast(int, self._target),
            txid=txid,
            group_id=group_id,
        )


def _same_uint(value: Any, want: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value == want


def _new_prepared_rotating(
    original: bytes,
    response: Any,
    max_fee_increase: Optional[int],
    app_call_info: Optional[Dict[str, str]],
) -> PreparedRotating:
    """Bind a prepare answer to the transaction that was sent, and check it.
    Everything it keeps is a copy."""
    if is_dataclass(response) and not isinstance(response, type):
        response = asdict(response)
    if not isinstance(response, dict):
        raise SignerError("verify prepared rotating group: the prepare answer is not an object")
    prepared = PreparedRotating(
        account=response.get("account"),
        original=original,
        stage=response.get("stage"),
        target=response.get("target"),
        rekey_to=response.get("rekey_to"),
        transactions=response.get("transactions"),
        mutations=response.get("mutations"),
        app_call_info=app_call_info,
        max_fee_increase=max_fee_increase,
    )
    try:
        prepared._verify()
    except SignerError as e:
        raise _verification_error("verify prepared rotating group: ", e) from e
    return prepared


def _check_rotating_shape(txn: transaction.Transaction) -> None:
    """Apply the rotating rules about a spend's shape that need neither the
    signer nor the chain. The signer applies them too."""
    if _group_id_bytes(txn) is not None:
        raise UnsupportedGroupError(
            "a rotating account's transaction must be ungrouped; the signer forms the group"
        )
    if txn.rekey_to:
        raise UnsupportedGroupError(
            "a rotating account's transaction must not set rekey_to; the signer rotates the "
            "account itself"
        )
    if getattr(txn, "close_remainder_to", None):
        raise UnsupportedGroupError("a rotating account cannot close out")


def _txn_rounds(txn: transaction.Transaction) -> tuple[int, int]:
    first = _require_uint(txn.first_valid_round, "first_valid_round")
    last = _require_uint(txn.last_valid_round, "last_valid_round")
    return first, last


def _check_rotating_window(txn: transaction.Transaction) -> None:
    """Refuse a validity window the stage program never accepts, whatever the
    current round."""
    first, last = _txn_rounds(txn)
    if last < first:
        raise SignerError(f"last valid round {last} is before first valid round {first}")
    window = last - first
    if window > ROTATING_MAX_VALIDITY_WINDOW:
        raise SignerError(
            f"validity window is {window} rounds; a rotating account accepts at most "
            f"{ROTATING_MAX_VALIDITY_WINDOW} (build the transaction with a prepare_* helper, "
            "or set refresh_validity)"
        )


def _rotating_window_current(txn: transaction.Transaction, current_round: int) -> bool:
    """Whether txn's window meets the signer's timing rule at current_round."""
    first, last = _txn_rounds(txn)
    return (
        last >= first
        and last - first <= ROTATING_MAX_VALIDITY_WINDOW
        and first <= current_round + ROTATING_MAX_LEAD
        and last >= current_round + ROTATING_MIN_REMAINING
    )


def _refresh_rotating_validity(
    algod_client: Any, txn: transaction.Transaction, *, widen: bool
) -> transaction.Transaction:
    """A copy of txn with its validity rounds rebuilt from current suggested
    parameters, everything else kept.

    The window keeps its length unless that is over the rotating limit or too
    short to ever be signed. widen takes the longest window instead: after
    the signer found the window not current, the same length would leave the
    operator no more time.
    """
    try:
        params = algod_client.suggested_params()
    except Exception as e:
        raise _node_error("failed to get suggested params", e) from e
    # A window shorter than the rounds that must remain can never be signed,
    # so it is not kept either.
    window = ROTATING_MAX_VALIDITY_WINDOW
    old_first, old_last = _txn_rounds(txn)
    if not widen and old_last > old_first:
        length = old_last - old_first
        if ROTATING_MIN_REMAINING <= length < window:
            window = length
    first = _require_uint(params.first, "suggested first valid round", error=SignerError)
    if first > _UINT64_MAX - window:
        raise SignerError(f"first valid round {first} leaves no room for a validity window")
    rebuilt = copy.deepcopy(txn)
    rebuilt.first_valid_round = first
    rebuilt.last_valid_round = first + window
    return rebuilt


def _present(value: Dict[str, Any], *names: str) -> Any:
    """The value of the first of names the object holds, chosen by presence:
    a key that is present is the one read, even when its value is empty."""
    for name in names:
        if name in value:
            return value[name]
    return None


def _simulation_failure(response: Any, submitted: int) -> str:
    """Why a simulation of one group of ``submitted`` transactions did
    anything but pass, or "" when it passed. It passes only when the node
    returned exactly one group result, an object, with no failure message
    and no failed-at, holding one transaction result per transaction
    submitted: anything else checked less than the group, so it is a
    failure. The reason is the node's own failure message, or which of those
    it was. Signed or not, the rule is the same."""
    groups = _present(response, "txn-groups", "txn_groups") if isinstance(response, dict) else None
    if not isinstance(groups, list) or not groups:
        return "the node returned no result for the group"
    if len(groups) != 1:
        return f"the node returned {len(groups)} results for one group"
    group = groups[0]
    if not isinstance(group, dict):
        return "the node's result for the group is not an object"
    message = _present(group, "failure-message", "failure_message")
    if message is not None and message != "":
        return message if isinstance(message, str) else str(message)
    failed_at = _present(group, "failed-at", "failed_at")
    if failed_at is not None and failed_at != []:
        return "the node reported a failure without a message"
    results = _present(group, "txn-results", "txn_results")
    count = len(results) if isinstance(results, list) else 0
    if count != submitted:
        return f"the node returned {count} transaction results for {submitted} transactions"
    return ""


def _last_round(status: Any) -> int:
    """The last round a node status answer reports."""
    value = status.get("last-round") if isinstance(status, dict) else None
    return _require_uint(value, "node status last-round", error=SignerError)


def _describe_signed_group(result: SendResult) -> None:
    """Fill the result's IDs, fees, group ID and last valid round from its
    signed bytes, which are what is submitted. Each entry must be one
    canonically encoded signed transaction, and a group of several must carry
    the group ID computed over itself."""
    try:
        decoded = _decode_executable_signed_group(result.signed_group)
        if len(decoded) < result.original_count:
            raise SignerError(
                f"signed group has {len(decoded)} transaction(s), fewer than the "
                f"{result.original_count} prepared"
            )
        txns = [signed.transaction for signed in decoded]
        group_id = _validate_canonical_group_id(txns)
        if len(txns) == 1:
            group_id = _group_id_bytes(txns[0])
        last_valid = _earliest_last_valid(txns, "signed group position")
    except SignerError as e:
        raise _verification_error("verify signed group: ", e) from e
    result._last_valid = last_valid
    result.fees = [int(txn.fee) for txn in txns]
    result.group_id = base64.b64encode(group_id).decode() if group_id else ""
    result.tx_ids = [signed.get_txid() for signed in decoded]


def _earliest_last_valid(
    txns: List[transaction.Transaction], what: str, *, start: int = 1, error: type = SignerError
) -> int:
    """The earliest last valid round of a non-empty group. Every position's
    round must be an unsigned integer; one that is not is refused with
    ``error``, naming the position ``what`` and its number (counted from
    ``start``)."""
    return min(
        _require_uint(txn.last_valid_round, f"{what} {index}: last_valid_round", error=error)
        for index, txn in enumerate(txns, start=start)
    )


def _submit_and_track(algod_client: Any, result: SendResult, options: _SendOptions) -> None:
    """The one submission path of every send. It submits the signed bytes
    exactly as given with algosdk's send_raw_transaction and, unless told not
    to, waits for the first transaction with algosdk's wait_for_confirmation.
    It never signs or rebuilds anything, and never reads algosdk's errors: a
    failure of either call is raised as SubmissionError with that error as
    its cause.

    A KeyboardInterrupt or other BaseException that is not an Exception ends
    the call as it is, with the signed group attached, since it may have
    reached the node: as ``aplane_signed_group`` (one entry per transaction,
    each the raw bytes of one signed transaction) and ``aplane_tx_ids``, and
    a note where the exception takes notes.
    """
    try:
        _submit_and_wait(algod_client, result, options)
    except Exception:
        raise
    except BaseException as e:
        _mark_interrupt(
            e,
            f"aplanesdk: signed group with first transaction {_first_or_empty(result.tx_ids)} "
            "was being submitted or tracked; see aplane_signed_group and aplane_tx_ids",
            aplane_signed_group=list(result.signed_group),
            aplane_tx_ids=list(result.tx_ids),
        )
        raise


def _submit_and_wait(algod_client: Any, result: SendResult, options: _SendOptions) -> None:
    def failure(submitted: bool, error: BaseException) -> SubmissionError:
        # The describe step computed the last valid round when it decoded the
        # group, so building the error decodes nothing.
        return SubmissionError(
            result.signed_group, result.tx_ids, result._last_valid, submitted, error
        )

    # The group is signed. A time limit that passed before the submission
    # leaves it with the caller, and nothing is posted.
    if _time_limit_passed():
        ended = _time_limit_error("before the group was submitted")
        raise failure(False, ended) from ended
    try:
        algod_client.send_raw_transaction(signed_group_base64(result.signed_group))
    except Exception as e:
        raise failure(False, e) from e
    result.outcome = SEND_OUTCOME_SUBMITTED
    if options.no_wait:
        return

    if _time_limit_passed():
        ended = _time_limit_error("before the confirmation wait")
        raise failure(True, ended) from ended
    # The wait is algosdk's own and is bounded by its round count, not by the
    # call's time limit: it gets the caller's client, not the time-limited
    # one.
    try:
        info = transaction.wait_for_confirmation(
            _unlimited_algod(algod_client),
            result.tx_ids[0],
            options.wait_rounds or DEFAULT_SEND_WAIT_ROUNDS,
        )
    except Exception as e:
        raise failure(True, e) from e
    result.outcome = SEND_OUTCOME_CONFIRMED
    result.confirmed_round = info["confirmed-round"]
    result.confirmation = info


# -----------------------------------------------------------------------------
# Utility Functions
# -----------------------------------------------------------------------------


def _ssh_fingerprint_sha256(pkey: Any) -> str:
    """SHA256 fingerprint of an SSH public key, as OpenSSH prints it."""
    digest = base64.b64encode(hashlib.sha256(pkey.asbytes()).digest()).decode().rstrip("=")
    return f"SHA256:{digest}"


def _validate_enrollment_label(label: str) -> None:
    """Enforce the signer's label rules locally so a bad label fails before
    any network activity: printable, single line, at most 64 bytes, no
    leading or trailing whitespace."""
    if not isinstance(label, str):
        raise TypeError("label must be a str")
    if label == "":
        return
    if len(label.encode("utf-8")) > MAX_ENROLLMENT_LABEL_BYTES:
        raise SignerError(f"enrollment label must be at most {MAX_ENROLLMENT_LABEL_BYTES} bytes")
    if label.strip() != label:
        raise SignerError("enrollment label must not start or end with whitespace")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in label):
        raise SignerError("enrollment label must be printable and single-line")


def request_enrollment(
    host: str,
    ssh_key_path: str,
    ssh_port: int = DEFAULT_SSH_PORT,
    *,
    known_hosts_path: str,
    label: str = "",
    auto_add_host: bool = False,
    setup_timeout: float = DEFAULT_SSH_SETUP_TIMEOUT,
) -> EnrollmentResult:
    """
    Ask the signer to enroll this client's SSH key, so the key can open API
    connections.

    This opens an enroll SSH session, which answers at once: the
    request is queued for the operator to approve later in apadmin
    (``pending=True``, the normal outcome), or the key is already enrolled.
    Nothing waits for the operator and nothing is stored on the client: the
    key is its credential, and the client learns the outcome by connecting
    after approval (an unenrolled key still fails the handshake). The key's
    fingerprint is shown to the operator for verification.

    Args:
        host: Signer host (e.g., "signer.example.com" or "localhost")
        ssh_key_path: Path to the APlane client SSH private key
        ssh_port: SSH port on remote (default: 1127)
        known_hosts_path: Path to the APlane client known_hosts file (required)
        label: Optional display label shown to the operator (printable,
            single line, at most 64 bytes)
        auto_add_host: If True, automatically trust unknown hosts (TOFU).
                       If False (default), prompt user for confirmation.
        setup_timeout: Maximum seconds for TCP connection and SSH authentication.

    Returns:
        EnrollmentResult with the key's SHA256 fingerprint and whether
        approval is pending

    Raises:
        SignerError: If the key cannot be loaded or the label is invalid
        EnrollmentError: If the signer refuses the request (queue full, etc.)

    Example:
        result = request_enrollment(
            host="signer.example.com",
            ssh_key_path="~/aplane/apclient/.ssh/id_ed25519",
            known_hosts_path="~/aplane/apclient/.ssh/known_hosts",
            label="ci-runner",
        )
    """
    if not isinstance(auto_add_host, bool):
        raise TypeError("auto_add_host must be a bool")
    if not known_hosts_path:
        raise SignerError("known_hosts_path is required for SSH host key verification")
    _validate_enrollment_label(label)

    ssh_key_path = os.path.expanduser(ssh_key_path)
    if not os.path.exists(ssh_key_path):
        raise SignerError(f"SSH key not found: {ssh_key_path}")

    pkey = _load_client_ssh_key(ssh_key_path)
    client_fingerprint = _ssh_fingerprint_sha256(pkey)
    key_signed = threading.Event()
    _observe_auth_signatures(pkey, key_signed.set)

    # Set up host key policy
    known_hosts_path = os.path.expanduser(known_hosts_path)

    client = paramiko.SSHClient()

    # Load known hosts if file exists
    if os.path.exists(known_hosts_path):
        client.load_host_keys(known_hosts_path)

    if (
        not isinstance(setup_timeout, (int, float))
        or not math.isfinite(setup_timeout)
        or setup_timeout <= 0
    ):
        raise TypeError("setup_timeout must be a positive number")

    setup_timeout = float(setup_timeout)
    deadline = time.monotonic() + setup_timeout
    sock: Optional[socket.socket] = None
    timeout_timer: Optional[threading.Timer] = None
    setup_timed_out = threading.Event()
    setup_lock = threading.Lock()
    setup_complete = False

    def remaining_setup_time() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("SSH setup deadline exceeded")
        return remaining

    def expire_setup() -> None:
        with setup_lock:
            if setup_complete:
                return
            setup_timed_out.set()
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()

    # Operator think time at the first-use host-key prompt is not setup time:
    # stop the clock while the prompt waits and resume with what was left.
    def pause_setup_deadline() -> float:
        with setup_lock:
            if timeout_timer is not None:
                timeout_timer.cancel()
            return deadline - time.monotonic()

    def resume_setup_deadline(remaining: float) -> None:
        nonlocal deadline, timeout_timer
        with setup_lock:
            if setup_complete or setup_timed_out.is_set():
                return
            remaining = max(remaining, 0.0)
            deadline = time.monotonic() + remaining
            timeout_timer = threading.Timer(remaining, expire_setup)
            timeout_timer.daemon = True
            timeout_timer.start()

    if auto_add_host:
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    else:
        client.set_missing_host_key_policy(
            _InteractiveHostKeyPolicy(
                known_hosts_path,
                pause_deadline=pause_setup_deadline,
                resume_deadline=resume_setup_deadline,
            )
        )

    try:
        sock = socket.create_connection((host, ssh_port), timeout=remaining_setup_time())
        sock.settimeout(remaining_setup_time())
        timeout_timer = threading.Timer(remaining_setup_time(), expire_setup)
        timeout_timer.daemon = True
        timeout_timer.start()
        client.connect(
            hostname=host,
            port=ssh_port,
            username=SSH_ENROLLMENT_USERNAME,
            pkey=pkey,
            look_for_keys=False,
            allow_agent=False,
            sock=sock,
            timeout=remaining_setup_time(),
            banner_timeout=remaining_setup_time(),
            auth_timeout=remaining_setup_time(),
        )
        with setup_lock:
            if setup_timed_out.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("SSH setup deadline exceeded")
            setup_complete = True
        timeout_timer.cancel()
    except paramiko.ssh_exception.AuthenticationException as e:
        client.close()
        if setup_timed_out.is_set() or time.monotonic() >= deadline:
            raise EnrollmentError(
                f"SSH setup timed out after {setup_timeout:g} seconds"
            ) from e
        # The enrollment username accepts any key of a supported type, so a
        # refusal here is a key-type problem, not enrollment.
        raise EnrollmentError(
            f"SSH authentication failed: {e} "
            f"(the signer accepts {CLIENT_SSH_KEY_REQUIREMENT} client keys)"
        )
    except paramiko.ssh_exception.SSHException as e:
        client.close()
        if setup_timed_out.is_set() or time.monotonic() >= deadline:
            raise EnrollmentError(
                f"SSH setup timed out after {setup_timeout:g} seconds"
            ) from e
        raise EnrollmentError(f"SSH connection failed: {e}")
    except Exception as e:
        client.close()
        if (
            setup_timed_out.is_set()
            or isinstance(e, (TimeoutError, socket.timeout))
            or time.monotonic() >= deadline
        ):
            raise EnrollmentError(
                f"SSH setup timed out after {setup_timeout:g} seconds"
            ) from e
        raise EnrollmentError(f"Connection failed: {e}")
    finally:
        if timeout_timer is not None:
            timeout_timer.cancel()

    command = f"{SSH_ENROLLMENT_COMMAND} {label}" if label else SSH_ENROLLMENT_COMMAND
    try:
        # A server can let a client in without asking for a key. Its answer
        # would then speak for a key this client never proved it holds.
        if not key_signed.is_set():
            raise EnrollmentError("The signer did not authenticate this client's SSH key")

        # Run the enrollment command; the signer answers at once, writing
        # every reply, an ERROR: line included, to stdout.
        try:
            _, stdout, _ = client.exec_command(command, timeout=ENROLLMENT_ANSWER_TIMEOUT)
        except paramiko.SSHException as e:
            raise EnrollmentError(
                f"Failed to start enrollment: {_safe_enrollment_text(str(e))}"
            ) from e

        output, exit_status = _read_enrollment_answer(stdout.channel)
        reply = output.decode("utf-8", "surrogateescape").strip()

        if exit_status != 0:
            if reply.startswith("ERROR: "):
                reply = reply[len("ERROR: "):]
            raise EnrollmentError(_safe_enrollment_text(reply) if reply else "Enrollment rejected")

        return _parse_enrollment_reply(reply, client_fingerprint)

    finally:
        client.close()


def _read_enrollment_answer(channel: Any) -> "tuple[bytes, int]":
    """The signer's answer on channel and its exit status, all within
    ENROLLMENT_ANSWER_TIMEOUT. The channel timeout alone bounds each read,
    not the whole answer, and paramiko's recv_exit_status() waits without
    one, so a signer that ended its output but held the session open would
    block it for good."""
    deadline = time.monotonic() + ENROLLMENT_ANSWER_TIMEOUT
    timed_out = "Timed out waiting for the signer's enrollment answer"

    def remaining() -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise EnrollmentError(timed_out)
        return left

    output = bytearray()
    while len(output) <= MAX_ENROLLMENT_REPLY_BYTES:
        channel.settimeout(remaining())
        try:
            chunk = channel.recv(MAX_ENROLLMENT_REPLY_BYTES + 1 - len(output))
        except socket.timeout as e:
            raise EnrollmentError(timed_out) from e
        if not chunk:
            break
        output += chunk
    if len(output) > MAX_ENROLLMENT_REPLY_BYTES:
        # Not waiting for the exit status: a server that streams without end
        # may never exit. Closing the client ends the session.
        raise EnrollmentError(f"Enrollment response exceeded {MAX_ENROLLMENT_REPLY_BYTES} bytes")
    while not channel.exit_status_ready():
        remaining()
        time.sleep(0.05)
    return bytes(output), channel.recv_exit_status()


def _observe_auth_signatures(pkey: Any, signed: Callable[[], None]) -> None:
    """Call signed after each signature pkey makes, so the caller learns
    that the server asked for the key's signature during authentication."""
    sign = pkey.sign_ssh_data

    def observed(*args: Any, **kwargs: Any) -> Any:
        signature = sign(*args, **kwargs)
        signed()
        return signature

    pkey.sign_ssh_data = observed


def _safe_enrollment_text(text: str) -> str:
    """The signer's text as an error may carry it: every character that does
    not print as itself (controls, formatting characters such as
    bidirectional overrides) escaped as Go escapes it, an undecodable byte as
    \\xNN, and the result cut to MAX_ENROLLMENT_ERROR_BYTES between
    characters, so an escape is never cut in half. An error message is often
    printed to a terminal, and this text comes from the server."""
    out: List[str] = []
    size = 0
    for ch in text:
        code = ord(ch)
        if 0xDC80 <= code <= 0xDCFF:
            # A byte surrogateescape could not decode.
            piece = f"\\x{code - 0xDC00:02x}"
        elif 0xD800 <= code <= 0xDFFF:
            piece = "".join(f"\\x{byte:02x}" for byte in ch.encode("utf-8", "surrogatepass"))
        elif ch.isprintable():
            piece = ch
        elif ch in _GO_SHORT_ESCAPES:
            piece = _GO_SHORT_ESCAPES[ch]
        elif code < 0x20 or code == 0x7F:
            piece = f"\\x{code:02x}"
        elif code < 0x10000:
            piece = f"\\u{code:04x}"
        else:
            piece = f"\\U{code:08x}"
        piece_size = len(piece.encode("utf-8"))
        if size + piece_size > MAX_ENROLLMENT_ERROR_BYTES:
            return "".join(out) + "..."
        out.append(piece)
        size += piece_size
    return "".join(out)


def _parse_enrollment_reply(reply: str, client_fingerprint: str) -> EnrollmentResult:
    """Parse the signer's answer: ``pending <fingerprint>`` when the request
    was queued for the operator, ``enrolled <fingerprint>`` when the key was
    already enrolled. The fingerprint must be the key this client
    authenticated with."""
    if reply.startswith("pending "):
        result = EnrollmentResult(fingerprint=reply[len("pending "):], pending=True)
    elif reply.startswith("enrolled "):
        result = EnrollmentResult(fingerprint=reply[len("enrolled "):], pending=False)
    else:
        raise EnrollmentError(f'Unexpected enrollment response: "{_safe_enrollment_text(reply)}"')
    if not result.fingerprint:
        raise EnrollmentError(f'Unexpected enrollment response: "{_safe_enrollment_text(reply)}"')
    if result.fingerprint != client_fingerprint:
        raise EnrollmentError(
            f"Signer answered for {_safe_enrollment_text(result.fingerprint)}, but this "
            f"client authenticated with {client_fingerprint}"
        )
    return result


class _InteractiveHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Host key policy that prompts user for confirmation (TOFU)."""

    def __init__(
        self,
        known_hosts_path: str,
        pause_deadline: Optional[Callable[[], float]] = None,
        resume_deadline: Optional[Callable[[float], None]] = None,
    ):
        self.known_hosts_path = known_hosts_path
        self._pause_deadline = pause_deadline
        self._resume_deadline = resume_deadline

    def missing_host_key(self, client, hostname, key):
        fingerprint = key.get_fingerprint().hex()
        fingerprint_formatted = ":".join(
            fingerprint[i : i + 2] for i in range(0, len(fingerprint), 2)
        )
        key_type = key.get_name()

        print(f"\nUnknown host: {hostname}")
        print(f"Host key ({key_type}): {fingerprint_formatted}")
        remaining = self._pause_deadline() if self._pause_deadline is not None else None
        try:
            response = input("Do you want to trust this server? [y/N]: ").strip().lower()
        finally:
            if self._resume_deadline is not None and remaining is not None:
                self._resume_deadline(remaining)

        if response not in ("y", "yes"):
            raise EnrollmentError("Host key rejected by user")

        # Save to known_hosts
        try:
            # Ensure directory exists
            known_hosts_dir = os.path.dirname(self.known_hosts_path)
            if known_hosts_dir and not os.path.exists(known_hosts_dir):
                os.makedirs(known_hosts_dir, mode=0o700)

            # Add key to known_hosts
            host_keys = paramiko.HostKeys()
            if os.path.exists(self.known_hosts_path):
                host_keys.load(self.known_hosts_path)
            host_keys.add(hostname, key.get_name(), key)
            host_keys.save(self.known_hosts_path)
            print(f"Host key saved to {self.known_hosts_path}")
        except Exception as e:
            print(f"Warning: Could not save host key: {e}")


def request_enrollment_from_env(
    data_dir: Optional[str] = None,
    endpoint: Optional[str] = None,
    *,
    label: str = "",
    auto_add_host: bool = False,
    setup_timeout: float = DEFAULT_SSH_SETUP_TIMEOUT,
) -> EnrollmentResult:
    """
    Ask the endpoint selected from the data directory's endpoints.yaml (the
    default signer, or ``endpoint``) to enroll the client key configured for
    it. See request_enrollment for the result; nothing is stored.

    Args:
        data_dir: Client data directory. Required unless APCLIENT_DATA env var is set.
        endpoint: Endpoint alias (default: the registry's signer endpoint)
        label: Optional display label shown to the operator
        auto_add_host: If True, automatically trust unknown hosts
        setup_timeout: Maximum seconds for TCP connection and SSH authentication

    Returns:
        EnrollmentResult with the key's SHA256 fingerprint and whether
        approval is pending

    Raises:
        SignerError: If data dir not resolvable or SSH key not found
        EnrollmentError: If the signer refuses the request

    Example:
        # Reads APCLIENT_DATA from environment
        result = request_enrollment_from_env(label="ci-runner")

        # Or with explicit parameters
        request_enrollment_from_env(data_dir="/custom/path", endpoint="cosigner.qa")

        # Once the operator has approved in apadmin:
        client = SignerClient.from_env()
    """
    if not isinstance(auto_add_host, bool):
        raise TypeError("auto_add_host must be a bool")

    data_dir = _resolve_data_dir(data_dir)

    load_config(data_dir)
    registry = load_client_endpoint_registry(data_dir)
    _, selected = resolve_client_endpoint(registry, endpoint)
    host, ssh_port = client_endpoint_ssh_host_port(selected)
    ssh_key_path = selected.identity_file
    known_hosts_path = selected.known_hosts_path

    if not os.path.exists(ssh_key_path):
        raise SignerError(
            f"SSH key not found at {ssh_key_path}\n"
            "Create one with: ssh-keygen -t ed25519 -f " + ssh_key_path
        )

    print(f"Requesting enrollment at {host} (SSH port: {ssh_port})...")

    result = request_enrollment(
        host=host,
        ssh_key_path=ssh_key_path,
        ssh_port=ssh_port,
        known_hosts_path=known_hosts_path,
        label=label,
        auto_add_host=auto_add_host,
        setup_timeout=setup_timeout,
    )

    if result.pending:
        print(f"✓ Client key {result.fingerprint} queued; have the operator approve it in apadmin")
    else:
        print(f"✓ Client key {result.fingerprint} is already enrolled at {host}")
    return result
