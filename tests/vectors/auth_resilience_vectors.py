#!/usr/bin/env python3
# Copyright (c) 2026, The Discrete developers
#
# Independent known-answer vectors for DISCRETE-AUTH-SPEC-001 (auth-resilience
# phase 0). This script uses only the Python standard library (hashlib.sha3_256,
# hashlib.shake_256) and shares no code with the C++ implementation, so the two
# are independent witnesses of the spec. Its output is pasted into
# tests/test_pq_rescue.cpp; if either side changes, the tests fail.
#
# Run: python3 tests/vectors/auth_resilience_vectors.py

import hashlib
import struct


def sha3(*parts: bytes) -> bytes:
    return hashlib.sha3_256(b"".join(parts)).digest()


def shake(n: int, *parts: bytes) -> bytes:
    return hashlib.shake_256(b"".join(parts)).digest(n)


def le32(v: int) -> bytes:
    return struct.pack("<I", v)


def counting(start: int, n: int = 32) -> bytes:
    """start, start+1, ... (mod 256), n bytes."""
    return bytes((start + i) & 0xFF for i in range(n))


# --- Domain strings (spec 8.2, 9.1); bytes hashed without a trailing NUL -------
D_CANARY = b"discrete-pq-canary-nums-v1"

# Fixed chain id for the vectors: 00 01 02 ... 1f.
CHAIN_ID = counting(0x00)


# --- 9.1 NUMS canary key ------------------------------------------------------
def canary_nums_public_key(chain_id: bytes) -> bytes:
    rho_c = shake(32, D_CANARY, chain_id, b"\x00")
    t1_c = shake(1920, D_CANARY, chain_id, b"\x01")
    return rho_c + t1_c


def main() -> None:
    pk = canary_nums_public_key(CHAIN_ID)
    assert len(pk) == 1952
    print("# NUMS canary, chainId = 00..1f")
    print("canary_rho         =", pk[:32].hex())
    print("canary_t1_head     =", pk[32:64].hex())
    print("canary_t1_tail     =", pk[-32:].hex())
    print("canary_pk_sha3     =", sha3(pk).hex())


if __name__ == "__main__":
    main()
