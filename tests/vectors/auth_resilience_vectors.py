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
import hmac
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
D_RESCUE_COMMIT = b"discrete-pq-rescue-commit-v1"
D_RESCUE_LEAF = b"discrete-pq-rescue-leaf-v1"
D_RESCUE_NODE = b"discrete-pq-rescue-node-v1"
D_RESCUE_ROOT = b"discrete-pq-rescue-root-v1"
D_RESCUE_OUTPUT = b"discrete-pq-rescue-output-v1"
D_POLICY_COMMIT = b"discrete-pq-policy-commit-v1"
D_CANARY = b"discrete-pq-canary-nums-v1"
D_SPEND_ROOT = b"discrete-pq-spend-root-v1"
D_DEPOSIT_SPEND = b"discrete-pq-deposit-spend-v1"

# Fixed chain id for the vectors: 00 01 02 ... 1f.
CHAIN_ID = counting(0x00)

# Destination policyHash D used by the commit and RescueOutput vectors.
DEST_D = counting(0xD0)

# Spend-key fixtures of spec 5.1 (seedMaster = 00..1f). xi is recomputed here with
# HKDF-SHA3-256; SHA3-256(spend_pub) cannot be computed without ML-DSA, so it is
# taken from spec 5.1, where it was cross-checked against OpenSSL's ML-DSA-65.
SEED_MASTER = counting(0x00)
MAIN_PUB_SHA3 = bytes.fromhex("c1e326f1c0134e10c5314ad5047138b6fcf76b9f1ab71458e6806ae4428691b1")
DEPOSIT7_PUB_SHA3 = bytes.fromhex("39e9d6002d3391edd1e2037d5454b38358d4996d75ea5260d1015536f81c597a")


def hkdf_sha3_256(ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 with HMAC-SHA3-256 and salt = 32 zero bytes."""
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha3_256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha3_256).digest()
        okm += t
        i += 1
    return okm[:length]


# --- 8.2 rescue tree, commit and RescueOutput --------------------------------
def rescue_leaf(xi: bytes, pub_sha3: bytes) -> bytes:
    return sha3(D_RESCUE_LEAF, xi, pub_sha3)


def rescue_root(leaves: list) -> bytes:
    assert leaves
    level = list(leaves)
    while len(level) > 1:
        nxt = [sha3(D_RESCUE_NODE, level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])  # promoted unchanged, never duplicated
        level = nxt
    return sha3(D_RESCUE_ROOT, le32(len(leaves)), level[0])


def rescue_commit(chain_id: bytes, root: bytes, d: bytes) -> bytes:
    return sha3(D_RESCUE_COMMIT, chain_id, root, d)


def rescue_output_rho(chain_id: bytes, prev_txid: bytes, prev_out_index: int, d: bytes) -> bytes:
    return sha3(D_RESCUE_OUTPUT, chain_id, prev_txid, le32(prev_out_index), d)


def policy_spend_commit(policy_hash: bytes, rho: bytes) -> bytes:
    return sha3(D_POLICY_COMMIT, policy_hash, rho)


# --- 9.1 NUMS canary key ------------------------------------------------------
def canary_nums_public_key(chain_id: bytes) -> bytes:
    rho_c = shake(32, D_CANARY, chain_id, b"\x00")
    t1_c = shake(1920, D_CANARY, chain_id, b"\x01")
    return rho_c + t1_c


def main() -> None:
    xi = hkdf_sha3_256(SEED_MASTER, D_SPEND_ROOT)
    xi_d = hkdf_sha3_256(SEED_MASTER, D_DEPOSIT_SPEND + le32(7))
    # Spec 5.1 pins these; recomputing them checks the HKDF above.
    assert xi.hex() == "56e791279e5d6af0ffd876fb54bc739d8ea53c59f15a9bdb3c587c333a92c17a"
    assert xi_d.hex() == "e7e984ab361ae47440fb5e7842cf5112165c90e1915a4805eea51c669c123d68"
    leaf_main = rescue_leaf(xi, MAIN_PUB_SHA3)
    leaf_dep7 = rescue_leaf(xi_d, DEPOSIT7_PUB_SHA3)
    print("# Rescue leaves, seedMaster = 00..1f (spec 5.1 keys)")
    print("leaf_main          =", leaf_main.hex())
    print("leaf_deposit7      =", leaf_dep7.hex())

    fixed = [counting(0x40), counting(0x60), counting(0x80), counting(0xA0), counting(0xC0)]
    print("# Rescue roots over fixed leaves 40.., 60.., 80.., a0.., c0..")
    for n in (1, 2, 3, 5):
        print(f"root_n{n}            =", rescue_root(fixed[:n]).hex())
    keys_root = rescue_root([leaf_main, leaf_dep7])
    print("root_keys          =", keys_root.hex(), " # [leaf_main, leaf_deposit7]")

    root3 = rescue_root(fixed[:3])
    print("# Commit: chainId = 00..1f, root = root_n3, D = d0..ef")
    print("commit             =", rescue_commit(CHAIN_ID, root3, DEST_D).hex())

    prev_txid = counting(0x10)
    rho = rescue_output_rho(CHAIN_ID, prev_txid, 7, DEST_D)
    print("# RescueOutput: chainId = 00..1f, prevTxid = 10..2f, prevOutIndex = 7, D = d0..ef")
    print("rescue_rho         =", rho.hex())
    print("rescue_spendCommit =", policy_spend_commit(DEST_D, rho).hex())

    pk = canary_nums_public_key(CHAIN_ID)
    assert len(pk) == 1952
    print("# NUMS canary, chainId = 00..1f")
    print("canary_rho         =", pk[:32].hex())
    print("canary_t1_head     =", pk[32:64].hex())
    print("canary_t1_tail     =", pk[-32:].hex())
    print("canary_pk_sha3     =", sha3(pk).hex())


if __name__ == "__main__":
    main()
