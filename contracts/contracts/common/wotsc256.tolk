tolk 1.5

import "opcodes"

// ============================================================
// Aegis TON-PQ: WOTS+C-256-Fast (CNSA 2.0 Category 5 aligned)
// Gas-Optimized TVM v12 Implementation:
//   - Direct Builder/Slice HASHEXT_SHA256 / BTOS+SHA256U (0 ENDC)
//   - Single HASHEXTA_SHA512 + BTOS digest
//   - Overflow-free 256-bit SWAR target-sum check (sum == 254)
//   - Direct digest.loadUint(2) streaming (no shift/branch regs)
//   - 4-cell chunk->leaf unrolling (no chCount / chBuf registers)
// ============================================================

const WOTS_L: int          = 136;
const WOTS_TARGET_SUM: int = 254;
const WOTS_CHUNKS: int     = 46; // 45 * 3 + 1

@pure
fun sha256_1b(b1: builder): uint256
    asm "1 PUSHINT" "HASHEXT_SHA256"

@pure
fun sha256_1b_u(b1: builder): uint256
    asm "BTOS" "SHA256U"

@pure
fun sha256_2b(b1: builder, b2: builder): uint256
    asm "2 PUSHINT" "HASHEXT_SHA256"

// Takes prebuilt builder (DOM || pkSeed || leafIdx), appends (chainIdx<<8)|step (16b) and val (256b)
// ZERO NEWC, ZERO STSLICE, ZERO ENDC!
@pure
fun hashChainStep(pfxB: builder, id16: int, curVal: int): uint256
    asm(curVal id16 pfxB) "16 STU" "256 STU" "BTOS" "SHA256U"

@pure
fun hashNodeB(nodePfxB: builder, lvlIdx40: int, left: int, right: int): uint256
    asm(right left lvlIdx40 nodePfxB) "40 STU" "256 STU" "256 STU" "BTOS" "SHA256U"

@pure
fun sha512_1b_to_builder(b1: builder): builder
    asm "NEWC" "SWAP" "1 PUSHINT" "HASHEXTA_SHA512"

@pure
fun btos(b: builder): slice
    asm "BTOS"

// ============================================================
// 4-Device Subtree Sliding Replay Window (64-bit bitmap/slot)
// ============================================================

struct SlotState {
    nextLeaf: uint16
    bitmap: uint64
}

struct FourSlots {
    s0: SlotState
    s1: SlotState
    s2: SlotState
    s3: SlotState
}

@inline
fun emptyFourSlots(): FourSlots {
    return FourSlots {
        s0: SlotState { nextLeaf: 0, bitmap: 0 },
        s1: SlotState { nextLeaf: 0, bitmap: 0 },
        s2: SlotState { nextLeaf: 0, bitmap: 0 },
        s3: SlotState { nextLeaf: 0, bitmap: 0 },
    };
}

@inline
fun consumeSlotLeaf(st: SlotState, offset: int): SlotState {
    var next = st.nextLeaf as int;
    var bm = st.bitmap as int;
    if (offset >= next) {
        val shift = offset + 1 - next;
        if (shift >= 64) {
            bm = 1;
        } else {
            bm = ((bm << shift) & 0xffffffffffffffff) | 1;
        }
        next = offset + 1;
    } else {
        val back = next - 1 - offset;
        assert(back < 64) throw ERR_PQ_LEAF_REUSED;
        val mask = 1 << back;
        assert((bm & mask) == 0) throw ERR_PQ_LEAF_REUSED;
        bm = bm | mask;
    }
    return SlotState { nextLeaf: next as uint16, bitmap: bm as uint64 };
}

fun consumeFourSlotLeaf(slots: FourSlots, height: int, leafIdx: int): FourSlots {
    assert(height >= 2 && height <= 16) throw ERR_INVALID_PARAM;
    val maxLeaves = 1 << height;
    assert(leafIdx >= 0 && leafIdx < maxLeaves) throw ERR_PQ_LEAF_REUSED;
    val slotBits = height - 2;
    val slot = leafIdx >> slotBits;
    val offset = leafIdx & ((1 << slotBits) - 1);
    if (slot == 0) {
        return FourSlots { s0: consumeSlotLeaf(slots.s0, offset), s1: slots.s1, s2: slots.s2, s3: slots.s3 };
    }
    if (slot == 1) {
        return FourSlots { s0: slots.s0, s1: consumeSlotLeaf(slots.s1, offset), s2: slots.s2, s3: slots.s3 };
    }
    if (slot == 2) {
        return FourSlots { s0: slots.s0, s1: slots.s1, s2: consumeSlotLeaf(slots.s2, offset), s3: slots.s3 };
    }
    return FourSlots { s0: slots.s0, s1: slots.s1, s2: slots.s2, s3: consumeSlotLeaf(slots.s3, offset) };
}

// ============================================================
// Message Hash & Target-Sum SWAR Check
// ============================================================

fun computeWotsMsgHash(
    workchain: int8,
    contractAddrHash: uint256,
    networkId: int32,
    leafIdx: uint32,
    validUntil: uint32,
    payloadHash: uint256
): uint256 {
    val b = beginCell()
        .storeUint(DOM_MSG, 64)
        .storeInt(workchain, 8)
        .storeUint(contractAddrHash, 256)
        .storeInt(networkId, 32)
        .storeUint(leafIdx, 32)
        .storeUint(validUntil, 32)
        .storeUint(payloadHash, 256);
    return sha256_1b_u(b);
}

@inline
fun sum128Digits2Bit(w: int): int {
    var a = (w & 0x3333333333333333333333333333333333333333333333333333333333333333)
          + ((w >> 2) & 0x3333333333333333333333333333333333333333333333333333333333333333);
    a = (a & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
      + ((a >> 4) & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f);
    a = (a & 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
      + ((a >> 8) & 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff);
    a = (a & 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)
      + ((a >> 16) & 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff);
    a = (a & 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)
      + ((a >> 32) & 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff);
    a = (a & 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)
      + ((a >> 64) & 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff);
    return (a & 0xffffffffffffffff) + (a >> 128);
}

@inline
fun sum8Digits2Bit(w: int): int {
    var a = (w & 0x3333) + ((w >> 2) & 0x3333);
    a = (a & 0x0f0f) + ((a >> 4) & 0x0f0f);
    return (a & 0x00ff) + (a >> 8);
}

// Nested fallthrough (0 ELSE branches, 3 hashChainStep sites instead of 6, 1 PUSHCONT on d==3)
@inline
fun finishChain(chainPfxB: builder, chainIdx: int, digit: int, startVal: int): int {
    var v = startVal;
    if (digit < 3) {
        val baseId = chainIdx << 8;
        if (digit < 2) {
            if (digit == 0) {
                v = hashChainStep(chainPfxB, baseId, v);
            }
            v = hashChainStep(chainPfxB, baseId + 1, v);
        }
        v = hashChainStep(chainPfxB, baseId + 2, v);
    }
    return v;
}

@pure
fun appendU8(b: builder, x: int): builder
    asm(x b) "8 STU"

@pure
fun appendU16(b: builder, x: int): builder
    asm(x b) "16 STU"

@inline
fun hashChunk3(chunkPfxB: builder, chunkIdx: int, e0: int, e1: int, e2: int): int {
    return sha256_2b(
        appendU8(chunkPfxB, chunkIdx),
        beginCell().storeUint(e0, 256).storeUint(e1, 256).storeUint(e2, 256)
    );
}

@pure
fun hashChunk1(chunkPfxB: builder, chunkIdx: int, e0: int): int
    asm(e0 chunkIdx chunkPfxB) "8 STU" "256 STU" "BTOS" "SHA256U"

@inline
fun fold4(leafPfxB: builder, lvlIdx16: int, a: int, b: int, c: int, d: int): int {
    var hdr = appendU16(leafPfxB, lvlIdx16);
    return sha256_2b(
        hdr.storeUint(a, 256).storeUint(b, 256),
        beginCell().storeUint(c, 256).storeUint(d, 256)
    );
}

@inline
fun fold3(leafPfxB: builder, lvlIdx16: int, a: int, b: int, c: int): int {
    var hdr = appendU16(leafPfxB, lvlIdx16);
    return sha256_2b(
        hdr.storeUint(a, 256).storeUint(b, 256),
        beginCell().storeUint(c, 256)
    );
}

@pure
fun fold2(leafPfxB: builder, lvlIdx16: int, a: int, b: int): int
    asm(b a lvlIdx16 leafPfxB) "16 STU" "256 STU" "256 STU" "BTOS" "SHA256U"

@pure
fun hashOracleNodeB(hdrB: builder, left: int, right: int): int
    asm(right left hdrB) "256 STU" "256 STU" "BTOS" "SHA256U"

// Helper: load one 3-chain cell, complete chains, return (chunkHash, nextSlice)
@inline
fun processChunkCell(
    mutate cs: slice,
    mutate dig: slice,
    chainPfxB: builder,
    chunkPfxB: builder,
    chunkIdx: int
): int {
    val v0 = cs.loadUint(256);
    val v1 = cs.loadUint(256);
    val v2 = cs.loadUint(256);
    val nextCell = cs.loadRef();
    cs.assertEnd();
    cs = nextCell.beginParse();
    val d0 = dig.loadUint(2);
    val d1 = dig.loadUint(2);
    val d2 = dig.loadUint(2);
    val iBase = chunkIdx * 3;
    val e0 = finishChain(chainPfxB, iBase, d0, v0);
    val e1 = finishChain(chainPfxB, iBase + 1, d1, v1);
    val e2 = finishChain(chainPfxB, iBase + 2, d2, v2);
    return hashChunk3(chunkPfxB, chunkIdx, e0, e1, e2);
}

// Hand-scheduled Merkle path verifier: unroll-by-3 per auth cell (no remInCell branch),
// branchless conditional swap on idx&1, stack layout [nodePfxB, authSlice, idx, lvl, rem, node].
fun verifyMerklePathAsm(
    nodePfxB: builder,
    node: int,
    authCell: cell,
    leafIdx: int,
    height: int
): int
    asm(nodePfxB authCell leafIdx height node)
    "0 PUSHINT"
    "-ROT"
    "s4 PUSH"
    "CTOS"
    "s5 POP"
    "WHILE:<{"
        "s1 PUSH"
        "2 GTINT"
    "}>DO<{"
        "s4 PUSH"
        "256 LDU"
        "s6 POP"
        "s4 PUSH"
        "1 PUSHINT"
        "AND"
        "IFNOT:<{"
        "SWAP"
        "}>"
        "s4 PUSH"
        "1 RSHIFT#"
        "s5 POP"
        "s3 PUSH"
        "32 LSHIFT#"
        "s5 PUSH"
        "OR"
        "s7 PUSH"
        "40 STU"
        "256 STU"
        "256 STU"
        "BTOS"
        "SHA256U"
        "s2 PUSH"
        "INC"
        "s3 POP"
        "s4 PUSH"
        "256 LDU"
        "s6 POP"
        "s4 PUSH"
        "1 PUSHINT"
        "AND"
        "IFNOT:<{"
        "SWAP"
        "}>"
        "s4 PUSH"
        "1 RSHIFT#"
        "s5 POP"
        "s3 PUSH"
        "32 LSHIFT#"
        "s5 PUSH"
        "OR"
        "s7 PUSH"
        "40 STU"
        "256 STU"
        "256 STU"
        "BTOS"
        "SHA256U"
        "s2 PUSH"
        "INC"
        "s3 POP"
        "s4 PUSH"
        "256 LDU"
        "s6 POP"
        "s4 PUSH"
        "1 PUSHINT"
        "AND"
        "IFNOT:<{"
        "SWAP"
        "}>"
        "s4 PUSH"
        "1 RSHIFT#"
        "s5 POP"
        "s3 PUSH"
        "32 LSHIFT#"
        "s5 PUSH"
        "OR"
        "s7 PUSH"
        "40 STU"
        "256 STU"
        "256 STU"
        "BTOS"
        "SHA256U"
        "s2 PUSH"
        "INC"
        "s3 POP"
        "s1 PUSH"
        "-3 ADDCONST"
        "s2 POP"
        "s1 PUSH"
        "0 GTINT"
        "IF:<{"
            "s4 PUSH"
            "LDREF"
            "ENDS"
            "CTOS"
            "s5 POP"
        "}>"
    "}>"
    "WHILE:<{"
        "s1 PUSH"
        "0 GTINT"
    "}>DO<{"
        "s4 PUSH"
        "256 LDU"
        "s6 POP"
        "s4 PUSH"
        "1 PUSHINT"
        "AND"
        "IFNOT:<{"
        "SWAP"
        "}>"
        "s4 PUSH"
        "1 RSHIFT#"
        "s5 POP"
        "s3 PUSH"
        "32 LSHIFT#"
        "s5 PUSH"
        "OR"
        "s7 PUSH"
        "40 STU"
        "256 STU"
        "256 STU"
        "BTOS"
        "SHA256U"
        "s2 PUSH"
        "INC"
        "s3 POP"
        "s1 PUSH"
        "DEC"
        "s2 POP"
    "}>"
    "s4 PUSH"
    "ENDS"
    "NIP"
    "NIP"
    "NIP"
    "NIP"
    "NIP"

// ============================================================
// Full WOTS+C-256-Fast Signature Verifier
// ============================================================

@inline
fun verifyWotsC256(
    sigCell: cell,
    msgHash: uint256,
    pkSeed: uint256,
    expectedRoot: uint256,
    leafIdx: uint32,
    height: int
): bool {
    var sigSlice = sigCell.beginParse();
    val counter = sigSlice.loadUint(32);
    var cs = sigSlice.loadRef().beginParse();
    var authCell: cell? = height > 0 ? sigSlice.loadRef() : null;
    sigSlice.assertEnd();

    // 1. Single HASHEXTA_SHA512 digest -> BTOS
    var dig = btos(sha512_1b_to_builder(
        beginCell().storeUint(DOM_DIGEST, 64).storeUint(msgHash, 256).storeUint(counter, 32)
    ));

    // 2. Fast overflow-free SWAR exact target-sum check (== 254)
    var sumS = dig;
    val dHi = sumS.loadUint(256);
    val dLo = sumS.loadUint(16);
    assert(sum128Digits2Bit(dHi) + sum8Digits2Bit(dLo) == WOTS_TARGET_SUM) throw ERR_PQ_SUM_INVALID;

    // 3. Prebuilt immutable prefix builders (reused with ZERO NEWC / ZERO STSLICE!)
    val chainPfxB = beginCell().storeUint(DOM_CHAIN, 64).storeUint(pkSeed, 256).storeUint(leafIdx, 32);
    val chunkPfxB = beginCell().storeUint(DOM_CHUNK, 64).storeUint(pkSeed, 256).storeUint(leafIdx, 32);
    val leafPfxB  = beginCell().storeUint(DOM_LEAF, 64).storeUint(pkSeed, 256).storeUint(leafIdx, 32);

    // 4. Process 44 chunk cells as 11 clean groups of 4 -> g[0..10] -> h[0..1], g[8..10]
    var g0 = 0; var g1 = 0; var g2 = 0;
    var h0 = 0; var h1 = 0;
    var k = 0;
    while (k < 11) {
        val cBase = k << 2;
        val ch0 = processChunkCell(mutate cs, mutate dig, chainPfxB, chunkPfxB, cBase);
        val ch1 = processChunkCell(mutate cs, mutate dig, chainPfxB, chunkPfxB, cBase + 1);
        val ch2 = processChunkCell(mutate cs, mutate dig, chainPfxB, chunkPfxB, cBase + 2);
        val ch3 = processChunkCell(mutate cs, mutate dig, chainPfxB, chunkPfxB, cBase + 3);
        val gVal = fold4(leafPfxB, 0x0100 | k, ch0, ch1, ch2, ch3);
        val slot = k & 3;
        if (slot == 0) { g0 = gVal; }
        else if (slot == 1) { g1 = gVal; }
        else if (slot == 2) { g2 = gVal; }
        else {
            val hVal = fold4(leafPfxB, 0x0200 | (k >> 2), g0, g1, g2, gVal);
            if (k == 3) { h0 = hVal; } else { h1 = hVal; }
        }
        k += 1;
    }

    // 5. Final 2 chunks: c = 44 (3 chains) and c = 45 (1 chain) -> g[11] -> h[2] -> leaf
    val ch44 = processChunkCell(mutate cs, mutate dig, chainPfxB, chunkPfxB, 44);
    val vLast = cs.loadUint(256);
    cs.assertEnd();
    val dLast = dig.loadUint(2);
    val eLast = finishChain(chainPfxB, 135, dLast, vLast);
    val ch45 = hashChunk1(chunkPfxB, 45, eLast);

    val g11 = fold2(leafPfxB, 0x010b, ch44, ch45);
    val h2 = fold4(leafPfxB, 0x0202, g0, g1, g2, g11);
    var node = fold3(leafPfxB, 0x0300, h0, h1, h2);

    // 6. Merkle authentication path verification (raw asm unroll-by-3 + branchless swap)
    if (height > 0) {
        val nodePfxB = beginCell().storeUint(DOM_NODE, 64).storeUint(pkSeed, 256);
        node = verifyMerklePathAsm(nodePfxB, node, authCell!, leafIdx as int, height);
    }

    return node == expectedRoot;
}

// ============================================================
// Epoch-Merkle Oracle Proof Verifier (~4.3k gas incl. tx)
// ============================================================

struct VerifiedOraclePrice {
    feedId: uint16
    priceWad: uint128
    sigmaWad: uint128
    sampleTs: uint32
}

fun verifyOracleProof(proofCell: cell, expectedRoot: uint256): VerifiedOraclePrice {
    var s = proofCell.beginParse();
    val feedId = s.loadUint(16);
    assert(feedId != 0xffff) throw ERR_ORACLE_PROOF_INVALID;
    val priceWad = s.loadUint(128);
    val sigmaWad = s.loadUint(128);
    val sampleTs = s.loadUint(32);
    val totalSteps = s.loadUint(8);
    assert(totalSteps <= 16) throw ERR_ORACLE_PROOF_INVALID;

    var cur = sha256_1b_u(
        beginCell()
            .storeUint(DOM_ORACLE, 64)
            .storeUint(1, 8)
            .storeUint(feedId, 16)
            .storeUint(priceWad, 128)
            .storeUint(sigmaWad, 128)
            .storeUint(sampleTs, 32)
    );

    if (totalSteps > 0) {
        val nodeHdr = beginCell().storeUint(DOM_ORACLE, 64).storeUint(2, 8);
        var pathSlice = s.loadRef().beginParse();
        var countInCell = pathSlice.loadUint(8);
        repeat (totalSteps) {
            if (countInCell == 0) {
                pathSlice = pathSlice.loadRef().beginParse();
                countInCell = pathSlice.loadUint(8);
            }
            val isRight = pathSlice.loadBool();
            val sib = pathSlice.loadUint(256);
            countInCell -= 1;
            if (isRight) {
                cur = hashOracleNodeB(nodeHdr, cur, sib);
            } else {
                cur = hashOracleNodeB(nodeHdr, sib, cur);
            }
        }
        pathSlice.assertEnd();
    }
    s.assertEnd();

    assert(cur == expectedRoot) throw ERR_ORACLE_PROOF_INVALID;
    return VerifiedOraclePrice {
        feedId: feedId as uint16,
        priceWad: priceWad as uint128,
        sigmaWad: sigmaWad as uint128,
        sampleTs: sampleTs as uint32,
    };
}
