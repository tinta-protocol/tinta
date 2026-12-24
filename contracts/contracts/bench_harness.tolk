tolk 1.5

import "common/opcodes"
import "common/math"
import "common/wotsc256"

struct BenchStorage {
    xmssRoot: uint256
    pkSeed: uint256
    height: uint8
    oracleRoot: uint256
    verifiedCount: uint32
    slots: Cell<FourSlots>
}

fun BenchStorage.load() {
    return BenchStorage.fromCell(contract.getData());
}

fun BenchStorage.save(self) {
    contract.setData(self.toCell());
}

fun onInternalMessage(in: InMessage) {
    var body = in.body;
    if (body.isEmpty()) { return; }
    val op = body.loadUint(32);

    if (op == 0x01) {
        // Single WOTS+C-256 verification + slot update (full end-to-end gas!)
        var st = BenchStorage.load();
        val leafIdx = body.loadUint(32);
        val validUntil = body.loadUint(32);
        val payloadHash = body.loadUint(256);
        val sigCell = body.loadRef();
        val (wc, addrHash) = parseStdAddress(contract.getAddress());
        val msgHash = computeWotsMsgHash(wc, addrHash, -239, leafIdx as uint32, validUntil as uint32, payloadHash);
        val updated = consumeFourSlotLeaf(st.slots.load(), st.height as int, leafIdx as int);
        st.slots = updated.toCell();
        val ok = verifyWotsC256(sigCell, msgHash, st.pkSeed, st.xmssRoot, leafIdx as uint32, st.height as int);
        assert(ok) throw ERR_PQ_ROOT_MISMATCH;
        st.verifiedCount += 1;
        st.save();
        return;
    }

    if (op == 0x02) {
        // 3-of-5 WOTS+C-256 quorum verification inside a SINGLE transaction
        var st = BenchStorage.load();
        val payloadHash = body.loadUint(256);
        val (wc, addrHash) = parseStdAddress(contract.getAddress());
        var i = 0;
        var list = body.loadRef().beginParse();
        while (i < 3) {
            val signerLeafIdx = list.loadUint(32);
            val validUntil = list.loadUint(32);
            val sigCell = list.loadRef();
            val msgHash = computeWotsMsgHash(wc, addrHash, -239, signerLeafIdx as uint32, validUntil as uint32, payloadHash);
            val ok = verifyWotsC256(sigCell, msgHash, st.pkSeed, st.xmssRoot, signerLeafIdx as uint32, st.height as int);
            assert(ok) throw ERR_PQ_ROOT_MISMATCH;
            if (i < 2) {
                list = list.loadRef().beginParse();
            }
            i += 1;
        }
        st.verifiedCount += 3;
        st.save();
        return;
    }

    if (op == 0x03) {
        // Oracle Merkle proof benchmark
        val st = BenchStorage.load();
        val proofCell = body.loadRef();
        val verified = verifyOracleProof(proofCell, st.oracleRoot);
        assert(verified.priceWad > 0) throw ERR_ORACLE_PROOF_INVALID;
        return;
    }

    if (op == 0x04) {
        // Pade33_m6 + IRM benchmark
        val xRay = body.loadInt(256);
        val r = pade33M6(xRay);
        assert(r >= RAY) throw ERR_OVERFLOW_GUARD;
        return;
    }
}

get fun getVerifiedCount(): uint32 {
    return BenchStorage.load().verifiedCount;
}

get fun getPade33M6(xRay: int): int {
    return pade33M6(xRay);
}

get fun getExpNegRay(xRay: int): int {
    return expNegRay(xRay);
}

get fun getSharesRoundtrip(assets: int, totalAssets: int, totalShares: int): (int, int, int, int) {
    return (
        toSharesFloor(assets, totalAssets, totalShares),
        toSharesCeil(assets, totalAssets, totalShares),
        toAssetsFloor(assets, totalAssets, totalShares),
        toAssetsCeil(assets, totalAssets, totalShares)
    );
}

get fun getIrmAccrual(
    totalSupply: int,
    totalBorrow: int,
    rStarWad: int,
    dtSec: int,
    uStarWad: int,
    kDWad: int,
    kUWad: int,
    kPWad: int,
    dzMaxWad: int,
    rStarMinWad: int,
    rStarMaxWad: int,
    rMinWad: int,
    rMaxWad: int,
    reserveFactorWad: int
): (int, int, int, int, int) {
    return computeIrmAccrual(
        totalSupply, totalBorrow, rStarWad, dtSec, uStarWad,
        kDWad, kUWad, kPWad, dzMaxWad, rStarMinWad, rStarMaxWad,
        rMinWad, rMaxWad, reserveFactorWad
    );
}

get fun getExactLiq(
    colValueWad: int,
    debtValueWad: int,
    hfWad: int,
    lltvWad: int,
    hfTargetWad: int,
    hfCritWad: int,
    lifMinWad: int,
    lifMaxWad: int,
    epsilonWad: int,
    dustValueWad: int
): (int, bool, int) {
    return computeExactToTargetRepay(
        colValueWad, debtValueWad, hfWad, lltvWad, hfTargetWad,
        hfCritWad, lifMinWad, lifMaxWad, epsilonWad, dustValueWad
    );
}

get fun getOracleBand(priceWad: int, sigma0Wad: int, ageSec: int, gammaWad: int, alphaWad: int): (int, int, int) {
    return computeConservativeOracleBand(priceWad, sigma0Wad, ageSec, gammaWad, alphaWad);
}

get fun getEwmaOutflow(prev: int, dt: int, win: int, outAmt: int, inAmt: int, betaWad: int): int {
    return computeEwmaOutflow(prev, dt, win, outAmt, inAmt, betaWad);
}

get fun getVerifyOracle(proofCell: cell, expectedRoot: uint256): (int, int, int, int) {
    val v = verifyOracleProof(proofCell, expectedRoot);
    return (v.feedId as int, v.priceWad as int, v.sigmaWad as int, v.sampleTs as int);
}
