tolk 1.5

@pure
fun hashExtSha512_builder(b: builder): builder
    asm "NEWC" "SWAP" "1 PUSHINT" "HASHEXTA_SHA512"

@pure
fun hashExtSha512_1_raw(b: builder): [int, int]
    asm "1 PUSHINT" "HASHEXT_SHA512"

@pure
fun hashExtSha256_2b(b1: builder, b2: builder): uint256
    asm "2 PUSHINT" "HASHEXT_SHA256"

@pure
fun hashExtSha256_4(b: builder, s1: slice, s2: slice, s3: slice): uint256
    asm "4 PUSHINT" "HASHEXT_SHA256"

@pure
fun hashExtSha256_rev(s1: slice, s2: slice): uint256
    asm "2 PUSHINT" "HASHEXTR_SHA256"

@pure
fun hashExtSha256_append(out: builder, s1: slice, s2: slice): builder
    asm "2 PUSHINT" "HASHEXTA_SHA256"

@pure
fun btos(b: builder): slice
    asm "BTOS"

@pure
fun hashbu(b: builder): uint256
    asm "HASHBU"

fun onInternalMessage(in: InMessage) {}

get fun probeSha256(a: uint64, b: uint256): (uint256, uint256, uint256, uint256, uint256) {
    val b1 = beginCell().storeUint(a, 64);
    val b2 = beginCell().storeUint(b, 256);
    val s2 = beginCell().storeUint(b, 256).endCell().beginParse();
    val s3 = beginCell().storeUint(0x11223344, 32).endCell().beginParse();
    return (
        hashExtSha256_2b(b1, b2),
        hashExtSha256_4(b1, s2, s3, s3),
        hashExtSha256_rev(btos(b1), s2),
        hashbu(beginCell().storeUint(a, 64).storeUint(b, 256)),
        hashExtSha256_append(beginCell(), btos(b1), s2).endCell().beginParse().loadUint(256)
    );
}

get fun probeSha512(a: uint64, b: uint256): (uint256, uint256) {
    var s = btos(hashExtSha512_builder(beginCell().storeUint(a, 64).storeUint(b, 256)));
    return (s.loadUint(256), s.loadUint(256));
}

get fun probeMulDiv(x: int, y: int, z: int): (int, int, int) {
    return (mulDivFloor(x, y, z), mulDivCeil(x, y, z), mulDivRound(x, y, z));
}
