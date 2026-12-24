import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain } from '@ton/sandbox';
import { Cell, Contract, ContractProvider, Address, beginCell, contractAddress } from '@ton/core';

class ProbeContract implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}
  async getProbeSha256(provider: ContractProvider, a: bigint, b: bigint) {
    const res = await provider.get('probeSha256', [
      { type: 'int', value: a },
      { type: 'int', value: b },
    ]);
    return [
      res.stack.readBigNumber(),
      res.stack.readBigNumber(),
      res.stack.readBigNumber(),
      res.stack.readBigNumber(),
      res.stack.readBigNumber(),
    ];
  }
  async getProbeSha512(provider: ContractProvider, a: bigint, b: bigint) {
    const res = await provider.get('probeSha512', [
      { type: 'int', value: a },
      { type: 'int', value: b },
    ]);
    return [res.stack.readBigNumber(), res.stack.readBigNumber()];
  }
  async getProbeMulDiv(provider: ContractProvider, x: bigint, y: bigint, z: bigint) {
    const res = await provider.get('probeMulDiv', [
      { type: 'int', value: x },
      { type: 'int', value: y },
      { type: 'int', value: z },
    ]);
    return [
      res.stack.readBigNumber(),
      res.stack.readBigNumber(),
      res.stack.readBigNumber(),
    ];
  }
}

describe('TVM v12 & Tolk v1.5 Opcode Probe', () => {
  it('verifies HASHEXT_SHA256, HASHEXTR_SHA256, HASHEXTA_SHA256, HASHEXT_SHA512, HASHBU, BTOS, MULDIV', async () => {
    const res = await runTolkCompiler({
      entrypointFileName: 'contracts/probe.tolk',
      fsReadCallback: (path) => readFileSync(join(__dirname, '..', path), 'utf8'),
    });
    if (res.status === 'error') {
      throw new Error(`Tolk compile error: ${res.message}`);
    }
    const code = Cell.fromBoc(Buffer.from(res.codeBoc64, 'base64'))[0];
    const data = beginCell().endCell();
    const addr = contractAddress(0, { code, data });

    const bc = await Blockchain.create();
    const probe = bc.openContract(new ProbeContract(addr, { code, data }));
    const deployer = await bc.treasury('deployer');
    await deployer.send({ to: addr, value: 1_000_000_000n, init: { code, data } });

    const a = 0x41454749534d5347n;
    const b = 0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefn;
    const bufA = Buffer.alloc(8);
    bufA.writeBigUInt64BE(a, 0);
    const bufB = Buffer.from(b.toString(16).padStart(64, '0'), 'hex');
    const bufC = Buffer.from('11223344', 'hex');

    const expAB = BigInt('0x' + createHash('sha256').update(Buffer.concat([bufA, bufB])).digest('hex'));
    const expBA = BigInt('0x' + createHash('sha256').update(Buffer.concat([bufB, bufA])).digest('hex'));
    const expABCC = BigInt('0x' + createHash('sha256').update(Buffer.concat([bufA, bufB, bufC, bufC])).digest('hex'));
    const expCCBA = BigInt('0x' + createHash('sha256').update(Buffer.concat([bufC, bufC, bufB, bufA])).digest('hex'));

    const [h1, h2, h3, h4, h5] = await probe.getProbeSha256(a, b);
    console.log({
      h1_is_AB: h1 === expAB, h1_is_BA: h1 === expBA,
      h2_is_ABCC: h2 === expABCC, h2_is_CCBA: h2 === expCCBA,
      h3_is_AB: h3 === expAB, h3_is_BA: h3 === expBA,
      h4_is_AB: h4 === expAB,
      h5_is_AB: h5 === expAB, h5_is_BA: h5 === expBA,
    });
    expect(h1).toBe(expAB);
    expect(h2).toBe(expABCC);
    expect(h3).toBe(expBA);
    expect(h4).not.toBe(expAB); // HASHBU is cell representation hash, not raw SHA-256
    expect(h5).toBe(expAB);

    const sha512Hex = createHash('sha512').update(Buffer.concat([bufA, bufB])).digest('hex');
    const expHi = BigInt('0x' + sha512Hex.slice(0, 64));
    const expLo = BigInt('0x' + sha512Hex.slice(64, 128));
    const [hi, lo] = await probe.getProbeSha512(a, b);
    console.log({ hi_match: hi === expHi, lo_match: lo === expLo, hi_is_lo: hi === expLo });
    expect(hi).toBe(expHi);
    expect(lo).toBe(expLo);

    const [fl, cl, rd] = await probe.getProbeMulDiv(7n, 3n, 4n);
    expect([fl, cl, rd]).toEqual([5n, 6n, 5n]);
  });
});
