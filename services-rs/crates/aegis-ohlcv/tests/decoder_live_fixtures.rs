//! Offline decoder tests against real live mainnet raw BOC bodies plus
//! synthetic TL-B edge cases for strict rejection logic.

#[path = "../src/test_fixtures.rs"]
mod common;

use aegis_core::ton::cell::CellBuilder;
use aegis_ohlcv::decoder::{
    decode_swap_transaction, decode_v1_payment_request, decode_v1_swap_body, decode_v2_pay_to,
    decode_v2_swap_body, DecodeError, RawActionPhase, RawComputePhase, RawTonMessage,
    RawTonTransaction, OP_STONFI_SWAP_V2, STONFI_SUCCESS_EXIT_CODE,
};
use aegis_ohlcv::pools::pool_by_market_id;

fn good_tx(hash: &str, lt: u64, utime: u64, in_raw: &str, out_raws: &[&str]) -> RawTonTransaction {
    RawTonTransaction {
        hash: hash.to_string(),
        lt,
        utime,
        success: Some(true),
        aborted: Some(false),
        orig_status: Some("active".to_string()),
        end_status: Some("active".to_string()),
        compute_phase: Some(RawComputePhase {
            skipped: Some(false),
            success: Some(true),
            exit_code: Some(0),
        }),
        action_phase: Some(RawActionPhase {
            success: Some(true),
            result_code: Some(0),
            skipped_actions: Some(0),
            total_actions: Some(1),
        }),
        in_msg: Some(RawTonMessage {
            msg_type: Some("int_msg".to_string()),
            bounced: Some(false),
            op_code: None,
            raw_body: Some(in_raw.to_string()),
        }),
        out_msgs: out_raws
            .iter()
            .map(|raw| RawTonMessage {
                msg_type: Some("int_msg".to_string()),
                bounced: Some(false),
                op_code: None,
                raw_body: Some((*raw).to_string()),
            })
            .collect(),
    }
}

fn v2_fixture(
    hash: &str,
    lt: u64,
    utime: u64,
    in_raw: &str,
    pay_to_raw: &str,
) -> RawTonTransaction {
    good_tx(hash, lt, utime, in_raw, &[pay_to_raw])
}

fn store_zero_std_addr(builder: &mut CellBuilder) {
    // addr_std$10 anycast:Nothing workchain_id:0 address:256 zero bits.
    builder.store_uint_u64(2, 2).unwrap();
    builder.store_bit(false).unwrap();
    builder.store_uint_u64(0, 8).unwrap();
    builder.store_bytes(&[0u8; 32]).unwrap();
}

/// Build a synthetic v2 swap + pay-to transaction with chosen raw values.
fn synthetic_v2_tx(
    left: u128,
    right: u128,
    a0: u128,
    a1: u128,
    min_out: u128,
    exit_code: u32,
) -> RawTonTransaction {
    let mut swap_body = CellBuilder::new();
    swap_body.store_coins(min_out).unwrap();
    let swap_body = swap_body.build().unwrap();

    let mut dex = CellBuilder::new();
    dex.store_uint_u64(OP_STONFI_SWAP_V2 as u64, 32).unwrap();
    store_zero_std_addr(&mut dex);
    store_zero_std_addr(&mut dex);
    store_zero_std_addr(&mut dex);
    dex.store_uint_u64(0, 64).unwrap();
    dex.store_ref(swap_body).unwrap();
    let dex = dex.build().unwrap();

    let mut inb = CellBuilder::new();
    inb.store_uint_u64(OP_STONFI_SWAP_V2 as u64, 32).unwrap();
    inb.store_uint_u64(42, 64).unwrap();
    store_zero_std_addr(&mut inb);
    inb.store_coins(left).unwrap();
    inb.store_coins(right).unwrap();
    inb.store_ref(dex).unwrap();
    let in_boc = hex::encode(inb.build().unwrap().to_boc());

    let mut ai = CellBuilder::new();
    ai.store_coins(0).unwrap();
    ai.store_coins(a0).unwrap();
    store_zero_std_addr(&mut ai);
    ai.store_coins(a1).unwrap();
    store_zero_std_addr(&mut ai);
    let ai = ai.build().unwrap();

    let mut pay = CellBuilder::new();
    pay.store_uint_u64(0x657b_54f5, 32).unwrap();
    pay.store_uint_u64(42, 64).unwrap();
    store_zero_std_addr(&mut pay);
    store_zero_std_addr(&mut pay);
    store_zero_std_addr(&mut pay);
    pay.store_uint_u64(exit_code as u64, 32).unwrap();
    pay.store_bit(false).unwrap(); // custom_payload absent
    pay.store_ref(ai).unwrap();
    let pay_boc = hex::encode(pay.build().unwrap().to_boc());

    good_tx(
        "c0ffee0000000000000000000000000000000000000000000000000000000001",
        1_798_214_400_001,
        1_798_214_400,
        &in_boc,
        &[&pay_boc],
    )
}

#[test]
fn v2_buy_gram_fixture_decodes_exactly() {
    let market = pool_by_market_id(0).unwrap();
    let tx = v2_fixture(
        common::V2_BUY_GRAM_TX_HASH,
        common::V2_BUY_GRAM_LT,
        common::V2_BUY_GRAM_UTIME,
        common::V2_BUY_GRAM_IN_RAW,
        common::V2_BUY_GRAM_PAY_TO_RAW,
    );
    // Raw TL-B parses independently.
    let body = decode_v2_swap_body(common::V2_BUY_GRAM_IN_RAW).unwrap();
    assert_eq!(body.query_id, 2_262_818_859_687_972_049);
    assert_eq!(body.left_amount, 739_069);
    assert_eq!(body.right_amount, 0);
    assert_eq!(body.min_out, 982_979_326);
    let pay = decode_v2_pay_to(common::V2_BUY_GRAM_PAY_TO_RAW).unwrap();
    assert_eq!(pay.exit_code, STONFI_SUCCESS_EXIT_CODE);
    assert_eq!(pay.amount0_out, 0);
    assert_eq!(pay.amount1_out, 992_907_486);
    assert!(!pay.has_custom_payload);

    let swap = decode_swap_transaction(&market, &tx).unwrap();
    assert_eq!(swap.market_id, 0);
    assert_eq!(swap.lt, common::V2_BUY_GRAM_LT);
    assert_eq!(swap.utime, common::V2_BUY_GRAM_UTIME);
    assert_eq!(swap.tx_hash, common::V2_BUY_GRAM_TX_HASH);
    assert_eq!(swap.base_units, 992_907_486);
    assert_eq!(swap.quote_units, 739_069);
    assert!(swap.is_buy);
    let expected_price = (739_069.0f64 / 1e6) / (992_907_486.0f64 / 1e9);
    assert!((swap.price - expected_price).abs() < 1e-12);
    assert!((swap.volume_quote - 0.739069).abs() < 1e-12);
}

#[test]
fn v2_sell_gram_fixture_decodes_exactly() {
    let market = pool_by_market_id(0).unwrap();
    let tx = v2_fixture(
        common::V2_SELL_GRAM_TX_HASH,
        common::V2_SELL_GRAM_LT,
        common::V2_SELL_GRAM_UTIME,
        common::V2_SELL_GRAM_IN_RAW,
        common::V2_SELL_GRAM_PAY_TO_RAW,
    );
    let body = decode_v2_swap_body(common::V2_SELL_GRAM_IN_RAW).unwrap();
    assert_eq!(body.left_amount, 0);
    assert_eq!(body.right_amount, 406_790_714_672);
    assert_eq!(body.min_out, 295_242_046);
    let swap = decode_swap_transaction(&market, &tx).unwrap();
    assert_eq!(swap.base_units, 406_790_714_672);
    assert_eq!(swap.quote_units, 298_223_893);
    assert!(!swap.is_buy);
    let expected_price = (298_223_893.0f64 / 1e6) / (406_790_714_672.0f64 / 1e9);
    assert!((swap.price - expected_price).abs() < 1e-12);
    assert!((swap.volume_quote - 298.223893).abs() < 1e-12);
}

#[test]
fn v2_custom_payload_pay_to_uses_second_ref_for_additional_info() {
    let market = pool_by_market_id(0).unwrap();
    let tx = v2_fixture(
        common::V2_CUSTOM_PAYLOAD_TX_HASH,
        common::V2_CUSTOM_PAYLOAD_LT,
        common::V2_CUSTOM_PAYLOAD_UTIME,
        common::V2_CUSTOM_PAYLOAD_IN_RAW,
        common::V2_CUSTOM_PAYLOAD_PAY_TO_RAW,
    );
    let pay = decode_v2_pay_to(common::V2_CUSTOM_PAYLOAD_PAY_TO_RAW).unwrap();
    assert!(pay.has_custom_payload);
    assert_eq!(pay.exit_code, STONFI_SUCCESS_EXIT_CODE);
    assert_eq!(pay.amount0_out, 0);
    assert_eq!(pay.amount1_out, 2_127_151_710);
    let swap = decode_swap_transaction(&market, &tx).unwrap();
    assert!(swap.is_buy);
    assert_eq!(swap.quote_units, 1_571_916);
    assert_eq!(swap.base_units, 2_127_151_710);
    assert!((swap.volume_quote - 1.571916).abs() < 1e-12);
}

#[test]
fn v2_refunded_swap_is_rejected_by_exit_code() {
    let market = pool_by_market_id(0).unwrap();
    let tx = v2_fixture(
        common::V2_REFUND_GRAM_TX_HASH,
        common::V2_REFUND_GRAM_LT,
        common::V2_REFUND_GRAM_UTIME,
        common::V2_REFUND_GRAM_IN_RAW,
        common::V2_REFUND_GRAM_PAY_TO_RAW,
    );
    let pay = decode_v2_pay_to(common::V2_REFUND_GRAM_PAY_TO_RAW).unwrap();
    assert_eq!(pay.exit_code, 0x3960_3190);
    // Refund payload returns the input (right_amount) in token1, but exit code
    // is non-success so it must never be counted.
    assert_eq!(pay.amount0_out, 0);
    assert_eq!(pay.amount1_out, 63_328_895_181);
    let err = decode_swap_transaction(&market, &tx).unwrap_err();
    assert_eq!(
        err,
        DecodeError::NonSuccessExitCode {
            exit_code: 0x3960_3190
        }
    );
}

#[test]
fn v1_buy_ston_fixture_decodes_exactly() {
    let market = pool_by_market_id(4).unwrap();
    let tx = good_tx(
        common::V1_BUY_STON_TX_HASH,
        common::V1_BUY_STON_LT,
        common::V1_BUY_STON_UTIME,
        common::V1_BUY_STON_IN_RAW,
        &[common::V1_BUY_STON_PAYMENT_REQUEST_RAW],
    );
    let body = decode_v1_swap_body(common::V1_BUY_STON_IN_RAW).unwrap();
    assert_eq!(body.query_id, 460_342_115_306_754);
    assert_eq!(body.jetton_amount, 14_149_200_730);
    assert_eq!(body.min_out, 35_349_244_937);
    assert!(!body.has_ref_address);
    let pay = decode_v1_payment_request(common::V1_BUY_STON_PAYMENT_REQUEST_RAW).unwrap();
    assert_eq!(pay.exit_code, STONFI_SUCCESS_EXIT_CODE);
    assert!(pay.is_right);
    assert_eq!(pay.amount0_out, 35_349_244_938);
    assert_eq!(pay.amount1_out, 0);

    let swap = decode_swap_transaction(&market, &tx).unwrap();
    assert_eq!(swap.market_id, 4);
    assert_eq!(swap.base_units, 35_349_244_938);
    assert_eq!(swap.quote_units, 14_149_200_730);
    assert!(swap.is_buy); // bought base STON (token0) with quote GRAM (token1)
    let expected_price = (14_149_200_730.0f64 / 1e9) / (35_349_244_938.0f64 / 1e9);
    assert!((swap.price - expected_price).abs() < 1e-12);
    assert!((swap.volume_quote - 14.14920073).abs() < 1e-12);
}

#[test]
fn v1_sell_ston_fixture_decodes_exactly() {
    let market = pool_by_market_id(4).unwrap();
    let tx = good_tx(
        common::V1_SELL_STON_TX_HASH,
        common::V1_SELL_STON_LT,
        common::V1_SELL_STON_UTIME,
        common::V1_SELL_STON_IN_RAW,
        &[common::V1_SELL_STON_PAYMENT_REQUEST_RAW],
    );
    let body = decode_v1_swap_body(common::V1_SELL_STON_IN_RAW).unwrap();
    assert_eq!(body.query_id, 17_538_137_904_329_031_971);
    assert_eq!(body.jetton_amount, 60_000_000_000);
    assert_eq!(body.min_out, 23_516_229_587);
    assert!(!body.has_ref_address);
    let pay = decode_v1_payment_request(common::V1_SELL_STON_PAYMENT_REQUEST_RAW).unwrap();
    assert_eq!(pay.exit_code, STONFI_SUCCESS_EXIT_CODE);
    assert_eq!(pay.amount0_out, 0);
    assert_eq!(pay.amount1_out, 23_753_767_258);

    let swap = decode_swap_transaction(&market, &tx).unwrap();
    assert_eq!(swap.base_units, 60_000_000_000);
    assert_eq!(swap.quote_units, 23_753_767_258);
    assert!(!swap.is_buy); // sold base STON (token0) for quote GRAM (token1)
    assert!((swap.price - (23_753_767_258.0f64 / 60_000_000_000.0)).abs() < 1e-12);
    assert!((swap.volume_quote - 23.753767258).abs() < 1e-12);
}

#[test]
fn v1_referral_transaction_selects_success_payment_request() {
    let market = pool_by_market_id(4).unwrap();
    let tx = good_tx(
        common::V1_SELL_STON_REFERRAL_TX_HASH,
        common::V1_SELL_STON_REFERRAL_LT,
        common::V1_SELL_STON_REFERRAL_UTIME,
        common::V1_SELL_STON_REFERRAL_IN_RAW,
        &[
            common::V1_SELL_STON_REFERRAL_PAYMENT_0_RAW,
            common::V1_SELL_STON_REFERRAL_PAYMENT_1_RAW,
        ],
    );
    let first = decode_v1_payment_request(common::V1_SELL_STON_REFERRAL_PAYMENT_0_RAW).unwrap();
    assert_eq!(first.exit_code, 0x4507_8540);
    assert_eq!(first.amount1_out, 3_956_443);
    let second = decode_v1_payment_request(common::V1_SELL_STON_REFERRAL_PAYMENT_1_RAW).unwrap();
    assert_eq!(second.exit_code, STONFI_SUCCESS_EXIT_CODE);
    assert_eq!(second.amount1_out, 3_948_529_864);

    let swap = decode_swap_transaction(&market, &tx).unwrap();
    assert_eq!(swap.base_units, 10_000_000_000);
    assert_eq!(swap.quote_units, 3_948_529_864);
    assert!(!swap.is_buy);
    assert!((swap.price - (3_948_529_864.0f64 / 10_000_000_000.0)).abs() < 1e-12);
    assert!((swap.volume_quote - 3.948529864).abs() < 1e-12);
}

#[test]
fn v1_refunded_swap_is_rejected_by_exit_code() {
    let market = pool_by_market_id(4).unwrap();
    let tx = good_tx(
        common::V1_REFUND_STON_TX_HASH,
        common::V1_REFUND_STON_LT,
        common::V1_REFUND_STON_UTIME,
        common::V1_REFUND_STON_IN_RAW,
        &[common::V1_REFUND_STON_PAYMENT_REQUEST_RAW],
    );
    let pay = decode_v1_payment_request(common::V1_REFUND_STON_PAYMENT_REQUEST_RAW).unwrap();
    assert_eq!(pay.exit_code, 0x5ffe_1295);
    let err = decode_swap_transaction(&market, &tx).unwrap_err();
    assert_eq!(
        err,
        DecodeError::NonSuccessExitCode {
            exit_code: 0x5ffe_1295
        }
    );
}

#[test]
fn v1_swap_on_v2_market_and_v2_swap_on_v1_market_are_not_swaps() {
    let market0 = pool_by_market_id(0).unwrap();
    let market4 = pool_by_market_id(4).unwrap();
    let v1_tx = good_tx(
        common::V1_BUY_STON_TX_HASH,
        common::V1_BUY_STON_LT,
        common::V1_BUY_STON_UTIME,
        common::V1_BUY_STON_IN_RAW,
        &[common::V1_BUY_STON_PAYMENT_REQUEST_RAW],
    );
    assert_eq!(
        decode_swap_transaction(&market0, &v1_tx).unwrap_err(),
        DecodeError::NotSwap
    );
    let v2_tx = v2_fixture(
        common::V2_BUY_GRAM_TX_HASH,
        common::V2_BUY_GRAM_LT,
        common::V2_BUY_GRAM_UTIME,
        common::V2_BUY_GRAM_IN_RAW,
        common::V2_BUY_GRAM_PAY_TO_RAW,
    );
    assert_eq!(
        decode_swap_transaction(&market4, &v2_tx).unwrap_err(),
        DecodeError::NotSwap
    );
}

#[test]
fn failed_aborted_bounced_compute_and_action_rejections() {
    let market = pool_by_market_id(0).unwrap();
    let base_tx = v2_fixture(
        common::V2_SELL_GRAM_TX_HASH,
        common::V2_SELL_GRAM_LT,
        common::V2_SELL_GRAM_UTIME,
        common::V2_SELL_GRAM_IN_RAW,
        common::V2_SELL_GRAM_PAY_TO_RAW,
    );
    assert!(decode_swap_transaction(&market, &base_tx).is_ok());

    let mut tx = base_tx.clone();
    tx.success = Some(false);
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::FailedTransaction
    );

    let mut tx = base_tx.clone();
    tx.aborted = Some(true);
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::Aborted
    );

    let mut tx = base_tx.clone();
    tx.in_msg.as_mut().unwrap().bounced = Some(true);
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::Bounced
    );

    let mut tx = base_tx.clone();
    tx.compute_phase.as_mut().unwrap().exit_code = Some(1);
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::ComputePhaseFailed
    );

    let mut tx = base_tx.clone();
    tx.action_phase.as_mut().unwrap().result_code = Some(1);
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::ActionPhaseFailed
    );

    let mut tx = base_tx.clone();
    tx.action_phase.as_mut().unwrap().skipped_actions = Some(1);
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::ActionPhaseFailed
    );
}

#[test]
fn synthetic_v2_zero_dust_and_direction_mismatch_rejections() {
    let market = pool_by_market_id(0).unwrap();
    let ok = synthetic_v2_tx(
        10_000_000,
        0,
        0,
        1_000_000_000,
        900_000_000,
        STONFI_SUCCESS_EXIT_CODE,
    );
    let swap = decode_swap_transaction(&market, &ok).unwrap();
    assert!(swap.is_buy);
    assert_eq!(swap.quote_units, 10_000_000);
    assert_eq!(swap.base_units, 1_000_000_000);
    assert!((swap.volume_quote - 10.0).abs() < 1e-12);
    assert!((swap.price - 10.0).abs() < 1e-12); // 10 USDT / 1 GRAM

    // zero/zero input amounts
    let zero = synthetic_v2_tx(0, 0, 0, 0, 0, STONFI_SUCCESS_EXIT_CODE);
    assert_eq!(
        decode_swap_transaction(&market, &zero).unwrap_err(),
        DecodeError::ZeroAmount
    );

    // non-success exit code on synthetic tx
    let refunded = synthetic_v2_tx(0, 10_000_000, 0, 10_000_000, 0, 0x3960_3190);
    assert_eq!(
        decode_swap_transaction(&market, &refunded).unwrap_err(),
        DecodeError::NonSuccessExitCode {
            exit_code: 0x3960_3190
        }
    );

    // Quote amount 100 raw = 0.0001 USDT < 0.001 USDT dust cutoff.
    let dust = synthetic_v2_tx(100, 0, 0, 1_000_000_000, 0, STONFI_SUCCESS_EXIT_CODE);
    assert_eq!(
        decode_swap_transaction(&market, &dust).unwrap_err(),
        DecodeError::Dust
    );

    // Output below encoded min_out.
    let below = synthetic_v2_tx(
        10_000_000,
        0,
        0,
        1_000_000_000,
        2_000_000_000,
        STONFI_SUCCESS_EXIT_CODE,
    );
    assert_eq!(
        decode_swap_transaction(&market, &below).unwrap_err(),
        DecodeError::BelowMinOut {
            min_out: 2_000_000_000,
            output: 1_000_000_000
        }
    );

    // Exit code says success but payout returns the input token (disguised refund).
    let mismatch = synthetic_v2_tx(10_000_000, 0, 10_000_000, 0, 0, STONFI_SUCCESS_EXIT_CODE);
    assert_eq!(
        decode_swap_transaction(&market, &mismatch).unwrap_err(),
        DecodeError::DirectionMismatch
    );

    // Exit code success but zero outputs.
    let zero_out = synthetic_v2_tx(10_000_000, 0, 0, 0, 0, STONFI_SUCCESS_EXIT_CODE);
    assert_eq!(
        decode_swap_transaction(&market, &zero_out).unwrap_err(),
        DecodeError::ZeroAmount
    );
}

#[test]
fn malformed_bodies_missing_out_and_duplicate_out_rejections() {
    let market = pool_by_market_id(0).unwrap();
    let base_tx = v2_fixture(
        common::V2_SELL_GRAM_TX_HASH,
        common::V2_SELL_GRAM_LT,
        common::V2_SELL_GRAM_UTIME,
        common::V2_SELL_GRAM_IN_RAW,
        common::V2_SELL_GRAM_PAY_TO_RAW,
    );

    let mut tx = base_tx.clone();
    tx.in_msg.as_mut().unwrap().raw_body = None;
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::MissingBody
    );

    let mut tx = base_tx.clone();
    tx.in_msg.as_mut().unwrap().raw_body = Some("zzzz".to_string());
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::InvalidBodyHex
    );

    let mut tx = base_tx.clone();
    tx.in_msg.as_mut().unwrap().raw_body = Some("deadbeef".to_string());
    assert!(matches!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::InvalidBoc(_)
    ));

    let mut tx = base_tx.clone();
    tx.out_msgs.clear();
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::MissingPaymentOut
    );

    let mut tx = base_tx.clone();
    let pay_raw = common::V2_SELL_GRAM_PAY_TO_RAW;
    tx.out_msgs.push(RawTonMessage {
        msg_type: Some("int_msg".to_string()),
        bounced: Some(false),
        op_code: None,
        raw_body: Some(pay_raw.to_string()),
    });
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::MultiplePaymentOuts
    );

    let mut tx = base_tx.clone();
    tx.hash = "   ".to_string();
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::InvalidHash
    );

    let mut tx = base_tx.clone();
    tx.utime = 0;
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::InvalidTime
    );

    let mut tx = base_tx;
    tx.lt = 0;
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::InvalidTime
    );
}

#[test]
fn non_swap_opcode_returns_not_swap() {
    let market = pool_by_market_id(0).unwrap();
    let mut body = CellBuilder::new();
    body.store_uint_u64(0x26df_39fc, 32).unwrap();
    let raw = hex::encode(body.build().unwrap().to_boc());
    let tx = good_tx("ab", 1, 1_798_214_400, &raw, &[]);
    assert_eq!(
        decode_swap_transaction(&market, &tx).unwrap_err(),
        DecodeError::NotSwap
    );
}
