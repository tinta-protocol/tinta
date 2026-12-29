//! `aegis-core`: exact DeFi math parity with `contracts/contracts/common/math.tolk`,
//! H-8/C1 liquidation parity, TON TL-B/BOC and RPC clients, Byzantine oracle
//! aggregation with live HTTPS price adapters, stateful PQ keystore signing,
//! atomic checkpoints, alert dispatch and shared daemon lifecycle helpers.

pub mod address;
pub mod alerts;
pub mod checkpoint;
pub mod daemon;
pub mod env;
pub mod error;
pub mod http;
pub mod keystore;
pub mod kyt;
pub mod liquidation;
pub mod math;
pub mod oracle;
pub mod signer_hook;
pub mod ton;
pub mod u256;

pub use address::{
    canonicalize_basechain, canonicalize_basechain_owner, canonicalize_owner, TonAddress,
};
pub use checkpoint::{write_json_atomic, CheckpointStore};
pub use error::{CoreError, CoreResult};
pub use keystore::{
    create_keystore_from_seeds, decrypt_master_seed, load_keystore, load_keystore_public,
    load_passphrase_file, reserve_leaf, save_keystore, sign_and_commit, sign_with_message_fields,
    write_keystore_atomic, Keystore, MessageFields, SecretSeed, SecretVec, SignatureJson,
    SignedOutput,
};
pub use kyt::{
    is_blocking_category, parse_chainalysis_response, parse_custom_response, parse_trm_response,
    redact_kyt_secret, KytBlockSeverity, KytConfig, KytFailMode, KytGateway, KytProvider,
    KytProviderKind, KytRiskLevel, KytScreenResult, KytVerdict, DEFAULT_KYT_CACHE_TTL_SEC,
    DEFAULT_KYT_TIMEOUT_MS, KYT_DENYLIST_MAX_BYTES, KYT_MAX_CACHE_ENTRIES,
    KYT_MAX_RESPONSE_BYTES,
};
pub use liquidation::{
    default_markets, market_config, scan_position, simulate_liquidation, FeedSnapshot,
    LiquidationSimulation, MarketConfig, PoolStateSnapshot, PositionSnapshot, ScannedOpportunity,
};
pub use ton::stack::CapState;
pub use math::{
    compute_conservative_oracle_band, compute_dynamic_lif_wad, compute_ewma_outflow,
    compute_exact_to_target_repay, compute_health_factor_wad, compute_irm_accrual,
    compute_utilization_wad, exp_neg_ray, pade33_m6, to_assets_ceil, to_assets_floor,
    to_shares_ceil, to_shares_floor, value_in_wad, IrmAccrual, OracleBand, MAX_EXP_INPUT_RAY, RAY,
    RAY_PER_WAD, SECONDS_PER_YEAR, VIRTUAL_ASSETS, VIRTUAL_SHARES, WAD,
};
pub use oracle::bundle::{
    load_feed_snapshots_from_file, load_feed_snapshots_with_epoch, OracleBundle,
    MAX_FEED_BUNDLE_BYTES,
};
pub use oracle::sources::{DefiLlamaAdapter, DEFAULT_DEFILLAMA_BASE_URL};
pub use ton::discovery::{
    DiscoveredPosition, DiscoveryConfig, DiscoveryCursor, DiscoveryPollResult, DiscoveryState,
    PoolSubscription, PositionDiscovery,
};
pub use ton::payloads::{
    build_claim_refund_body, build_jetton_transfer_body, build_liquidate_forward_payload,
    build_oracle_update_epoch, build_oracle_update_epoch_body,
    compute_oracle_epoch_payload_hash, compute_oracle_epoch_payload_hash_with_inline_pools,
    min_oracle_update_gas, min_oracle_update_gas_with_pools, BuiltOracleEpochUpdate,
    OracleEpochUpdateParams, QuorumSigEntry, MIN_OP_GAS_CLAIM, MIN_OP_GAS_LIQ,
    MIN_OP_GAS_ORACLE_BASE, MIN_OP_GAS_WOTS_PER_SIG, OP_JETTON_TRANSFER, OP_ORACLE_UPDATE_EPOCH,
    OP_POOL_CLAIM_REFUND, OP_WTON_WRAP, ORACLE_POOL_PUSH_GAS, SUBOP_LIQUIDATE,
};
pub use ton::lite::{
    GlobalConfig, LiteClientPool, LiteClientPoolConfig, LiteClientTrait, LitePoolHealth,
    LiteTxResult, TonNetwork, DEFAULT_TESTNET_GLOBAL_CONFIG_JSON, MAX_LITE_MESSAGE_BOC_BYTES,
};
pub use ton::rpc::{
    build_ton_rpc_stack, parse_daemon_rpc_env, parse_rpc_fallback_endpoints_env,
    parse_ton_rpc_source_env, parse_ton_rpc_stack_config, resolve_ton_network_env,
    rpc_fallback_api_key, AdnlTonRpcTransport, AegisTonRpc, BuiltTonRpcStack,
    FailoverTonRpcTransport, LitePoolHealthSnapshot, ParsedDaemonRpcEnv, TonMessage,
    TonRpcSource, TonRpcStackConfig, TonRpcTransport, TonTransaction, TonTransportSnapshot,
    TonTransportTelemetry, ToncenterApiVersion, ToncenterConfig, ToncenterTransport,
    TransportEndpointKind, DEFAULT_TON_ADNL_MAX_CONNECTIONS, DEFAULT_TON_ADNL_TIMEOUT_MS,
    MAX_TON_ADNL_MAX_CONNECTIONS, MAX_TON_ADNL_TIMEOUT_MS, MAX_TRANSACTIONS_PAGE_SIZE,
    MIN_TON_ADNL_MAX_CONNECTIONS, MIN_TON_ADNL_TIMEOUT_MS,
};
pub use ton::stack::{
    decode_risk_params, decode_vm_stack, encode_vm_stack, parse_tvm_method_id, tvm_method_id,
    PoolRiskParams,
};
pub use ton::wallet::{
    build_wallet_v4r2_state_init, ed25519_public_key_from_seed, ed25519_sign_rfc8032,
    fetch_wallet_seqno, load_wallet_seed_file, parse_wallet_seed_base64,
    parse_wallet_seed_hex, parse_wallet_seed_text, validate_signed_wallet_external_boc,
    wallet_v4r2_code_boc, wallet_v4r2_code_cell, WalletV4R2Signer,
    WALLET_V4R2_DEFAULT_SUBWALLET_ID,
};
pub use ton::registry::{
    build_gov_instant_pause_body, build_gov_instant_pause_proposal,
    build_gov_instant_pause_unsigned_body, build_gov_pause_preimage_cell,
    compute_gov_instant_pause_payload_hash, compute_gov_pause_now_payload_hash,
    compute_gov_pause_payload_hash, decode_jetton_data, decode_latest_market_version,
    decode_market_version, decode_registry_info, decode_security_guards,
    resolve_registry_markets_selected, InstantPauseProposal, JettonData, LatestMarketVersion,
    MarketStatus, MarketVersion, ProtocolRegistryClient, RegistryInfo, RegistryPool,
    RegistrySnapshot, ResolvedMarket, SecurityGuards, CANONICAL_MARKET_IDS, DOM_GOV,
    MAX_REGISTRY_MARKETS, OP_GOV_CANCEL, OP_GOV_EXECUTE, OP_GOV_INSTANT_PAUSE, OP_GOV_PAUSE_NOW,
    OP_GOV_QUEUE, OP_GOV_REGISTER_MARKET, OP_GOV_ROTATE_GUARDIAN, OP_GOV_UNPAUSE,
};
pub use u256::U256;

// Re-export crypto-rs types used by payload builders and daemons so downstream
// crates do not need a separate direct `aegis_pq` dependency.
pub use aegis_pq::{
    compute_msg_hash, hash_oracle_epoch_payload, hash_oracle_leaf, hash_oracle_node,
    verify_with_height, OracleMerkleStep, OracleMerkleTree, OraclePriceLeaf, OracleProof,
    WotsSignature, XmssTree, WOTS_L,
};
pub use ton::cell::{Cell, CellBuilder};
