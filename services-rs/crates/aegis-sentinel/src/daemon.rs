//! Read-only 24/7 sentinel daemon: atomic checkpointing, invariant/anomaly
//! evaluation, cooldown-deduped alerting, fail-safe emergency pause incident
//! generation and graceful daemon lifecycle.
//!
//! SECURITY: the sentinel NEVER holds withdrawal keys, NEVER signs and NEVER
//! submits fund transfers. It only emits read-only RPC getter/transaction
//! calls plus local incident artifacts for offline Guardian PQ cosigning.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use aegis_core::address::TonAddress;
use aegis_core::alerts::{
    create_alert_dispatcher_from_env, format_alert_text, AlertDispatcher, AlertEvent,
    DispatchStatus,
};
use aegis_core::checkpoint::{write_json_atomic, CheckpointStore};
use aegis_core::daemon::{log_info, log_warn, run_daemon_loop};
use aegis_core::env::EnvMap;
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::http::{HttpTransport, UreqHttpTransport};
use aegis_core::oracle::sources::system_now_sec;
use aegis_core::ton::registry::{
    build_gov_instant_pause_proposal, resolve_registry_markets_selected, InstantPauseProposal,
    ProtocolRegistryClient,
};
use aegis_core::ton::rpc::{
    build_ton_rpc_stack, AegisTonRpc, BuiltTonRpcStack, TonRpcSource, TonRpcStackConfig,
    TonRpcTransport,
};
use base64::Engine;

use crate::config::{
    load_sentinel_config, PriceMode, SentinelConfig, MAX_MARKET_COUNT,
};
use crate::evaluate::{
    compute_guarded_lst_anchor_raw, compute_raw_lst_ratio, evaluate_oracle_staleness,
    evaluate_pool_accounting,
    evaluate_price_anomalies, evaluate_wton_backing, feed_sample_is_fresh,
    lst_anchor_bootstrap_rejected_finding, lst_anchor_bootstrapped_finding,
    monitoring_degraded_finding, onchain_oracle_epoch_is_stale, resolve_guarded_lst_anchor,
    update_feed_prev_with_epoch_policy, PoolObservation, SentinelFinding,
    LST_ANCHOR_SANITY_MAX_WAD, LST_ANCHOR_SANITY_MIN_WAD,
};
use crate::gov::{fetch_gov_state, poll_gov_transactions, DEFAULT_TIMELOCK_DELAY_SEC};
use crate::prices::{
    default_live_provider, FilePriceProvider, SentinelPriceProvider, StaticPriceProvider,
};
use crate::state::{
    IncidentReason, IncidentRef, PoolPrevState, SentinelCheckpointV1, SentinelIncident,
    SENTINEL_CHECKPOINT_VERSION, SENTINEL_INCIDENT_FORMAT, SENTINEL_INCIDENT_VERSION,
};

const INCIDENT_COOLDOWN_SEC: u64 = 3_600;
static INCIDENT_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct SentinelTickReport {
    pub tick_count: u64,
    pub last_run_ts: u64,
    pub findings: Vec<AlertEvent>,
    pub alerts_sent: usize,
    pub alerts_suppressed: usize,
    pub alerts_failed: usize,
    pub incidents: Vec<IncidentRef>,
    pub monitored_pools: Vec<(u16, TonAddress)>,
}

pub struct SentinelDaemon {
    config: SentinelConfig,
    transport: Arc<dyn TonRpcTransport>,
    price_provider: Arc<dyn SentinelPriceProvider>,
    store: CheckpointStore<SentinelCheckpointV1>,
    dispatcher: Option<Arc<AlertDispatcher>>,
    registry_client: Option<ProtocolRegistryClient>,
    state: Option<SentinelCheckpointV1>,
}

impl SentinelDaemon {
    pub fn new(
        config: SentinelConfig,
        transport: Arc<dyn TonRpcTransport>,
        price_provider: Arc<dyn SentinelPriceProvider>,
        dispatcher: Option<Arc<AlertDispatcher>>,
    ) -> CoreResult<Self> {
        config.validate()?;
        let registry_client = match &config.protocol_registry_address {
            Some(addr) => Some(ProtocolRegistryClient::new(transport.clone(), *addr)?),
            None => None,
        };
        let store = CheckpointStore::new(config.checkpoint_path.clone());
        Ok(Self {
            config,
            transport,
            price_provider,
            store,
            dispatcher,
            registry_client,
            state: None,
        })
    }

    pub fn config(&self) -> &SentinelConfig {
        &self.config
    }

    pub fn state(&self) -> Option<&SentinelCheckpointV1> {
        self.state.as_ref()
    }

    fn ensure_state(&mut self) -> CoreResult<&SentinelCheckpointV1> {
        if self.state.is_none() {
            let loaded = self.store.load()?;
            let cp = match loaded {
                Some(cp) => {
                    if cp.version != SENTINEL_CHECKPOINT_VERSION {
                        return Err(CoreError::invalid(format!(
                            "unsupported sentinel checkpoint version {}",
                            cp.version
                        )));
                    }
                    cp
                }
                None => SentinelCheckpointV1::default(),
            };
            self.state = Some(cp);
        }
        self.state
            .as_ref()
            .ok_or_else(|| CoreError::invalid("sentinel state not initialized"))
    }

    async fn observe_pool(&self, market_id: u16, pool: TonAddress) -> CoreResult<PoolObservation> {
        let rpc = AegisTonRpc::new(self.transport.clone(), pool, None, None)?;
        let pool_state = rpc.get_pool_state().await?;
        let oracle_state = rpc.get_oracle_state().await?;
        let escrow = rpc.get_escrow_counts().await?;
        let guards = rpc.get_security_guards_optional().await?;
        // SA-7: bind the observation to the canonical configured/registry
        // market id (derived from the canonical pool address), NEVER the
        // contract's self-reported `pool_state.market_id`.
        let resolved_market = market_id;
        Ok(PoolObservation {
            market_id: resolved_market,
            pool_address: pool,
            pool_state,
            oracle_state,
            escrow,
            security_guards: guards.unwrap_or_default(),
            has_security_guards: guards.is_some(),
        })
    }

    async fn resolve_monitored_pools(
        &self,
        state: &mut SentinelCheckpointV1,
    ) -> CoreResult<Vec<(u16, TonAddress)>> {
        let mut out: Vec<(u16, TonAddress)> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        if let Some(registry) = &self.registry_client {
            let optional_market_ids: Vec<u16> = (3..MAX_MARKET_COUNT as u16)
                .filter(|market_id| {
                    self.config
                        .pool_addresses
                        .get(*market_id as usize)
                        .copied()
                        .flatten()
                        .is_some()
                })
                .collect();
            let snapshot = resolve_registry_markets_selected(
                registry,
                optional_market_ids,
                "aegis-sentinel",
            )
            .await?;
            for pool in snapshot.active_pools() {
                let raw = pool.pool_addr.to_raw_string();
                if seen.insert(raw) {
                    out.push((pool.market_id, pool.pool_addr));
                }
            }
            for pool in snapshot.sunset_pools() {
                let raw = pool.pool_addr.to_raw_string();
                if state.retired_sunset_pools.iter().any(|p| p == &raw) {
                    continue;
                }
                let rpc = AegisTonRpc::new(self.transport.clone(), pool.pool_addr, None, None)?;
                // Fail-safe: keep monitoring the sunset pool on RPC error (never
                // allow bad debt to hide); stop only when B_total == 0.
                match rpc.get_pool_state().await {
                    Ok(ps) if ps.b_total == 0 => {
                        state.retired_sunset_pools.push(raw);
                        continue;
                    }
                    Ok(_) | Err(_) => {
                        if seen.insert(raw) {
                            out.push((pool.market_id, pool.pool_addr));
                        }
                    }
                }
            }
        } else {
            for (market_id, pool) in self.config.static_pools() {
                let raw = pool.to_raw_string();
                if seen.insert(raw) {
                    out.push((market_id, pool));
                }
            }
        }
        Ok(out)
    }

    fn incident_dir(&self) -> &Path {
        &self.config.incident_dir
    }

    #[allow(clippy::too_many_arguments)]
    fn write_incident_artifacts(
        &self,
        finding: &SentinelFinding,
        market_id: u16,
        target: &TonAddress,
        proposal: &InstantPauseProposal,
        now: u64,
        quorum_threshold: Option<u8>,
    ) -> CoreResult<IncidentRef> {
        let incident_dir = self.incident_dir();
        ensure_incident_dir(incident_dir)?;
        let target_raw = target.to_raw_string();
        let hash_short = hex::encode(&target.hash[..4]);
        let incident_id = format!("{}-{}-{}", proposal.op_id, market_id, hash_short);
        let json_path = incident_dir.join(format!("{incident_id}.json"));
        let boc_path = incident_dir.join(format!("{incident_id}.boc"));

        let payload_hash_hex = hex::encode(proposal.payload_hash);
        let payload_preimage_hex = hex::encode(proposal.preimage_cell.data());
        let guardian = self
            .config
            .guardian_timelock_address
            .map(|g| g.to_raw_string());
        // Never emit a placeholder guardian hash in cli_sign_hint: sign_bundle
        // binds the real GuardianTimelock contract hash (AUD2-L12).
        let cli_sign_hint = match self.config.guardian_timelock_address {
            Some(g) => format!(
                "aegis-cli sign-incident --incident {} --keystore <guardian-keystore.json> --guardian-addr {} --network-id {} --slot <0..3> --valid-until-sec 600 --out <cosigner.json>",
                json_path.display(),
                g.to_raw_string(),
                self.config.network_id
            ),
            None => "refused: GUARDIAN_TIMELOCK_ADDRESS is not configured; incident bundle cannot be signed until the GuardianTimelock contract hash is known".to_string(),
        };
        let incident = SentinelIncident {
            format: SENTINEL_INCIDENT_FORMAT.to_string(),
            version: SENTINEL_INCIDENT_VERSION,
            incident_id: incident_id.clone(),
            created_at: now,
            severity: finding.alert.severity.as_upper().to_string(),
            market_id: Some(market_id),
            target_pool: target_raw.clone(),
            op: "OP_GOV_INSTANT_PAUSE".to_string(),
            opcode: proposal.opcode,
            opcode_hex: format!("0x{:08x}", proposal.opcode),
            op_id: proposal.op_id,
            guardian_timelock: guardian,
            network_id: self.config.network_id,
            quorum_threshold,
            payload_hash_hex: payload_hash_hex.clone(),
            payload_preimage_hex,
            preimage_boc_base64: base64::engine::general_purpose::STANDARD
                .encode(&proposal.preimage_boc),
            unsigned_boc_base64: base64::engine::general_purpose::STANDARD
                .encode(&proposal.unsigned_body_boc),
            unsigned_body_boc_base64: base64::engine::general_purpose::STANDARD
                .encode(&proposal.unsigned_body_boc),
            cli_sign_hint,
            reasons: vec![IncidentReason {
                key: finding.alert.key.clone(),
                kind: finding.alert.kind.as_str().to_string(),
                severity: finding.alert.severity.as_upper().to_string(),
                message: finding.alert.message.clone(),
                details: finding.alert.details.clone(),
            }],
        };
        write_json_atomic(&json_path, &incident)?;
        write_bytes_atomic_secure(&boc_path, &proposal.unsigned_body_boc)?;
        Ok(IncidentRef {
            incident_id,
            json_path: json_path.to_string_lossy().to_string(),
            boc_path: boc_path.to_string_lossy().to_string(),
            created_at: now,
            market_id,
            target_pool: target_raw,
            op_id: proposal.op_id,
            payload_hash_hex,
            reason_key: finding.alert.key.clone(),
        })
    }

    pub async fn run_tick(&mut self, now_ts: Option<u64>) -> CoreResult<SentinelTickReport> {
        let now = now_ts.unwrap_or_else(system_now_sec);
        let prev = self.ensure_state()?.clone();
        let mut next = prev.clone();
        let mut findings: Vec<SentinelFinding> = Vec::new();

        if let Some(dispatcher) = &self.dispatcher {
            dispatcher.restore_cooldowns(next.alert_cooldowns.clone());
        }

        // 1) Resolve & observe all monitored pools (registry active + sunset
        //    with outstanding borrows, or static pool addresses). Per-pool
        //    failures are isolated as degraded-monitoring findings (AUD2-L11)
        //    so healthy pools and governance stay monitored.
        let pools = match self.resolve_monitored_pools(&mut next).await {
            Ok(pools) => pools,
            Err(err) => {
                let message =
                    format!("Registry/pool resolution failed: {err} — monitoring degraded");
                log_warn("aegis-sentinel", &message);
                findings.push(monitoring_degraded_finding(
                    "registry-resolution",
                    message,
                    now,
                    None,
                    None,
                ));
                self.config.static_pools()
            }
        };
        let mut observations: Vec<PoolObservation> = Vec::with_capacity(pools.len());
        for (market_id, pool) in &pools {
            let pool_raw = pool.to_raw_string();
            match self.observe_pool(*market_id, *pool).await {
                Ok(obs) => {
                    findings.extend(evaluate_pool_accounting(
                        &obs,
                        prev.pool_prev.get(&pool_raw),
                        &self.config,
                        now,
                    ));
                    next.pool_prev.insert(
                        pool_raw,
                        PoolPrevState {
                            s_total: obs.pool_state.s_total,
                            s_shares: obs.pool_state.s_shares,
                            bad_debt_socialized: obs.pool_state.bad_debt_socialized,
                            last_epoch_id: obs.oracle_state.epoch_id,
                            last_epoch_ts: obs.oracle_state.epoch_ts,
                        },
                    );
                    observations.push(obs);
                }
                Err(err) => {
                    let message = format!(
                        "Pool {} (market {}) observation failed: {} — degraded monitoring; other pools/governance continue",
                        pool_raw, market_id, err
                    );
                    log_warn("aegis-sentinel", &message);
                    findings.push(monitoring_degraded_finding(
                        &format!("pool:{pool_raw}"),
                        message,
                        now,
                        Some(*market_id),
                        Some(*pool),
                    ));
                }
            }
        }
        findings.extend(evaluate_oracle_staleness(
            &observations,
            &self.config,
            now,
        ));

        // 2) Price feed anomalies: LST / stable depeg and epoch-to-epoch jumps.
        // SENT-07: PriceMode::None cleanly disables price monitoring instead
        // of emitting MONITORING_DEGRADED (empty provider) on every tick.
        if self.config.price_mode == PriceMode::None {
            // Price monitoring explicitly disabled by operator.
        } else {
        match self.price_provider.feed_snapshots(now).await {
            Ok(feeds) if !feeds.is_empty() => {
                let missing: Vec<u16> = [0u16, 1, 2]
                    .into_iter()
                    .filter(|id| !feeds.iter().any(|f| f.feed_id == *id))
                    .collect();
                if !missing.is_empty() {
                    let message = format!(
                        "Price provider returned incomplete feeds; missing canonical feed(s) {:?} — depeg/jump monitoring degraded",
                        missing
                    );
                    log_warn("aegis-sentinel", &message);
                    findings.push(monitoring_degraded_finding(
                        "price-feeds-missing",
                        message,
                        now,
                        None,
                        None,
                    ));
                }
                // W3A-D1: `current_epoch` carries ONLY real on-chain oracle
                // epoch ids. When none are available, update_feed_prev_with_max_age
                // records a separate fallback `sample_ts` marker domain rather
                // than persisting a unix timestamp as if it were an epoch id.
                let current_epoch = observations
                    .iter()
                    .map(|o| o.oracle_state.epoch_id)
                    .max()
                    .filter(|e| *e > 0);
                let rolling_offchain_baseline =
                    onchain_oracle_epoch_is_stale(&observations, &self.config, now);
                findings.extend(evaluate_price_anomalies(
                    &feeds,
                    &prev.feed_prev,
                    current_epoch,
                    &self.config,
                    &observations,
                    prev.bootstrapped_lst_anchor_wad,
                    now,
                ));
                update_feed_prev_with_epoch_policy(
                    &mut next.feed_prev,
                    &feeds,
                    current_epoch,
                    self.config.max_oracle_age_sec,
                    now,
                    rolling_offchain_baseline,
                );
                // Pin the auto LST anchor once from the first healthy observed
                // ratio; never overwrite it on subsequent ticks (R2-M2/L5):
                // - Prefer an active Market 2 SecurityGuards anchor so the
                //   persisted anchor can never be poisoned by off-guard feeds.
                // - Otherwise only pin from feeds when ALL 3 canonical feeds
                //   are present and those feeds are fresh at `now`, inside the
                //   conservative healthy sanity bounds (SENT-02). Ratios outside
                //   those bounds are rejected with an explicit warning instead
                //   of silently hiding a first-boot depeg.
                if self.config.lst_anchor_auto
                    && next.bootstrapped_lst_anchor_wad != 0
                    && (next.bootstrapped_lst_anchor_wad < LST_ANCHOR_SANITY_MIN_WAD
                        || next.bootstrapped_lst_anchor_wad > LST_ANCHOR_SANITY_MAX_WAD)
                {
                    log_warn(
                        "aegis-sentinel",
                        &format!(
                            "clearing out-of-range persisted bootstrapped LST anchor {} WAD (sanity bounds [{}, {}]); repinning",
                            next.bootstrapped_lst_anchor_wad,
                            LST_ANCHOR_SANITY_MIN_WAD,
                            LST_ANCHOR_SANITY_MAX_WAD
                        ),
                    );
                    next.bootstrapped_lst_anchor_wad = 0;
                }
                if self.config.lst_anchor_auto && next.bootstrapped_lst_anchor_wad == 0 {
                    if let Some(raw_guard_anchor) =
                        compute_guarded_lst_anchor_raw(&observations)
                    {
                        if (LST_ANCHOR_SANITY_MIN_WAD..=LST_ANCHOR_SANITY_MAX_WAD)
                            .contains(&raw_guard_anchor)
                        {
                            let guard_anchor =
                                resolve_guarded_lst_anchor(&observations).unwrap_or(raw_guard_anchor);
                            next.bootstrapped_lst_anchor_wad = guard_anchor;
                            let notice = lst_anchor_bootstrapped_finding(
                                guard_anchor,
                                "market2-security-guards",
                                now,
                            );
                            log_info("aegis-sentinel", &format_alert_text(&notice.alert));
                            findings.push(notice);
                        } else {
                            let message = format!(
                                "First-boot Market 2 SecurityGuards tsTON/TON anchor ratio {} WAD is outside conservative healthy sanity bounds [{}, {}]; refusing to pin a potentially depegged anchor (anchor remains unset)",
                                raw_guard_anchor,
                                LST_ANCHOR_SANITY_MIN_WAD,
                                LST_ANCHOR_SANITY_MAX_WAD
                            );
                            log_warn("aegis-sentinel", &message);
                            findings.push(lst_anchor_bootstrap_rejected_finding(
                                Some(raw_guard_anchor),
                                message,
                                now,
                            ));
                        }
                    } else if missing.is_empty() {
                        let feed_is_fresh = |feed_id: u16| {
                            feeds
                                .iter()
                                .find(|f| f.feed_id == feed_id)
                                .map(|f| {
                                    f.sample_ts > 0
                                        && feed_sample_is_fresh(
                                            f,
                                            self.config.max_oracle_age_sec,
                                            now,
                                        )
                                })
                                .unwrap_or(false)
                        };
                        if feed_is_fresh(0) && feed_is_fresh(2) {
                            if let Some(observed_ratio) = compute_raw_lst_ratio(&feeds) {
                                if (LST_ANCHOR_SANITY_MIN_WAD..=LST_ANCHOR_SANITY_MAX_WAD)
                                    .contains(&observed_ratio)
                                {
                                    next.bootstrapped_lst_anchor_wad = observed_ratio;
                                    let notice = lst_anchor_bootstrapped_finding(
                                        observed_ratio,
                                        "canonical-feeds",
                                        now,
                                    );
                                    log_info(
                                        "aegis-sentinel",
                                        &format_alert_text(&notice.alert),
                                    );
                                    findings.push(notice);
                                } else {
                                    let message = format!(
                                        "First-boot tsTON/TON ratio {} WAD is outside conservative healthy sanity bounds [{}, {}]; refusing to pin a potentially depegged anchor (anchor remains unset)",
                                        observed_ratio,
                                        LST_ANCHOR_SANITY_MIN_WAD,
                                        LST_ANCHOR_SANITY_MAX_WAD
                                    );
                                    log_warn("aegis-sentinel", &message);
                                    findings.push(
                                        lst_anchor_bootstrap_rejected_finding(
                                            Some(observed_ratio),
                                            message,
                                            now,
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Ok(_) => {
                let message = "Price feed provider returned no snapshots — depeg/price-jump monitoring degraded".to_string();
                log_warn("aegis-sentinel", &message);
                findings.push(monitoring_degraded_finding(
                    "price-provider-empty",
                    message,
                    now,
                    None,
                    None,
                ));
            }
            Err(err) => {
                let message =
                    format!("Price feed provider unavailable: {err} — depeg/price-jump monitoring degraded");
                log_warn("aegis-sentinel", &message);
                findings.push(monitoring_degraded_finding(
                    "price-provider",
                    message,
                    now,
                    None,
                    None,
                ));
            }
        }
        }

        // 3) wTON 1:1 backing verification (fail-closed degraded alerts).
        if let Some(master) = self.config.wton_master_address {
            match AegisTonRpc::new(self.transport.clone(), master, None, None) {
                Ok(rpc) => match rpc.get_jetton_data(&master).await {
                    Ok(data) => match self.transport.get_address_balance(&master).await {
                        Ok(Some(balance)) => {
                            if let Some(finding) = evaluate_wton_backing(
                                &master,
                                data.total_supply,
                                balance,
                                self.config.min_wton_reserve_nano,
                                now,
                            ) {
                                findings.push(finding);
                            }
                        }
                        Ok(None) => {
                            let message = "wTON backing balance unavailable from RPC transport — 1:1 backing check degraded".to_string();
                            log_warn("aegis-sentinel", &message);
                            findings.push(monitoring_degraded_finding(
                                "wton-balance",
                                message,
                                now,
                                None,
                                None,
                            ));
                        }
                        Err(err) => {
                            let message = format!(
                                "wTON backing balance lookup failed: {err} — 1:1 backing check degraded"
                            );
                            log_warn("aegis-sentinel", &message);
                            findings.push(monitoring_degraded_finding(
                                "wton-balance",
                                message,
                                now,
                                None,
                                None,
                            ));
                        }
                    },
                    Err(err) => {
                        let message = format!(
                            "wTON get_jetton_data failed: {err} — 1:1 backing check degraded"
                        );
                        log_warn("aegis-sentinel", &message);
                        findings.push(monitoring_degraded_finding(
                            "wton-jetton-data",
                            message,
                            now,
                            None,
                            None,
                        ));
                    }
                },
                Err(err) => {
                    let message =
                        format!("wTON RPC setup failed: {err} — 1:1 backing check degraded");
                    log_warn("aegis-sentinel", &message);
                    findings.push(monitoring_degraded_finding(
                        "wton-jetton-data",
                        message,
                        now,
                        None,
                        None,
                    ));
                }
            }
        }

        // 4) Governance / timelock queue watchdog with persisted cursor.
        let mut quorum_threshold: Option<u8> = None;
        if let Some(guardian) = self.config.guardian_timelock_address {
            let gov_state = fetch_gov_state(&self.transport, &guardian).await;
            quorum_threshold = gov_state.map(|s| s.threshold);
            let delay = gov_state
                .map(|s| s.delay_sec)
                .unwrap_or(DEFAULT_TIMELOCK_DELAY_SEC);
            match poll_gov_transactions(
                &self.transport,
                &guardian,
                prev.gov_cursor.as_ref(),
                delay,
                self.config.gov_page_size,
                self.config.gov_max_pages_per_poll,
                now,
            )
            .await
            {
                Ok((gov_findings, new_cursor)) => {
                    findings.extend(gov_findings);
                    if let Some(c) = new_cursor {
                        next.gov_cursor = Some(c);
                    }
                }
                Err(err) => {
                    let message = format!(
                        "Governance timelock polling failed: {err} — governance monitoring degraded"
                    );
                    log_warn("aegis-sentinel", &message);
                    findings.push(monitoring_degraded_finding(
                        "gov-poll",
                        message,
                        now,
                        None,
                        None,
                    ));
                }
            }
        }

        // 5) Fail-safe emergency pause incident bundles for CRITICAL breaches.
        // SENT-01: artifact write failures are isolated per finding/target and
        // surfaced as `monitoring-degraded:incident-write` findings; they must
        // never abort the tick before alert dispatch (read-only/full/symlink
        // SENTINEL_INCIDENT_DIR must never silence Telegram/webhook alerts).
        let mut incidents_written: Vec<IncidentRef> = Vec::new();
        let mut incident_write_failures: Vec<SentinelFinding> = Vec::new();
        for finding in &findings {
            if !finding.pause_worthy {
                continue;
            }
            let targets: Vec<TonAddress> = match finding.target_pool {
                Some(t) => vec![t],
                None => pools.iter().map(|(_, p)| *p).collect(),
            };
            for target in targets {
                let target_raw = target.to_raw_string();
                let marker_key = format!("{}:{}", target_raw, finding.alert.key);
                if let Some(last) = next.incident_markers.get(&marker_key).copied() {
                    if now.saturating_sub(last) < INCIDENT_COOLDOWN_SEC {
                        continue;
                    }
                }
                let market_id = pools
                    .iter()
                    .find(|(_, p)| *p == target)
                    .map(|(m, _)| *m)
                    .unwrap_or(0);
                let op_id = next.next_pause_op_id.max(1);
                next.next_pause_op_id = op_id.saturating_add(1);
                let proposal = match build_gov_instant_pause_proposal(op_id, &target) {
                    Ok(p) => p,
                    Err(err) => {
                        let message = format!(
                            "Failed to build OP_GOV_INSTANT_PAUSE proposal for {} (market {}, target {}): {err} — alert delivery continues",
                            finding.alert.key, market_id, target_raw
                        );
                        log_warn("aegis-sentinel", &message);
                        incident_write_failures.push(monitoring_degraded_finding(
                            "incident-write",
                            message,
                            now,
                            Some(market_id),
                            Some(target),
                        ));
                        continue;
                    }
                };
                match self.write_incident_artifacts(
                    finding,
                    market_id,
                    &target,
                    &proposal,
                    now,
                    quorum_threshold,
                ) {
                    Ok(incident_ref) => {
                        next.incident_markers.insert(marker_key, now);
                        next.incidents.push(incident_ref.clone());
                        incidents_written.push(incident_ref);
                    }
                    Err(err) => {
                        let message = format!(
                            "Failed to write incident artifacts for {} (market {}, opId {}, target {}): {err} — alert delivery continues",
                            finding.alert.key, market_id, op_id, target_raw
                        );
                        log_warn("aegis-sentinel", &message);
                        incident_write_failures.push(monitoring_degraded_finding(
                            "incident-write",
                            message,
                            now,
                            Some(market_id),
                            Some(target),
                        ));
                    }
                }
            }
        }
        findings.extend(incident_write_failures);
        next.bound();
        next.tick_count = prev.tick_count.saturating_add(1);
        next.last_run_ts = now;
        next.version = SENTINEL_CHECKPOINT_VERSION;

        // 6) Cooldown-deduped alert dispatch.
        let alerts: Vec<AlertEvent> = findings.iter().map(|f| f.alert.clone()).collect();
        let (alerts_sent, alerts_suppressed, alerts_failed) = if let Some(dispatcher) = &self.dispatcher {
            // W1A F-15: allow severity escalation (e.g. Warning -> Critical) on
            // the same alert key to bypass an active cooldown by clearing the
            // dispatcher's last-sent timestamp for that key.
            let mut escalation_reset: std::collections::BTreeMap<String, u64> =
                std::collections::BTreeMap::new();
            // W3A-D3: snapshot the original cooldown timestamp for every key
            // we reset to 0 so a failed escalation can restore it instead of
            // persisting an erased (0) cooldown.
            let mut original_cooldowns: std::collections::BTreeMap<String, u64> =
                std::collections::BTreeMap::new();
            for alert in &alerts {
                let Some(original_ts) = next.alert_cooldowns.get(&alert.key).copied() else {
                    continue;
                };
                let current_rank = alert_severity_rank(alert.severity.as_upper());
                let previous_rank = next
                    .alert_severity_by_key
                    .get(&alert.key)
                    .map(|s| alert_severity_rank(s))
                    .unwrap_or(0);
                if current_rank > previous_rank {
                    original_cooldowns
                        .entry(alert.key.clone())
                        .or_insert(original_ts);
                    escalation_reset.insert(alert.key.clone(), 0);
                }
            }
            if !escalation_reset.is_empty() {
                dispatcher.restore_cooldowns(escalation_reset);
            }
            let batch = match dispatcher.dispatch_many(&alerts, Some(now)).await {
                Ok(batch) => batch,
                Err(err) => {
                    // Restore any pre-dispatch reset keys before propagating.
                    if !original_cooldowns.is_empty() {
                        dispatcher.restore_cooldowns(original_cooldowns.clone());
                    }
                    return Err(err);
                }
            };
            let sent_keys: std::collections::BTreeSet<String> = batch
                .results
                .iter()
                .filter(|r| r.status == DispatchStatus::Sent)
                .map(|r| r.key.clone())
                .collect();
            for result in &batch.results {
                if result.status == DispatchStatus::Sent {
                    if let Some(alert) = alerts.iter().find(|a| a.key == result.key) {
                        next.alert_severity_by_key
                            .insert(alert.key.clone(), alert.severity.as_upper().to_string());
                    }
                }
            }
            // W3A-D3: restore the original cooldown timestamp for every reset
            // key whose dispatch result was NOT Sent before exporting so a
            // failed escalation never erases the prior cooldown.
            if !original_cooldowns.is_empty() {
                let mut restore: std::collections::BTreeMap<String, u64> =
                    std::collections::BTreeMap::new();
                for (key, original_ts) in &original_cooldowns {
                    if !sent_keys.contains(key) {
                        restore.insert(key.clone(), *original_ts);
                    }
                }
                if !restore.is_empty() {
                    dispatcher.restore_cooldowns(restore);
                }
            }
            next.alert_cooldowns = dispatcher.export_cooldowns();
            let active_cooldowns = next.alert_cooldowns.clone();
            next.alert_severity_by_key
                .retain(|k, _| active_cooldowns.contains_key(k));
            (batch.sent, batch.suppressed, batch.failed)
        } else {
            (0, 0, 0)
        };

        self.store.save(&next)?;
        self.state = Some(next);
        Ok(SentinelTickReport {
            tick_count: prev.tick_count.saturating_add(1),
            last_run_ts: now,
            findings: alerts,
            alerts_sent,
            alerts_suppressed,
            alerts_failed,
            incidents: incidents_written,
            monitored_pools: pools,
        })
    }
}

fn alert_severity_rank(severity: &str) -> u8 {
    match severity {
        "INFO" => 0,
        "WARNING" => 1,
        "CRITICAL" => 2,
        _ => 0,
    }
}

fn ensure_incident_dir(path: &Path) -> CoreResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::Io(format!(
                    "refusing symlink incident directory {}",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(CoreError::Io(format!(
                    "incident directory path is not a directory: {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CoreError::Io(format!(
                    "incident directory is unsafe: {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) => Err(CoreError::Io(format!(
            "failed to stat incident directory {}: {e}",
            path.display()
        ))),
    }
}

/// Writes raw bytes atomically with mode 0600, unique temp file + fsync +
/// rename + parent fsync, rejecting symlink targets.
fn write_bytes_atomic_secure(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_incident_dir(parent)?;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("incident");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let counter = INCIDENT_TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let tmp_path = parent.join(format!(".{base}.{pid}.{nanos}.{counter}.tmp"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut created = false;
    let result = (|| -> CoreResult<()> {
        let mut file = opts.open(&tmp_path)?;
        created = true;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        if let Ok(md) = fs::symlink_metadata(path) {
            if md.file_type().is_symlink() {
                return Err(CoreError::Io(format!(
                    "refusing symlink incident path {}",
                    path.display()
                )));
            }
        }
        fs::rename(&tmp_path, path)?;
        if let Ok(dir_handle) = fs::File::open(&parent) {
            let _ = dir_handle.sync_all();
        }
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn build_transport_from_config(
    config: &SentinelConfig,
    http: Arc<dyn HttpTransport>,
) -> CoreResult<BuiltTonRpcStack> {
    if config.rpc_endpoint.is_none() && config.ton_rpc_source != TonRpcSource::Adnl {
        return Err(CoreError::Config(
            "RPC_ENDPOINT is required to run aegis-sentinel".to_string(),
        ));
    }
    let stack_cfg = TonRpcStackConfig {
        source: config.ton_rpc_source,
        network: config.ton_network,
        rpc_endpoint: config.rpc_endpoint.clone(),
        rpc_api_key: config.rpc_api_key.clone(),
        rpc_fallback_endpoints: config.rpc_fallback_endpoints.clone(),
        liteserver_config_path: config.ton_liteserver_config_path.clone(),
        adnl_max_connections: config.ton_adnl_max_connections,
        adnl_timeout_ms: config.ton_adnl_timeout_ms,
    };
    build_ton_rpc_stack(&stack_cfg, http)
}

pub fn build_price_provider_from_config(
    config: &SentinelConfig,
) -> CoreResult<Arc<dyn SentinelPriceProvider>> {
    match config.price_mode {
        PriceMode::File => {
            let path = config.price_feed_file.clone().ok_or_else(|| {
                CoreError::Config(
                    "SENTINEL_PRICE_MODE=file requires SENTINEL_PRICE_FEEDS_FILE or ORACLE_BUNDLE_PATH"
                        .to_string(),
                )
            })?;
            Ok(Arc::new(FilePriceProvider::new(path)))
        }
        PriceMode::Live => Ok(default_live_provider()),
        PriceMode::None => Ok(Arc::new(StaticPriceProvider::new(Vec::new()))),
    }
}

pub async fn run_daemon_from_env(env: &EnvMap) -> CoreResult<()> {
    let config = load_sentinel_config(env)?;
    let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);
    // SENT-06: fail closed before any RPC/disk activity when no external alert
    // sink is configured unless the operator explicitly opts into log-only.
    let dispatcher = create_alert_dispatcher_from_env(env, http.clone())?;
    if dispatcher.is_none() && !config.allow_log_only_alerts {
        return Err(CoreError::Config(
            "No external alert sink configured (set TELEGRAM_BOT_TOKEN+TELEGRAM_CHAT_ID or ALERT_WEBHOOK_URL), or explicitly opt in with SENTINEL_ALLOW_LOG_ONLY_ALERTS=true".to_string(),
        ));
    }
    let rpc_stack = build_transport_from_config(&config, http.clone())?;
    let transport = rpc_stack.transport;
    let lite_pool = rpc_stack.lite_pool;
    let price_provider = build_price_provider_from_config(&config)?;
    let poll_interval_ms = config.poll_interval_ms;
    let max_errors = config.max_consecutive_errors;
    let healthcheck = config.healthcheck_path.clone();
    let daemon = Arc::new(tokio::sync::Mutex::new(SentinelDaemon::new(
        config,
        transport,
        price_provider,
        dispatcher,
    )?));
    let loop_result = run_daemon_loop(
        "aegis-sentinel",
        poll_interval_ms,
        max_errors,
        healthcheck,
        move || {
            let daemon = daemon.clone();
            async move {
                let report = daemon.lock().await.run_tick(None).await?;
                log_info(
                    "aegis-sentinel",
                    &format!(
                        "tick={} findings={} alertsSent={} alertsSuppressed={} incidents={}",
                        report.tick_count,
                        report.findings.len(),
                        report.alerts_sent,
                        report.alerts_suppressed,
                        report.incidents.len()
                    ),
                );
                for alert in &report.findings {
                    log_info("aegis-sentinel", &format_alert_text(alert));
                }
                Ok(())
            }
        },
    )
    .await;
    if let Some(pool) = lite_pool {
        pool.close_all();
    }
    loop_result
}

/// Helper used by tests/inspection: returns the monitored target addresses
/// resolved from the config or registry snapshot (without network I/O).
pub fn configured_targets(config: &SentinelConfig) -> Vec<(u16, TonAddress)> {
    config.static_pools()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{default_test_config, DEFAULT_LST_DEPEG_BPS};
    use aegis_core::alerts::{AlertKind, AlertSeverity, AlertSender};
    use aegis_core::liquidation::FeedSnapshot;
    use aegis_core::math::WAD;
    use aegis_core::ton::cell::{Cell, CellBuilder};
    use aegis_core::ton::registry::compute_gov_instant_pause_payload_hash;
    use aegis_core::ton::rpc::{TonMessage, TonTransaction};
    use aegis_core::ton::stack::{GetMethodResult, SendBocResult, StackValue};
    use aegis_core::u256::U256;
    use async_trait::async_trait;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;
    use tempfile::tempdir;

    fn addr(byte: u8) -> TonAddress {
        TonAddress::new(0, [byte; 32])
    }

    fn addr_boc(a: &TonAddress) -> Vec<u8> {
        CellBuilder::new()
            .store_address(a)
            .unwrap()
            .build()
            .unwrap()
            .to_boc()
    }

    fn pool_stack(market_id: u16, s_total: u128, b_total: u128, r_reserve: u128) -> Vec<StackValue> {
        vec![
            StackValue::int(market_id as u128),
            StackValue::bool(false),
            StackValue::bool(false),
            StackValue::int(s_total),
            StackValue::int(s_total),
            StackValue::int(b_total),
            StackValue::int(b_total),
            StackValue::int(r_reserve),
            StackValue::int(0),
            StackValue::int(1_000_000),
            StackValue::int(1_000_000),
            StackValue::int(0),
            StackValue::int(0),
        ]
    }

    #[derive(Clone)]
    struct PoolMock {
        market_id: u16,
        s_total: u128,
        b_total: u128,
        r_reserve: u128,
        epoch_id: u64,
        epoch_ts: u32,
        guards: Option<Vec<StackValue>>,
        escrow: Vec<u64>,
    }

    impl Default for PoolMock {
        fn default() -> Self {
            Self {
                market_id: 0,
                s_total: 1_000_000,
                b_total: 500_000,
                r_reserve: 100_000,
                epoch_id: 100,
                epoch_ts: 1_700_000_000,
                guards: None,
                escrow: vec![0, 0, 0, 0, 0],
            }
        }
    }

    struct SentinelMockTransport {
        pools: Mutex<HashMap<String, PoolMock>>,
        wton: Mutex<Option<(u128, Option<u128>)>>,
        balances: Mutex<HashMap<String, u128>>,
        registry_info: Mutex<Option<Vec<StackValue>>>,
        latest: Mutex<HashMap<u16, Vec<StackValue>>>,
        latest_errors: Mutex<HashSet<u16>>,
        latest_market_calls: Mutex<Vec<u16>>,
        versions: Mutex<HashMap<(u16, u16), Vec<StackValue>>>,
        gov_txs: Mutex<Vec<TonTransaction>>,
        gov_calls: Mutex<Vec<(Option<u64>, Option<String>)>>,
        pool_calls: Mutex<Vec<String>>,
    }

    impl SentinelMockTransport {
        fn new() -> Self {
            Self {
                pools: Mutex::new(HashMap::new()),
                wton: Mutex::new(None),
                balances: Mutex::new(HashMap::new()),
                registry_info: Mutex::new(None),
                latest: Mutex::new(HashMap::new()),
                latest_errors: Mutex::new(HashSet::new()),
                latest_market_calls: Mutex::new(Vec::new()),
                versions: Mutex::new(HashMap::new()),
                gov_txs: Mutex::new(Vec::new()),
                gov_calls: Mutex::new(Vec::new()),
                pool_calls: Mutex::new(Vec::new()),
            }
        }
        fn set_pool(&self, addr: TonAddress, mock: PoolMock) {
            self.pools
                .lock()
                .unwrap()
                .insert(addr.to_raw_string(), mock);
        }
    }

    #[async_trait]
    impl TonRpcTransport for SentinelMockTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            let key = address.to_raw_string();
            match method {
                "getPoolState" => {
                    self.pool_calls.lock().unwrap().push(key.clone());
                    let p = self
                        .pools
                        .lock()
                        .unwrap()
                        .get(&key)
                        .cloned()
                        .ok_or_else(|| CoreError::NotFound(format!("pool {key}")))?;
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack: pool_stack(p.market_id, p.s_total, p.b_total, p.r_reserve),
                        gas_used: None,
                    })
                }
                "getOracleState" => {
                    let p = self
                        .pools
                        .lock()
                        .unwrap()
                        .get(&key)
                        .cloned()
                        .ok_or_else(|| CoreError::NotFound(format!("pool {key}")))?;
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack: vec![
                            StackValue::int_u64(p.epoch_id),
                            StackValue::int(p.epoch_ts as u128),
                            StackValue::Int(aegis_core::ton::stack::TonInt::from_u256(
                                U256::from_u64(0xfeed),
                            )),
                        ],
                        gas_used: None,
                    })
                }
                "getEscrowCounts" => {
                    let p = self
                        .pools
                        .lock()
                        .unwrap()
                        .get(&key)
                        .cloned()
                        .ok_or_else(|| CoreError::NotFound(format!("pool {key}")))?;
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack: p.escrow.iter().map(|v| StackValue::int(*v as u128)).collect(),
                        gas_used: None,
                    })
                }
                "getSecurityGuards" => {
                    let p = self
                        .pools
                        .lock()
                        .unwrap()
                        .get(&key)
                        .cloned()
                        .ok_or_else(|| CoreError::NotFound(format!("pool {key}")))?;
                    match p.guards {
                        Some(stack) => Ok(GetMethodResult {
                            exit_code: 0,
                            stack,
                            gas_used: None,
                        }),
                        None => Ok(GetMethodResult {
                            exit_code: 11,
                            stack: vec![],
                            gas_used: None,
                        }),
                    }
                }
                "getRegistryInfo" => match self.registry_info.lock().unwrap().clone() {
                    Some(stack) => Ok(GetMethodResult {
                        exit_code: 0,
                        stack,
                        gas_used: None,
                    }),
                    None => Err(CoreError::RpcTransport("no registry".to_string())),
                },
                "getLatestMarketVersion" | "getMarketVersion" => {
                    // The test request stack is captured via method-specific maps by
                    // noting market/version from the stack argument.
                    let market_id = _stack
                        .first()
                        .and_then(|v| match v {
                            StackValue::Int(i) => i.to_u16().ok(),
                            _ => None,
                        })
                        .unwrap_or(0);
                    if method == "getLatestMarketVersion" {
                        self.latest_market_calls.lock().unwrap().push(market_id);
                        if self.latest_errors.lock().unwrap().contains(&market_id) {
                            return Err(CoreError::RpcTransport(format!(
                                "optional market {market_id} RPC error"
                            )));
                        }
                        match self.latest.lock().unwrap().get(&market_id).cloned() {
                            Some(stack) => Ok(GetMethodResult {
                                exit_code: 0,
                                stack,
                                gas_used: None,
                            }),
                            None => Ok(GetMethodResult {
                                exit_code: 0,
                                stack: vec![
                                    StackValue::bool(false),
                                    StackValue::int(0),
                                    StackValue::Slice(addr_boc(&TonAddress::zero())),
                                    StackValue::int(0),
                                    StackValue::Null,
                                    StackValue::int(0),
                                ],
                                gas_used: None,
                            }),
                        }
                    } else {
                        let version = _stack
                            .get(1)
                            .and_then(|v| match v {
                                StackValue::Int(i) => i.to_u16().ok(),
                                _ => None,
                            })
                            .unwrap_or(0);
                        match self
                            .versions
                            .lock()
                            .unwrap()
                            .get(&(market_id, version))
                            .cloned()
                        {
                            Some(stack) => Ok(GetMethodResult {
                                exit_code: 0,
                                stack,
                                gas_used: None,
                            }),
                            None => Ok(GetMethodResult {
                                exit_code: 0,
                                stack: vec![
                                    StackValue::bool(false),
                                    StackValue::Slice(addr_boc(&TonAddress::zero())),
                                    StackValue::int(0),
                                    StackValue::Null,
                                    StackValue::int(0),
                                    StackValue::int(0),
                                    StackValue::int(0),
                                ],
                                gas_used: None,
                            }),
                        }
                    }
                }
                "get_jetton_data" => match *self.wton.lock().unwrap() {
                    Some((total_supply, _)) => {
                        let empty = CellBuilder::new().build().unwrap();
                        Ok(GetMethodResult {
                            exit_code: 0,
                            stack: vec![
                                StackValue::int(total_supply),
                                StackValue::Int(aegis_core::ton::stack::TonInt::from_i64(-1)),
                                StackValue::Slice(addr_boc(&TonAddress::zero())),
                                StackValue::Cell(empty.to_boc()),
                                StackValue::Cell(empty.to_boc()),
                            ],
                            gas_used: None,
                        })
                    }
                    None => Err(CoreError::RpcTransport("no wton".to_string())),
                },
                "getGovState" => Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        StackValue::int(2),
                        StackValue::int(3),
                        StackValue::int(86_400),
                        StackValue::int_u64(9),
                    ],
                    gas_used: None,
                }),
                other => Err(CoreError::Protocol(format!("unexpected getter {other}"))),
            }
        }

        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Err(CoreError::RpcTransport(
                "sentinel is read-only and never submits BOCs".to_string(),
            ))
        }

        async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
            let key = address.to_raw_string();
            if let Some((_, balance)) = *self.wton.lock().unwrap() {
                if self.pools.lock().unwrap().get(&key).is_none() {
                    return Ok(balance);
                }
            }
            Ok(self.balances.lock().unwrap().get(&key).copied())
        }

        async fn get_transactions(
            &self,
            _address: &TonAddress,
            _limit: usize,
            after_lt: Option<u64>,
            after_hash: Option<&str>,
        ) -> CoreResult<Vec<TonTransaction>> {
            self.gov_calls
                .lock()
                .unwrap()
                .push((after_lt, after_hash.map(|s| s.to_string())));
            let mut txs = self.gov_txs.lock().unwrap().clone();
            txs.sort_by_key(|a| a.lt);
            if let Some(lt) = after_lt {
                txs.retain(|t| t.lt > lt);
            }
            Ok(txs)
        }
    }

    struct RecordingSender {
        sent: Mutex<Vec<AlertEvent>>,
    }

    #[async_trait]
    impl AlertSender for RecordingSender {
        async fn send(&self, alert: &AlertEvent) -> CoreResult<()> {
            self.sent.lock().unwrap().push(alert.clone());
            Ok(())
        }
    }

    struct FlakySender {
        sent: Mutex<Vec<AlertEvent>>,
        fail: Mutex<bool>,
    }

    #[async_trait]
    impl AlertSender for FlakySender {
        async fn send(&self, alert: &AlertEvent) -> CoreResult<()> {
            if *self.fail.lock().unwrap() {
                return Err(CoreError::RpcTransport("simulated sender failure".to_string()));
            }
            self.sent.lock().unwrap().push(alert.clone());
            Ok(())
        }
    }

    struct MutablePriceFeed {
        feeds: Mutex<Vec<FeedSnapshot>>,
    }

    #[async_trait]
    impl SentinelPriceProvider for MutablePriceFeed {
        async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
            Ok(self.feeds.lock().unwrap().clone())
        }
    }

    fn feeds(ton: u128, usdt: u128, tston: u128, ts: u32) -> Vec<FeedSnapshot> {
        vec![
            FeedSnapshot {
                feed_id: 0,
                price_wad: ton,
                sigma0_wad: 0,
                sample_ts: ts,
            },
            FeedSnapshot {
                feed_id: 1,
                price_wad: usdt,
                sigma0_wad: 0,
                sample_ts: ts,
            },
            FeedSnapshot {
                feed_id: 2,
                price_wad: tston,
                sigma0_wad: 0,
                sample_ts: ts,
            },
        ]
    }

    fn queue_tx(guardian: TonAddress, lt: u64, now: u32, op_id: u64, target: TonAddress) -> TonTransaction {
        let mut b = CellBuilder::new();
        b.store_uint_u64(aegis_core::OP_GOV_QUEUE as u64, 32).unwrap();
        b.store_uint_u64(op_id, 64).unwrap();
        b.store_address(&target).unwrap();
        b.store_coins(1_000_000_000).unwrap();
        b.store_uint_u64(0, 32).unwrap();
        b.store_uint_u64(1, 8).unwrap();
        b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
        b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
        TonTransaction {
            account: guardian,
            lt,
            hash: format!("hash-{lt}"),
            now,
            in_msg: Some(TonMessage {
                source: Some(addr(0x99)),
                destination: Some(guardian),
                body_boc: b.build().unwrap().to_boc(),
                created_lt: 1,
            }),
            out_msgs: Vec::new(),
            success: true,
            aborted: false,
        }
    }

    #[tokio::test]
    async fn solvency_breach_writes_incident_with_exact_pause_hash_and_unsigned_boc_0600() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        cfg.guardian_timelock_address = Some(addr(0x77));
        cfg.lst_anchor_auto = false;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(
            pool,
            PoolMock {
                market_id: 0,
                s_total: 1_000_000,
                b_total: 1_500_000,
                r_reserve: 100_000,
                ..PoolMock::default()
            },
        );
        let sender = Arc::new(RecordingSender {
            sent: Mutex::new(Vec::new()),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(sender.clone(), 300).unwrap());
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport.clone(),
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            Some(dispatcher),
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert_eq!(report.incidents.len(), 2); // SOLVENCY_BREACH + UTILIZATION_BREACH
        let inc_ref = report
            .incidents
            .iter()
            .find(|i| i.reason_key == format!("solvency:{}", pool.to_raw_string()))
            .expect("solvency incident");
        assert_eq!(inc_ref.target_pool, pool.to_raw_string());
        assert_eq!(inc_ref.op_id, 1);
        // Independent expected OP_GOV_INSTANT_PAUSE hash (guardian_timelock.tolk layout).
        let expected_hash = compute_gov_instant_pause_payload_hash(1, &pool).unwrap();
        assert_eq!(inc_ref.payload_hash_hex, hex::encode(expected_hash));

        let json_bytes = fs::read(&inc_ref.json_path).unwrap();
        let incident: SentinelIncident = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(incident.format, "aegis-sentinel-incident");
        assert_eq!(incident.op, "OP_GOV_INSTANT_PAUSE");
        assert_eq!(incident.opcode, 0xae50_0001);
        assert_eq!(incident.op_id, 1);
        assert_eq!(incident.payload_hash_hex, hex::encode(expected_hash));
        assert_eq!(incident.target_pool, pool.to_raw_string());
        assert_eq!(incident.guardian_timelock.as_deref(), Some(addr(0x77).to_raw_string().as_str()));
        assert_eq!(incident.reasons[0].kind, "SOLVENCY_BREACH");
        // SENT-15: incident JSON includes quorumThreshold from getGovState()
        // and points cosigners at `aegis-cli sign-incident --network-id`.
        assert_eq!(incident.quorum_threshold, Some(2));
        assert!(
            incident.cli_sign_hint.contains("aegis-cli sign-incident"),
            "{}",
            incident.cli_sign_hint
        );
        assert!(
            incident.cli_sign_hint.contains("--network-id -239"),
            "{}",
            incident.cli_sign_hint
        );
        assert!(
            incident
                .cli_sign_hint
                .contains(&format!("--guardian-addr {}", addr(0x77).to_raw_string())),
            "{}",
            incident.cli_sign_hint
        );
        assert!(!incident.cli_sign_hint.contains("aegis-cli sign --"));
        let raw_incident = fs::read_to_string(&inc_ref.json_path).unwrap();
        assert!(
            raw_incident.contains("\"quorumThreshold\":2"),
            "{raw_incident}"
        );
        // Unsigned BOC decodes and matches the exact OP_GOV_INSTANT_PAUSE body layout.
        let unsigned = base64::engine::general_purpose::STANDARD
            .decode(&incident.unsigned_boc_base64)
            .unwrap();
        let roots = Cell::from_boc(&unsigned).unwrap();
        assert_eq!(roots[0].bit_len(), 32 + 64 + 267 + 8);
        assert_eq!(roots[0].read_uint_bits(0, 32).unwrap().low_u64(), 0xae50_0001);
        assert_eq!(roots[0].read_uint_bits(32, 64).unwrap().low_u64(), 1);
        let boc_file = fs::read(&inc_ref.boc_path).unwrap();
        assert_eq!(boc_file, unsigned);
        // Preimage bytes hash to the payload hash byte-for-byte.
        let preimage = hex::decode(&incident.payload_preimage_hex).unwrap();
        let recomputed: [u8; 32] = {
            use sha2::Digest;
            let mut h = sha2::Sha256::new();
            h.update(&preimage);
            h.finalize().into()
        };
        assert_eq!(recomputed, expected_hash);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&inc_ref.json_path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&inc_ref.boc_path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Checkpoint persisted state + incident reference.
        let saved = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.tick_count, 1);
        assert_eq!(saved.next_pause_op_id, 3);
        assert_eq!(saved.incidents.len(), 2);
        assert_eq!(sender.sent.lock().unwrap().len(), 2);
        assert!(sender.sent.lock().unwrap().iter().any(|a| a.kind == AlertKind::SolvencyBreach));
        // Second tick within incident cooldown does not write a duplicate incident.
        let report2 = daemon.run_tick(Some(1_700_000_020)).await.unwrap();
        assert!(report2.incidents.is_empty());
        assert_eq!(sender.sent.lock().unwrap().len(), 2); // alert cooldown suppressed
    }

    #[tokio::test]
    async fn wton_underbacking_triggers_critical_incident_for_monitored_pool() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool = addr(0x11);
        let master = addr(0x77);
        cfg.pool_addresses[0] = Some(pool);
        cfg.wton_master_address = Some(master);
        cfg.lst_anchor_auto = false;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool, PoolMock::default());
        *transport.wton.lock().unwrap() = Some((1_000_000_000, Some(1_049_999_999)));
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport.clone(),
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report
            .findings
            .iter()
            .any(|a| a.kind == AlertKind::WtonBackingDeficit && a.severity == AlertSeverity::Critical));
        assert_eq!(report.incidents.len(), 1);
        assert_eq!(report.incidents[0].target_pool, pool.to_raw_string());
        // Exactly-backed (supply + min reserve) does not trigger.
        *transport.wton.lock().unwrap() = Some((1_000_000_000, Some(1_050_000_000)));
        let dir2 = tempdir().unwrap();
        cfg.checkpoint_path = dir2.path().join("cp.json");
        cfg.incident_dir = dir2.path().join("incidents");
        let mut daemon2 = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            None,
        )
        .unwrap();
        let report2 = daemon2.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report2.findings.is_empty());
        assert!(report2.incidents.is_empty());
    }

    #[tokio::test]
    async fn moonwell_price_jump_writes_exact_instant_pause_bundle_and_depeg_triggers() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool = addr(0x21);
        cfg.pool_addresses[2] = Some(pool);
        cfg.lst_anchor_auto = false;
        let transport = Arc::new(SentinelMockTransport::new());
        let mut pm = PoolMock {
            market_id: 2,
            epoch_id: 100,
            epoch_ts: 1_700_000_000,
            ..PoolMock::default()
        };
        transport.set_pool(pool, pm.clone());
        // Use a mutable shared price provider for two epochs.
        struct MutablePrices {
            feeds: Mutex<Vec<FeedSnapshot>>,
        }
        #[async_trait]
        impl SentinelPriceProvider for MutablePrices {
            async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
                Ok(self.feeds.lock().unwrap().clone())
            }
        }
        let prices = Arc::new(MutablePrices {
            feeds: Mutex::new(feeds(WAD, WAD, WAD, 1_700_000_000)),
        });
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport.clone(),
            prices.clone(),
            None,
        )
        .unwrap();
        let r1 = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(r1.findings.is_empty());

        // Epoch 101: Moonwell-style 25% sudden jump on tsTON (feed 2) plus LST depeg.
        pm.epoch_id = 101;
        pm.epoch_ts = 1_700_000_030;
        transport.set_pool(pool, pm);
        *prices.feeds.lock().unwrap() = feeds(WAD, WAD, 1_250_000_000_000_000_000, 1_700_000_030);
        let r2 = daemon.run_tick(Some(1_700_000_040)).await.unwrap();
        assert!(r2.findings.iter().any(|a| a.kind == AlertKind::PriceJump));
        assert!(r2.findings.iter().any(|a| a.kind == AlertKind::LstDepeg));
        assert_eq!(r2.incidents.len(), 2);
        for inc_ref in &r2.incidents {
            assert_eq!(inc_ref.target_pool, pool.to_raw_string());
            let incident: SentinelIncident =
                serde_json::from_slice(&fs::read(&inc_ref.json_path).unwrap()).unwrap();
            let expected =
                compute_gov_instant_pause_payload_hash(incident.op_id, &pool).unwrap();
            assert_eq!(incident.payload_hash_hex, hex::encode(expected));
            assert_eq!(incident.opcode, aegis_core::OP_GOV_INSTANT_PAUSE);
            assert_eq!(incident.unsigned_boc_base64, incident.unsigned_body_boc_base64);
        }
        // Restart from checkpoint: incident markers/op ids persist and cursor is
        // advanced without opId reuse.
        let cp = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(cp.next_pause_op_id, 3);
        assert_eq!(cp.feed_prev[&2].epoch_id, 101);
        // Stable depeg (USDT 1.5%) triggers too.
        *prices.feeds.lock().unwrap() = feeds(WAD, 1_015_000_000_000_000_000, WAD, 1_700_000_050);
        // Same epoch -> no new jump; depeg should fire.
        let r3 = daemon.run_tick(Some(1_700_000_060)).await.unwrap();
        assert!(r3.findings.iter().any(|a| a.kind == AlertKind::StableDepeg));
        let _ = DEFAULT_LST_DEPEG_BPS;
    }

    #[tokio::test]
    async fn governance_queue_execute_cursor_resume_and_critical_alerts() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let guardian = addr(0x77);
        let pool = addr(0x11);
        cfg.guardian_timelock_address = Some(guardian);
        cfg.pool_addresses[0] = Some(pool);
        cfg.gov_page_size = 10;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool, PoolMock::default());
        *transport.gov_txs.lock().unwrap() = vec![
            queue_tx(guardian, 100, 1_700_000_000, 7, pool),
            TonTransaction {
                account: guardian,
                lt: 101,
                hash: "hash-101".to_string(),
                now: 1_700_000_100,
                in_msg: Some(TonMessage {
                    source: Some(addr(0x99)),
                    destination: Some(guardian),
                    body_boc: CellBuilder::new()
                        .store_uint_u64(aegis_core::OP_GOV_EXECUTE as u64, 32)
                        .unwrap()
                        .store_uint_u64(7, 64)
                        .unwrap()
                        .store_uint_u64(42, 64)
                        .unwrap()
                        .build()
                        .unwrap()
                        .to_boc(),
                    created_lt: 1,
                }),
                out_msgs: Vec::new(),
                success: true,
                aborted: false,
            },
        ];
        let sender = Arc::new(RecordingSender {
            sent: Mutex::new(Vec::new()),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(sender.clone(), 300).unwrap());
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport.clone(),
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            Some(dispatcher),
        )
        .unwrap();
        let r1 = daemon.run_tick(Some(1_700_000_110)).await.unwrap();
        let alert_kinds: Vec<AlertKind> = r1.findings.iter().map(|a| a.kind).collect();
        assert!(alert_kinds.contains(&AlertKind::GovQueue));
        assert!(alert_kinds.contains(&AlertKind::GovExecute));
        assert!(r1
            .findings
            .iter()
            .filter(|a| a.kind == AlertKind::GovQueue || a.kind == AlertKind::GovExecute)
            .all(|a| a.severity == AlertSeverity::Critical));
        let queue = r1.findings.iter().find(|a| a.kind == AlertKind::GovQueue).unwrap();
        let qd = queue.details.as_ref().unwrap();
        assert_eq!(qd["delaySec"], serde_json::json!(86_400));
        assert_eq!(qd["eta"], serde_json::json!(1_700_086_400u64));
        assert!(queue.message.contains("24-48h"));
        let saved = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        let cursor = saved.gov_cursor.unwrap();
        assert_eq!(cursor.last_lt, 101);
        assert_eq!(cursor.last_hash, "hash-101");
        // Next tick resumes from persisted cursor and detects a new instant pause.
        *transport.gov_txs.lock().unwrap() = vec![TonTransaction {
            account: guardian,
            lt: 102,
            hash: "hash-102".to_string(),
            now: 1_700_000_200,
            in_msg: Some(TonMessage {
                source: Some(addr(0x99)),
                destination: Some(guardian),
                body_boc: {
                    let mut b = CellBuilder::new();
                    b.store_uint_u64(aegis_core::OP_GOV_INSTANT_PAUSE as u64, 32).unwrap();
                    b.store_uint_u64(9, 64).unwrap();
                    b.store_address(&pool).unwrap();
                    b.store_uint_u64(2, 8).unwrap();
                    b.store_ref(CellBuilder::new().build().unwrap()).unwrap();
                    b.build().unwrap().to_boc()
                },
                created_lt: 1,
            }),
            out_msgs: Vec::new(),
            success: true,
            aborted: false,
        }];
        let r2 = daemon.run_tick(Some(1_700_000_210)).await.unwrap();
        assert!(r2.findings.iter().any(|a| a.kind == AlertKind::GovInstantPause));
        let calls = transport.gov_calls.lock().unwrap();
        assert!(calls.iter().any(|(lt, hash)| *lt == Some(101) && hash.as_deref() == Some("hash-101")));
    }

    #[tokio::test]
    async fn registry_auto_discovery_monitors_active_and_sunset_until_debt_zero() {
        use aegis_core::ton::registry::ProtocolRegistryClient;
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let registry = addr(0x99);
        cfg.protocol_registry_address = Some(registry);
        let active0 = addr(0x11);
        let sunset0 = addr(0x12);
        let active1 = addr(0x21);
        let active2 = addr(0x31);
        let pool = |market_id| {
            PoolMock {
                market_id,
                ..PoolMock::default()
            }
        };
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(active0, pool(0));
        transport.set_pool(sunset0, PoolMock { market_id: 0, b_total: 10, ..PoolMock::default() });
        transport.set_pool(active1, pool(1));
        transport.set_pool(active2, pool(2));
        let info = vec![
            StackValue::int(2),
            StackValue::int(1),
            StackValue::Slice(addr_boc(&addr(0xa1))),
            StackValue::Slice(addr_boc(&addr(0xa2))),
            StackValue::Slice(addr_boc(&addr(0xa3))),
            StackValue::int(6),
        ];
        *transport.registry_info.lock().unwrap() = Some(info.clone());
        let info_decoded = aegis_core::ton::registry::decode_registry_info(&info).unwrap();
        let guardian = info_decoded.guardian_addr;
        let _ = guardian;
        let latest_stack = |active_v: u16, active_pool: &TonAddress, sunset_v: u16, sunset_pool: Option<&TonAddress>, deadline: u32| {
            vec![
                StackValue::bool(true),
                StackValue::int(active_v as u128),
                StackValue::Slice(addr_boc(active_pool)),
                StackValue::int(sunset_v as u128),
                match sunset_pool {
                    Some(p) => StackValue::Slice(addr_boc(p)),
                    None => StackValue::Null,
                },
                StackValue::int(deadline as u128),
            ]
        };
        transport.latest.lock().unwrap().insert(
            0,
            latest_stack(2, &active0, 1, Some(&sunset0), 1_800_000_000),
        );
        transport.latest.lock().unwrap().insert(
            1,
            latest_stack(2, &active1, 0, None, 0),
        );
        transport.latest.lock().unwrap().insert(
            2,
            latest_stack(2, &active2, 0, None, 0),
        );
        let version_stack = |pool: &TonAddress, status: u8, successor: Option<&TonAddress>, code: u64| {
            vec![
                StackValue::bool(true),
                StackValue::Slice(addr_boc(pool)),
                StackValue::int(status as u128),
                match successor {
                    Some(s) => StackValue::Slice(addr_boc(s)),
                    None => StackValue::Slice(
                        CellBuilder::new()
                            .store_uint_u64(0, 2)
                            .unwrap()
                            .build()
                            .unwrap()
                            .to_boc(),
                    ),
                },
                StackValue::int(code as u128),
                StackValue::int(1_700_000_000),
                StackValue::int(1_800_000_000),
            ]
        };
        transport
            .versions
            .lock()
            .unwrap()
            .insert((0, 2), version_stack(&active0, 0, None, 0xaa));
        transport
            .versions
            .lock()
            .unwrap()
            .insert((0, 1), version_stack(&sunset0, 1, Some(&active0), 0xbb));
        transport
            .versions
            .lock()
            .unwrap()
            .insert((1, 2), version_stack(&active1, 0, None, 0xcc));
        transport
            .versions
            .lock()
            .unwrap()
            .insert((2, 2), version_stack(&active2, 0, None, 0xdd));
        let _ = ProtocolRegistryClient::new(transport.clone(), registry).unwrap();
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport.clone(),
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            None,
        )
        .unwrap();
        let r1 = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        let monitored: Vec<TonAddress> = r1.monitored_pools.iter().map(|(_, p)| *p).collect();
        assert!(monitored.contains(&active0));
        assert!(monitored.contains(&sunset0));
        assert!(monitored.contains(&active1));
        assert!(monitored.contains(&active2));
        // Once sunset B_total == 0 it is retired and no longer monitored.
        transport.set_pool(sunset0, PoolMock { market_id: 0, b_total: 0, ..PoolMock::default() });
        let r2 = daemon.run_tick(Some(1_700_000_020)).await.unwrap();
        let monitored2: Vec<TonAddress> = r2.monitored_pools.iter().map(|(_, p)| *p).collect();
        assert!(!monitored2.contains(&sunset0));
        assert!(monitored2.contains(&active0));
    }

    #[tokio::test]
    async fn registry_optional_market_rpc_error_is_degraded_and_canonical_pools_still_monitored() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let registry = addr(0x99);
        cfg.protocol_registry_address = Some(registry);
        let active0 = addr(0x11);
        let active1 = addr(0x21);
        let active2 = addr(0x31);
        // Explicit optional market 3 in static config -> polled as optional.
        cfg.pool_addresses[3] = Some(addr(0x43));
        let pool = |market_id| {
            PoolMock {
                market_id,
                ..PoolMock::default()
            }
        };
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(active0, pool(0));
        transport.set_pool(active1, pool(1));
        transport.set_pool(active2, pool(2));
        let info = vec![
            StackValue::int(2),
            StackValue::int(1),
            StackValue::Slice(addr_boc(&addr(0xa1))),
            StackValue::Slice(addr_boc(&addr(0xa2))),
            StackValue::Slice(addr_boc(&addr(0xa3))),
            StackValue::int(6),
        ];
        *transport.registry_info.lock().unwrap() = Some(info);
        let latest_stack = |active_pool: &TonAddress| {
            vec![
                StackValue::bool(true),
                StackValue::int(2),
                StackValue::Slice(addr_boc(active_pool)),
                StackValue::int(0),
                StackValue::Null,
                StackValue::int(0),
            ]
        };
        transport.latest.lock().unwrap().insert(0, latest_stack(&active0));
        transport.latest.lock().unwrap().insert(1, latest_stack(&active1));
        transport.latest.lock().unwrap().insert(2, latest_stack(&active2));
        transport.latest_errors.lock().unwrap().insert(3);
        let version_stack = |active_pool: &TonAddress, code: u64| {
            vec![
                StackValue::bool(true),
                StackValue::Slice(addr_boc(active_pool)),
                StackValue::int(0),
                StackValue::Slice(
                    CellBuilder::new()
                        .store_uint_u64(0, 2)
                        .unwrap()
                        .build()
                        .unwrap()
                        .to_boc(),
                ),
                StackValue::int(code as u128),
                StackValue::int(1_700_000_000),
                StackValue::int(1_800_000_000),
            ]
        };
        transport.versions.lock().unwrap().insert((0, 2), version_stack(&active0, 0xaa));
        transport.versions.lock().unwrap().insert((1, 2), version_stack(&active1, 0xcc));
        transport.versions.lock().unwrap().insert((2, 2), version_stack(&active2, 0xdd));
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport.clone(),
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        let monitored: Vec<TonAddress> = report.monitored_pools.iter().map(|(_, p)| *p).collect();
        assert!(monitored.contains(&active0));
        assert!(monitored.contains(&active1));
        assert!(monitored.contains(&active2));
        assert!(!report
            .findings
            .iter()
            .any(|a| a.key == "monitoring-degraded:registry-resolution"));
        let calls = transport.latest_market_calls.lock().unwrap().clone();
        assert!(calls.contains(&3), "optional market 3 must be probed");
        assert!(
            calls.iter().all(|id| *id <= 3),
            "must not poll unconfigured 4..31: {calls:?}"
        );
        assert!(calls.contains(&0) && calls.contains(&1) && calls.contains(&2));
    }

    #[tokio::test]
    async fn market_id_three_static_pool_is_monitored_with_real_market_id() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool3 = addr(0x43);
        cfg.pool_addresses[0] = Some(addr(0x11));
        cfg.pool_addresses[1] = Some(addr(0x21));
        cfg.pool_addresses[2] = Some(addr(0x31));
        cfg.pool_addresses[3] = Some(pool3);
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(addr(0x11), PoolMock::default());
        transport.set_pool(addr(0x21), PoolMock { market_id: 1, ..PoolMock::default() });
        transport.set_pool(addr(0x31), PoolMock { market_id: 2, ..PoolMock::default() });
        transport.set_pool(
            pool3,
            PoolMock {
                market_id: 3,
                s_total: 1_000_000,
                b_total: 2_000_000,
                r_reserve: 0,
                ..PoolMock::default()
            },
        );
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report.monitored_pools.iter().any(|(id, p)| *id == 3 && *p == pool3));
        let finding = report
            .findings
            .iter()
            .find(|a| a.kind == AlertKind::SolvencyBreach && a.market_id == Some(3))
            .expect("market 3 solvency finding");
        assert!(finding.message.contains("Market 3"));
    }

    #[tokio::test]
    async fn symlink_incident_dir_isolated_and_symlink_checkpoint_rejected() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let real_dir = dir.path().join("real-incidents");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = dir.path().join("link-incidents");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        cfg.incident_dir = link_dir;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(
            pool,
            PoolMock {
                market_id: 0,
                s_total: 1_000_000,
                b_total: 2_000_000,
                r_reserve: 0,
                ..PoolMock::default()
            },
        );
        let sender = Arc::new(RecordingSender {
            sent: Mutex::new(Vec::new()),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(sender.clone(), 300).unwrap());
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport.clone(),
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            Some(dispatcher),
        )
        .unwrap();
        // SENT-01: symlink incident dir must not fail the tick or silence
        // alerts; it emits monitoring-degraded:incident-write per target.
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report.incidents.is_empty());
        assert!(report
            .findings
            .iter()
            .any(|a| a.key == "monitoring-degraded:incident-write"
                && a.kind == AlertKind::MonitoringDegraded));
        assert!(sender
            .sent
            .lock()
            .unwrap()
            .iter()
            .any(|a| a.kind == AlertKind::SolvencyBreach));
        assert!(sender
            .sent
            .lock()
            .unwrap()
            .iter()
            .any(|a| a.key == "monitoring-degraded:incident-write"));

        // Symlink checkpoint path rejected on load.
        let real_cp = dir.path().join("real.json");
        fs::write(&real_cp, b"{}").unwrap();
        let link_cp = dir.path().join("link-cp.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_cp, &link_cp).unwrap();
        let mut cfg2 = cfg;
        cfg2.incident_dir = dir.path().join("ok-incidents");
        cfg2.checkpoint_path = link_cp;
        let mut daemon2 = SentinelDaemon::new(
            cfg2,
            transport,
            Arc::new(StaticPriceProvider::new(Vec::new())),
            None,
        )
        .unwrap();
        let err = daemon2.run_tick(Some(1_700_000_010)).await.unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[tokio::test]
    async fn m3_monitoring_failures_emit_degraded_alerts_and_zero_ton_price_is_not_skipped() {
        use crate::prices::SentinelPriceProvider;
        struct FailingPrices;
        #[async_trait]
        impl SentinelPriceProvider for FailingPrices {
            async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
                Err(CoreError::RpcTransport("price provider outage".to_string()))
            }
        }
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool = addr(0x11);
        let master = addr(0x77);
        cfg.pool_addresses[0] = Some(pool);
        cfg.wton_master_address = Some(master);
        cfg.lst_anchor_auto = false;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool, PoolMock::default());
        *transport.wton.lock().unwrap() = Some((1_000_000_000, None));
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport.clone(),
            Arc::new(FailingPrices),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report
            .findings
            .iter()
            .any(|a| a.kind == AlertKind::MonitoringDegraded
                && a.key == "monitoring-degraded:price-provider"
                && a.severity == AlertSeverity::Critical));
        assert!(report
            .findings
            .iter()
            .any(|a| a.kind == AlertKind::MonitoringDegraded
                && a.key == "monitoring-degraded:wton-balance"));
        // Degraded monitoring alerts are not pause-worthy incidents.
        assert!(report.incidents.is_empty());

        // Zero TON feed price must emit a critical degraded alert, never skip.
        let dir2 = tempdir().unwrap();
        let mut cfg2 = default_test_config(dir2.path());
        cfg2.pool_addresses[0] = Some(pool);
        let transport2 = Arc::new(SentinelMockTransport::new());
        transport2.set_pool(pool, PoolMock::default());
        let mut daemon2 = SentinelDaemon::new(
            cfg2,
            transport2,
            Arc::new(StaticPriceProvider::new(feeds(0, WAD, WAD, 1_700_000_000))),
            None,
        )
        .unwrap();
        let report2 = daemon2.run_tick(Some(1_700_000_010)).await.unwrap();
        let zero = report2
            .findings
            .iter()
            .find(|a| a.key == "monitoring-degraded:price-feed")
            .expect("zero TON feed degraded alert");
        assert_eq!(zero.kind, AlertKind::MonitoringDegraded);
        assert_eq!(zero.severity, AlertSeverity::Critical);
    }

    #[tokio::test]
    async fn l11_single_pool_rpc_failure_is_isolated_and_governance_still_runs() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let good_pool = addr(0x11);
        let broken_pool = addr(0x12);
        let guardian = addr(0x77);
        let target = addr(0x44);
        cfg.pool_addresses[0] = Some(good_pool);
        cfg.pool_addresses[1] = Some(broken_pool);
        cfg.guardian_timelock_address = Some(guardian);
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(
            good_pool,
            PoolMock {
                market_id: 0,
                s_total: 1_000_000,
                b_total: 2_000_000,
                r_reserve: 0,
                ..PoolMock::default()
            },
        );
        // broken_pool intentionally absent -> getPoolState returns NotFound.
        *transport.gov_txs.lock().unwrap() = vec![queue_tx(guardian, 100, 1_700_000_000, 7, target)];
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report
            .findings
            .iter()
            .any(|a| a.kind == AlertKind::SolvencyBreach && a.market_id == Some(0)));
        let broken_key = format!("monitoring-degraded:pool:{}", broken_pool.to_raw_string());
        assert!(report
            .findings
            .iter()
            .any(|a| a.kind == AlertKind::MonitoringDegraded && a.key == broken_key));
        assert!(report.findings.iter().any(|a| a.kind == AlertKind::GovQueue));
        assert!(report.monitored_pools.iter().any(|(_, p)| *p == good_pool));
    }

    #[tokio::test]
    async fn l12_incident_bundle_never_writes_placeholder_guardian_cli_hint() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        cfg.guardian_timelock_address = None;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(
            pool,
            PoolMock {
                market_id: 0,
                s_total: 1_000_000,
                b_total: 2_000_000,
                r_reserve: 0,
                ..PoolMock::default()
            },
        );
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(!report.incidents.is_empty());
        for inc in &report.incidents {
            let raw = fs::read_to_string(&inc.json_path).unwrap();
            assert!(!raw.contains("<GUARDIAN_TIMELOCK_HASH>"), "{raw}");
            let incident: SentinelIncident = serde_json::from_str(&raw).unwrap();
            assert!(incident.guardian_timelock.is_none());
            assert!(incident.quorum_threshold.is_none());
            assert!(incident.cli_sign_hint.contains("refused"));
        }
    }

    #[tokio::test]
    async fn h1_canonical_registry_not_found_fails_closed() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.protocol_registry_address = Some(addr(0x99));
        let active0 = addr(0x11);
        let active2 = addr(0x31);
        let transport = Arc::new(SentinelMockTransport::new());
        let info = vec![
            StackValue::int(2),
            StackValue::int(1),
            StackValue::Slice(addr_boc(&addr(0xa1))),
            StackValue::Slice(addr_boc(&addr(0xa2))),
            StackValue::Slice(addr_boc(&addr(0xa3))),
            StackValue::int(6),
        ];
        *transport.registry_info.lock().unwrap() = Some(info);
        let latest_stack = |active_pool: &TonAddress| {
            vec![
                StackValue::bool(true),
                StackValue::int(2),
                StackValue::Slice(addr_boc(active_pool)),
                StackValue::int(0),
                StackValue::Null,
                StackValue::int(0),
            ]
        };
        // Canonical market 1 intentionally omitted -> getLatestMarketVersion returns exists=false (NotFound).
        transport.latest.lock().unwrap().insert(0, latest_stack(&active0));
        transport.latest.lock().unwrap().insert(2, latest_stack(&active2));
        let version_stack = |active_pool: &TonAddress, code: u64| {
            vec![
                StackValue::bool(true),
                StackValue::Slice(addr_boc(active_pool)),
                StackValue::int(0),
                StackValue::Slice(
                    CellBuilder::new()
                        .store_uint_u64(0, 2)
                        .unwrap()
                        .build()
                        .unwrap()
                        .to_boc(),
                ),
                StackValue::int(code as u128),
                StackValue::int(1_700_000_000),
                StackValue::int(1_800_000_000),
            ]
        };
        transport.versions.lock().unwrap().insert((0, 2), version_stack(&active0, 0xaa));
        transport.versions.lock().unwrap().insert((2, 2), version_stack(&active2, 0xdd));
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report.monitored_pools.is_empty());
        let degraded = report
            .findings
            .iter()
            .find(|a| a.key == "monitoring-degraded:registry-resolution")
            .expect("canonical registry NotFound must emit critical monitoring-degraded alert");
        assert_eq!(degraded.kind, AlertKind::MonitoringDegraded);
        assert_eq!(degraded.severity, AlertSeverity::Critical);
        assert!(
            degraded.message.contains("market 1 not found"),
            "unexpected message: {}",
            degraded.message
        );
    }

    #[tokio::test]
    async fn f11_persists_s_shares_and_pins_bootstrapped_lst_anchor_once() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        cfg.lst_anchor_auto = true;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool, PoolMock::default());

        struct MutablePrices {
            feeds: Mutex<Vec<FeedSnapshot>>,
        }
        #[async_trait]
        impl SentinelPriceProvider for MutablePrices {
            async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
                Ok(self.feeds.lock().unwrap().clone())
            }
        }

        let pinned = 1_080_000_000_000_000_000u128;
        let prices = Arc::new(MutablePrices {
            feeds: Mutex::new(feeds(WAD, WAD, pinned, 1_700_000_000)),
        });
        let mut daemon =
            SentinelDaemon::new(cfg.clone(), transport.clone(), prices.clone(), None).unwrap();
        let r1 = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert_eq!(r1.findings.len(), 1, "{:?}", r1.findings);
        assert_eq!(r1.findings[0].key, "lst-anchor-bootstrapped");
        assert_eq!(r1.findings[0].severity, AlertSeverity::Info);
        let cp1 = daemon.state().unwrap().clone();
        assert_eq!(cp1.bootstrapped_lst_anchor_wad, pinned);
        let prev = cp1.pool_prev.get(&pool.to_raw_string()).unwrap();
        assert_eq!(prev.s_shares, 1_000_000);
        assert_eq!(prev.s_total, 1_000_000);
        // Persisted checkpoint includes both new fields.
        let saved = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.bootstrapped_lst_anchor_wad, pinned);
        assert_eq!(
            saved
                .pool_prev
                .get(&pool.to_raw_string())
                .unwrap()
                .s_shares,
            1_000_000
        );

        // Slow creeping depeg (-1.5%) does not overwrite the pinned anchor and
        // eventually triggers LstDepeg once cumulative deviation exceeds 200 bps.
        let r1_tick = pinned * 985 / 1000;
        *prices.feeds.lock().unwrap() = feeds(WAD, WAD, r1_tick, 1_700_000_030);
        let r2 = daemon.run_tick(Some(1_700_000_040)).await.unwrap();
        assert!(r2.findings.iter().all(|a| a.kind != AlertKind::LstDepeg));
        let cp2 = daemon.state().unwrap().clone();
        assert_eq!(cp2.bootstrapped_lst_anchor_wad, pinned);

        let r2_tick = r1_tick * 985 / 1000;
        *prices.feeds.lock().unwrap() = feeds(WAD, WAD, r2_tick, 1_700_000_060);
        let r3 = daemon.run_tick(Some(1_700_000_070)).await.unwrap();
        assert!(r3
            .findings
            .iter()
            .any(|a| a.kind == AlertKind::LstDepeg && a.severity == AlertSeverity::Critical));
        assert_eq!(
            daemon.state().unwrap().bootstrapped_lst_anchor_wad,
            pinned
        );
    }

    #[tokio::test]
    async fn r2_m2_l5_auto_anchor_prefers_market2_guard_and_is_not_poisoned_by_feeds() {
        struct MutablePrices {
            feeds: Mutex<Vec<FeedSnapshot>>,
        }
        #[async_trait]
        impl SentinelPriceProvider for MutablePrices {
            async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
                Ok(self.feeds.lock().unwrap().clone())
            }
        }
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool0 = addr(0x11);
        let pool1 = addr(0x12);
        let pool2 = addr(0x13);
        cfg.pool_addresses[0] = Some(pool0);
        cfg.pool_addresses[1] = Some(pool1);
        cfg.pool_addresses[2] = Some(pool2);
        cfg.lst_anchor_auto = true;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool0, PoolMock::default());
        transport.set_pool(
            pool1,
            PoolMock {
                market_id: 1,
                ..PoolMock::default()
            },
        );
        transport.set_pool(
            pool2,
            PoolMock {
                market_id: 2,
                guards: Some(vec![
                    StackValue::int(0),
                    StackValue::int(5_400_000_000_000_000_000), // anchorColPrice (5.40)
                    StackValue::int(5_000_000_000_000_000_000), // anchorLoanPrice (5.00)
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                ]),
                ..PoolMock::default()
            },
        );
        let guard_anchor = 1_080_000_000_000_000_000u128;
        let off_guard_ratio = 1_150_000_000_000_000_000u128;
        let prices = Arc::new(MutablePrices {
            feeds: Mutex::new(feeds(WAD, WAD, off_guard_ratio, 1_700_000_000)),
        });
        let mut daemon =
            SentinelDaemon::new(cfg.clone(), transport.clone(), prices.clone(), None).unwrap();
        // Tick 1: Market 2 guard anchor is 1.08 while feeds print 1.15. The
        // bootstrapped anchor must pin the guard (1.08), NEVER the raw feed.
        let r1 = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(
            r1.findings
                .iter()
                .any(|a| a.kind == AlertKind::LstDepeg),
            "{:?}",
            r1.findings
        );
        assert_eq!(
            daemon.state().unwrap().bootstrapped_lst_anchor_wad,
            guard_anchor
        );
        assert_ne!(
            daemon.state().unwrap().bootstrapped_lst_anchor_wad,
            off_guard_ratio
        );

        // Tick 2: Market 2 pool observation is missing; feeds remain 1.15.
        // The pinned guard anchor 1.08 must still trigger LstDepeg.
        transport.pools.lock().unwrap().remove(&pool2.to_raw_string());
        *prices.feeds.lock().unwrap() = feeds(WAD, WAD, off_guard_ratio, 1_700_000_030);
        let r2 = daemon.run_tick(Some(1_700_000_040)).await.unwrap();
        assert!(
            r2.findings
                .iter()
                .any(|a| a.kind == AlertKind::LstDepeg),
            "{:?}",
            r2.findings
        );
        assert_eq!(
            daemon.state().unwrap().bootstrapped_lst_anchor_wad,
            guard_anchor
        );
    }

    #[tokio::test]
    async fn r2_m2_auto_anchor_does_not_pin_from_partial_or_stale_feeds() {
        // Partial feeds: missing canonical feed 1 -> no pin.
        {
            let dir = tempdir().unwrap();
            let mut cfg = default_test_config(dir.path());
            let pool = addr(0x11);
            cfg.pool_addresses[0] = Some(pool);
            let transport = Arc::new(SentinelMockTransport::new());
            transport.set_pool(pool, PoolMock::default());
            let partial = vec![
                FeedSnapshot {
                    feed_id: 0,
                    price_wad: WAD,
                    sigma0_wad: 0,
                    sample_ts: 1_700_000_000,
                },
                FeedSnapshot {
                    feed_id: 2,
                    price_wad: 1_080_000_000_000_000_000,
                    sigma0_wad: 0,
                    sample_ts: 1_700_000_000,
                },
            ];
            let mut daemon = SentinelDaemon::new(
                cfg,
                transport,
                Arc::new(StaticPriceProvider::new(partial)),
                None,
            )
            .unwrap();
            daemon.run_tick(Some(1_700_000_010)).await.unwrap();
            assert_eq!(daemon.state().unwrap().bootstrapped_lst_anchor_wad, 0);
        }
        // Stale feed 0: all 3 canonical feeds present but feed 0 is older than
        // max_oracle_age_sec -> no pin.
        {
            let dir = tempdir().unwrap();
            let mut cfg = default_test_config(dir.path());
            let pool = addr(0x11);
            cfg.pool_addresses[0] = Some(pool);
            let transport = Arc::new(SentinelMockTransport::new());
            transport.set_pool(pool, PoolMock::default());
            let now = 1_700_000_000u64 + cfg.max_oracle_age_sec + 10;
            let mut stale = feeds(WAD, WAD, 1_080_000_000_000_000_000, 1_700_000_000);
            stale[0].sample_ts = (now - cfg.max_oracle_age_sec - 10) as u32;
            stale[1].sample_ts = (now - 1) as u32;
            stale[2].sample_ts = (now - 1) as u32;
            let mut daemon = SentinelDaemon::new(
                cfg,
                transport,
                Arc::new(StaticPriceProvider::new(stale)),
                None,
            )
            .unwrap();
            daemon.run_tick(Some(now)).await.unwrap();
            assert_eq!(daemon.state().unwrap().bootstrapped_lst_anchor_wad, 0);
        }
        // Stale feed 2: feed 0 and feed 1 fresh, feed 2 older than max age -> no pin.
        {
            let dir = tempdir().unwrap();
            let mut cfg = default_test_config(dir.path());
            let pool = addr(0x11);
            cfg.pool_addresses[0] = Some(pool);
            let transport = Arc::new(SentinelMockTransport::new());
            transport.set_pool(pool, PoolMock::default());
            let now = 1_700_000_000u64 + cfg.max_oracle_age_sec + 10;
            let mut stale = feeds(WAD, WAD, 1_080_000_000_000_000_000, 1_700_000_000);
            stale[0].sample_ts = (now - 1) as u32;
            stale[1].sample_ts = (now - 1) as u32;
            stale[2].sample_ts = (now - cfg.max_oracle_age_sec - 10) as u32;
            let mut daemon = SentinelDaemon::new(
                cfg,
                transport,
                Arc::new(StaticPriceProvider::new(stale)),
                None,
            )
            .unwrap();
            daemon.run_tick(Some(now)).await.unwrap();
            assert_eq!(daemon.state().unwrap().bootstrapped_lst_anchor_wad, 0);
        }
    }

    #[tokio::test]
    async fn r2_l5_provider_failure_tick_preserves_pinned_auto_anchor() {
        enum ProviderState {
            Ready(Vec<FeedSnapshot>),
            Failed,
        }
        struct SwitchablePrices {
            state: Mutex<ProviderState>,
        }
        #[async_trait]
        impl SentinelPriceProvider for SwitchablePrices {
            async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
                match &*self.state.lock().unwrap() {
                    ProviderState::Ready(feeds) => Ok(feeds.clone()),
                    ProviderState::Failed => Err(CoreError::RpcTransport(
                        "price provider outage".to_string(),
                    )),
                }
            }
        }
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool, PoolMock::default());
        let pinned = 1_080_000_000_000_000_000u128;
        let provider = Arc::new(SwitchablePrices {
            state: Mutex::new(ProviderState::Ready(feeds(
                WAD,
                WAD,
                pinned,
                1_700_000_000,
            ))),
        });
        let mut daemon =
            SentinelDaemon::new(cfg, transport, provider.clone(), None).unwrap();
        daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert_eq!(daemon.state().unwrap().bootstrapped_lst_anchor_wad, pinned);
        *provider.state.lock().unwrap() = ProviderState::Failed;
        let report = daemon.run_tick(Some(1_700_000_020)).await.unwrap();
        assert!(report.findings.iter().any(|a| a.kind == AlertKind::MonitoringDegraded
            && a.key == "monitoring-degraded:price-provider"));
        assert_eq!(daemon.state().unwrap().bootstrapped_lst_anchor_wad, pinned);
    }

    #[tokio::test]
    async fn f13_creeping_depeg_with_sliding_market2_security_guards_triggers_lst_depeg() {
        struct MutablePrices {
            feeds: Mutex<Vec<FeedSnapshot>>,
        }
        #[async_trait]
        impl SentinelPriceProvider for MutablePrices {
            async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
                Ok(self.feeds.lock().unwrap().clone())
            }
        }
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool0 = addr(0x11);
        let pool1 = addr(0x12);
        let pool2 = addr(0x13);
        cfg.pool_addresses[0] = Some(pool0);
        cfg.pool_addresses[1] = Some(pool1);
        cfg.pool_addresses[2] = Some(pool2);
        cfg.lst_anchor_auto = true;
        let make_m2 = |anchor_ratio_wad: u128| PoolMock {
            market_id: 2,
            guards: Some(vec![
                StackValue::int(0),
                StackValue::int(anchor_ratio_wad * 5),
                StackValue::int(WAD * 5),
                StackValue::int(0),
                StackValue::int(0),
                StackValue::int(0),
            ]),
            ..PoolMock::default()
        };
        let r0 = 1_080_000_000_000_000_000u128; // 1.0800
        let r1 = r0 * 985 / 1000; // 1.0638 (-1.5%)
        let r2 = r1 * 985 / 1000; // 1.047843 (-1.5% again, ~298 bps below 1.08)
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool0, PoolMock::default());
        transport.set_pool(
            pool1,
            PoolMock {
                market_id: 1,
                ..PoolMock::default()
            },
        );
        transport.set_pool(pool2, make_m2(r0));
        let prices = Arc::new(MutablePrices {
            feeds: Mutex::new(feeds(WAD, WAD, r0, 1_700_000_000)),
        });
        let mut daemon =
            SentinelDaemon::new(cfg, transport.clone(), prices.clone(), None).unwrap();

        // Tick 1: healthy 1.08 -> pinned at 1.08, no depeg alert.
        let rep1 = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(
            rep1.findings.iter().all(|a| a.kind != AlertKind::LstDepeg),
            "{:?}",
            rep1.findings
        );
        assert_eq!(daemon.state().unwrap().bootstrapped_lst_anchor_wad, r0);

        // Tick 2: feeds and on-chain guard anchor both slide -1.5% to 1.0638.
        transport.set_pool(pool2, make_m2(r1));
        *prices.feeds.lock().unwrap() = feeds(WAD, WAD, r1, 1_700_000_030);
        let rep2 = daemon.run_tick(Some(1_700_000_040)).await.unwrap();
        assert!(
            rep2.findings.iter().all(|a| a.kind != AlertKind::LstDepeg),
            "{:?}",
            rep2.findings
        );
        assert_eq!(daemon.state().unwrap().bootstrapped_lst_anchor_wad, r0);

        // Tick 3: feeds and on-chain guard anchor both slide -1.5% again to ~1.0478.
        // Pinned anchor (1.08) must override sliding guard and fire Critical LstDepeg.
        transport.set_pool(pool2, make_m2(r2));
        *prices.feeds.lock().unwrap() = feeds(WAD, WAD, r2, 1_700_000_060);
        let rep3 = daemon.run_tick(Some(1_700_000_070)).await.unwrap();
        assert!(
            rep3.findings
                .iter()
                .any(|a| a.kind == AlertKind::LstDepeg && a.severity == AlertSeverity::Critical),
            "{:?}",
            rep3.findings
        );
        assert_eq!(daemon.state().unwrap().bootstrapped_lst_anchor_wad, r0);
    }

    #[test]
    fn build_transport_from_config_handles_adnl_tandem_and_http_modes() {
        let dir = tempdir().unwrap();
        let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);

        // ADNL-only succeeds without RPC_ENDPOINT and initializes a lite pool.
        let mut adnl_cfg = default_test_config(dir.path());
        adnl_cfg.ton_rpc_source = TonRpcSource::Adnl;
        adnl_cfg.rpc_endpoint = None;
        let built_adnl = build_transport_from_config(&adnl_cfg, http.clone()).unwrap();
        let adnl_pool = built_adnl.lite_pool.expect("ADNL mode creates lite pool");
        adnl_pool.close_all();

        // Non-ADNL modes reject missing RPC_ENDPOINT with the existing error message.
        let mut tandem_missing = default_test_config(dir.path());
        tandem_missing.ton_rpc_source = TonRpcSource::AdnlWithHttpFallback;
        tandem_missing.rpc_endpoint = None;
        let err = match build_transport_from_config(&tandem_missing, http.clone()) {
            Ok(_) => panic!("expected error when RPC_ENDPOINT is missing in tandem mode"),
            Err(err) => err,
        };
        assert_eq!(
            err.to_string(),
            CoreError::Config("RPC_ENDPOINT is required to run aegis-sentinel".to_string())
                .to_string()
        );

        let mut http_missing = default_test_config(dir.path());
        http_missing.ton_rpc_source = TonRpcSource::Http;
        http_missing.rpc_endpoint = None;
        let err = match build_transport_from_config(&http_missing, http.clone()) {
            Ok(_) => panic!("expected error when RPC_ENDPOINT is missing in http mode"),
            Err(err) => err,
        };
        assert_eq!(
            err.to_string(),
            CoreError::Config("RPC_ENDPOINT is required to run aegis-sentinel".to_string())
                .to_string()
        );

        // Tandem mode succeeds with RPC_ENDPOINT and optional fallback endpoints.
        let mut tandem_cfg = default_test_config(dir.path());
        tandem_cfg.ton_rpc_source = TonRpcSource::AdnlWithHttpFallback;
        tandem_cfg.rpc_fallback_endpoints =
            vec!["https://fallback.example.com/api/v2/jsonRPC".to_string()];
        let built_tandem = build_transport_from_config(&tandem_cfg, http.clone()).unwrap();
        let tandem_pool = built_tandem
            .lite_pool
            .expect("tandem mode creates lite pool");
        tandem_pool.close_all();

        // HTTP-only mode succeeds with RPC_ENDPOINT and does not create a lite pool.
        let mut http_cfg = default_test_config(dir.path());
        http_cfg.ton_rpc_source = TonRpcSource::Http;
        let built_http = build_transport_from_config(&http_cfg, http).unwrap();
        assert!(built_http.lite_pool.is_none());
    }

    #[tokio::test]
    async fn w1a_f15_severity_escalation_bypasses_alert_cooldown_on_same_key() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let transport = Arc::new(SentinelMockTransport::new());
        let now1 = 1_700_000_000u64;
        transport.set_pool(
            pool,
            PoolMock {
                epoch_ts: (now1 - 150) as u32, // >120s => Warning
                ..PoolMock::default()
            },
        );
        let sender = Arc::new(RecordingSender {
            sent: Mutex::new(Vec::new()),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(sender.clone(), 300).unwrap());
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport.clone(),
            Arc::new(StaticPriceProvider::new(feeds(
                WAD,
                WAD,
                WAD,
                (now1 - 1) as u32,
            ))),
            Some(dispatcher),
        )
        .unwrap();
        let r1 = daemon.run_tick(Some(now1)).await.unwrap();
        assert_eq!(r1.alerts_sent, 1, "{:?}", r1.findings);
        assert_eq!(sender.sent.lock().unwrap().len(), 1);
        assert_eq!(sender.sent.lock().unwrap()[0].severity, AlertSeverity::Warning);
        let stale_key = format!("oracle-stale:{}", pool.to_raw_string());
        assert_eq!(sender.sent.lock().unwrap()[0].key, stale_key);

        // Within the 300s cooldown, severity escalates Warning -> Critical for
        // the same key/age (>2x max age): must bypass cooldown and send.
        let now2 = now1 + 100;
        let r2 = daemon.run_tick(Some(now2)).await.unwrap();
        assert_eq!(r2.alerts_sent, 1, "{:?}", r2.findings);
        assert_eq!(sender.sent.lock().unwrap().len(), 2);
        assert_eq!(
            sender.sent.lock().unwrap()[1].severity,
            AlertSeverity::Critical
        );
        assert_eq!(sender.sent.lock().unwrap()[1].key, stale_key);

        // Once already Critical, the same severity within cooldown is suppressed.
        let r3 = daemon.run_tick(Some(now2 + 10)).await.unwrap();
        assert_eq!(r3.alerts_sent, 0);
        assert_eq!(r3.alerts_suppressed, 1);
        assert_eq!(sender.sent.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn w3a_d1_daemon_replaces_fallback_marker_with_real_epoch_and_detects_real_jump() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let transport = Arc::new(SentinelMockTransport::new());
        let mut pm = PoolMock {
            epoch_id: 0,
            epoch_ts: 1_700_000_000,
            ..PoolMock::default()
        };
        transport.set_pool(pool, pm.clone());
        let prices = Arc::new(MutablePriceFeed {
            feeds: Mutex::new(feeds(WAD, WAD, WAD, 1_700_000_000)),
        });
        let mut daemon =
            SentinelDaemon::new(cfg.clone(), transport.clone(), prices.clone(), None).unwrap();
        let r1 = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(r1
            .findings
            .iter()
            .all(|a| a.kind != AlertKind::PriceJump));
        let saved1 = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved1.feed_prev[&0].epoch_id, 1_700_000_000);
        assert!(!saved1.feed_prev[&0].epoch_is_real);
        assert!(!saved1.feed_prev[&0].is_real_epoch_marker());

        // Real epoch 100 arrives: baseline must switch to 100 and a large
        // transition price move must not emit a false PriceJump.
        pm.epoch_id = 100;
        pm.epoch_ts = 1_700_000_030;
        transport.set_pool(pool, pm.clone());
        *prices.feeds.lock().unwrap() = feeds(2 * WAD, WAD, WAD, 1_700_000_030);
        let r2 = daemon.run_tick(Some(1_700_000_040)).await.unwrap();
        assert!(
            r2.findings
                .iter()
                .all(|a| a.kind != AlertKind::PriceJump),
            "{:?}",
            r2.findings
        );
        let saved2 = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved2.feed_prev[&0].epoch_id, 100);
        assert!(saved2.feed_prev[&0].epoch_is_real);
        assert_eq!(saved2.feed_prev[&0].price_wad, 2 * WAD);

        // Same real epoch 100 with a huge price move neither overwrites the
        // baseline nor emits a PriceJump.
        *prices.feeds.lock().unwrap() = feeds(4 * WAD, WAD, WAD, 1_700_000_050);
        let r3 = daemon.run_tick(Some(1_700_000_060)).await.unwrap();
        assert!(r3
            .findings
            .iter()
            .all(|a| a.kind != AlertKind::PriceJump));
        let saved3 = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved3.feed_prev[&0].epoch_id, 100);
        assert_eq!(saved3.feed_prev[&0].price_wad, 2 * WAD);

        // Real epoch 101 advances: genuine 20% jump vs preserved 2 WAD baseline.
        pm.epoch_id = 101;
        pm.epoch_ts = 1_700_000_080;
        transport.set_pool(pool, pm);
        *prices.feeds.lock().unwrap() =
            feeds(2_400_000_000_000_000_000, WAD, WAD, 1_700_000_090);
        let r4 = daemon.run_tick(Some(1_700_000_100)).await.unwrap();
        assert!(
            r4.findings.iter().any(|a| a.kind == AlertKind::PriceJump),
            "{:?}",
            r4.findings
        );
        let saved4 = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved4.feed_prev[&0].epoch_id, 101);
        assert_eq!(
            saved4.feed_prev[&0].price_wad,
            2_400_000_000_000_000_000
        );
    }

    #[tokio::test]
    async fn w3a_d2_daemon_stale_and_future_skewed_feeds_do_not_mutate_feed_prev() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let transport = Arc::new(SentinelMockTransport::new());
        let mut pm = PoolMock {
            epoch_id: 100,
            epoch_ts: 1_700_000_000,
            ..PoolMock::default()
        };
        transport.set_pool(pool, pm.clone());
        let prices = Arc::new(MutablePriceFeed {
            feeds: Mutex::new(feeds(
                2 * WAD,
                WAD,
                2 * WAD,
                1_700_000_000,
            )),
        });
        let mut daemon =
            SentinelDaemon::new(cfg.clone(), transport.clone(), prices.clone(), None).unwrap();
        let r1 = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(r1.findings.is_empty(), "{:?}", r1.findings);
        let saved1 = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved1.feed_prev[&0].epoch_id, 100);
        assert_eq!(saved1.feed_prev[&0].price_wad, 2 * WAD);

        pm.epoch_id = 101;
        pm.epoch_ts = 1_700_000_030;
        transport.set_pool(pool, pm);
        let now2 = 1_700_000_040u64;
        *prices.feeds.lock().unwrap() = vec![
            FeedSnapshot {
                feed_id: 0,
                price_wad: 9 * WAD,
                sigma0_wad: 0,
                sample_ts: (now2 - cfg.max_oracle_age_sec - 1) as u32,
            },
            FeedSnapshot {
                feed_id: 1,
                price_wad: 9 * WAD,
                sigma0_wad: 0,
                sample_ts: (now2 + 120) as u32,
            },
            FeedSnapshot {
                feed_id: 2,
                price_wad: 2 * WAD,
                sigma0_wad: 0,
                sample_ts: (now2 - 1) as u32,
            },
        ];
        let r2 = daemon.run_tick(Some(now2)).await.unwrap();
        assert!(r2.findings.iter().any(|a| {
            a.kind == AlertKind::MonitoringDegraded
                && a.key == "monitoring-degraded:price-feed-stale:0"
        }));
        assert!(r2.findings.iter().any(|a| {
            a.kind == AlertKind::MonitoringDegraded
                && a.key == "monitoring-degraded:price-feed-stale:1"
        }));
        assert!(r2
            .findings
            .iter()
            .all(|a| a.kind != AlertKind::PriceJump));
        let saved2 = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(
            saved2.feed_prev[&0], saved1.feed_prev[&0],
            "stale feed must not mutate feed_prev"
        );
        assert_eq!(
            saved2.feed_prev[&1], saved1.feed_prev[&1],
            "future-skewed feed must not mutate feed_prev"
        );
        assert_eq!(saved2.feed_prev[&2].epoch_id, 101);
        assert_eq!(saved2.feed_prev[&2].sample_ts, (now2 - 1) as u32);
    }

    #[tokio::test]
    async fn w3a_d3_failed_escalation_preserves_original_cooldown_and_suppresses_retry() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let transport = Arc::new(SentinelMockTransport::new());
        let now1 = 1_700_000_000u64;
        transport.set_pool(
            pool,
            PoolMock {
                epoch_ts: (now1 - 150) as u32, // >120s => Warning
                ..PoolMock::default()
            },
        );
        let sender = Arc::new(FlakySender {
            sent: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(sender.clone(), 300).unwrap());
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport.clone(),
            Arc::new(StaticPriceProvider::new(feeds(
                WAD,
                WAD,
                WAD,
                (now1 - 1) as u32,
            ))),
            Some(dispatcher),
        )
        .unwrap();
        let r1 = daemon.run_tick(Some(now1)).await.unwrap();
        assert_eq!(r1.alerts_sent, 1, "{:?}", r1.findings);
        let stale_key = format!("oracle-stale:{}", pool.to_raw_string());
        assert_eq!(sender.sent.lock().unwrap()[0].key, stale_key);
        assert_eq!(
            sender.sent.lock().unwrap()[0].severity,
            AlertSeverity::Warning
        );

        // Within cooldown, Warning escalates to Critical but the sender fails.
        *sender.fail.lock().unwrap() = true;
        let now2 = now1 + 100;
        let r2 = daemon.run_tick(Some(now2)).await.unwrap();
        assert_eq!(r2.alerts_sent, 0, "{:?}", r2.findings);
        assert_eq!(r2.alerts_failed, 1, "{:?}", r2.findings);
        assert_eq!(sender.sent.lock().unwrap().len(), 1);
        let saved = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(
            saved.alert_cooldowns.get(&stale_key),
            Some(&now1),
            "failed escalation must restore the original cooldown timestamp"
        );

        // Return to the previously-sent Warning severity within the original
        // cooldown: it must be suppressed rather than firing immediately.
        let now3 = now2 + 10;
        transport.set_pool(
            pool,
            PoolMock {
                epoch_ts: (now3 - 150) as u32,
                ..PoolMock::default()
            },
        );
        let r3 = daemon.run_tick(Some(now3)).await.unwrap();
        assert_eq!(r3.alerts_sent, 0, "{:?}", r3.findings);
        assert_eq!(r3.alerts_suppressed, 1, "{:?}", r3.findings);
        assert_eq!(r3.alerts_failed, 0);
        assert_eq!(sender.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn sa7_canonical_market2_address_used_not_self_reported_market_id() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool0 = addr(0x11);
        let pool2 = addr(0x31);
        cfg.pool_addresses[0] = Some(pool0);
        cfg.pool_addresses[2] = Some(pool2);
        cfg.lst_anchor_auto = true;
        let transport = Arc::new(SentinelMockTransport::new());
        // Forged market-0 pool self-reports market_id=2 with a bogus 1.45 guard
        // anchor; canonical market-2 pool misreports market_id=0 but holds the
        // real 1.08 guard anchor. Only canonical address mapping may win.
        transport.set_pool(
            pool0,
            PoolMock {
                market_id: 2,
                guards: Some(vec![
                    StackValue::int(0),
                    StackValue::int(7_250_000_000_000_000_000), // 1.45
                    StackValue::int(5_000_000_000_000_000_000),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                ]),
                ..PoolMock::default()
            },
        );
        transport.set_pool(
            pool2,
            PoolMock {
                market_id: 0,
                guards: Some(vec![
                    StackValue::int(0),
                    StackValue::int(5_400_000_000_000_000_000), // 1.08
                    StackValue::int(5_000_000_000_000_000_000),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                ]),
                ..PoolMock::default()
            },
        );
        let feeds = feeds(WAD, WAD, 1_150_000_000_000_000_000, 1_700_000_000);
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(feeds)),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert_eq!(
            daemon.state().unwrap().bootstrapped_lst_anchor_wad,
            1_080_000_000_000_000_000
        );
        assert!(report
            .findings
            .iter()
            .any(|a| a.kind == AlertKind::LstDepeg));
    }

    #[tokio::test]
    async fn sa7_out_of_range_persisted_anchor_is_cleared_and_repinned() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        cfg.lst_anchor_auto = true;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool, PoolMock::default());
        let seeded = SentinelCheckpointV1 {
            bootstrapped_lst_anchor_wad: 2_000_000_000_000_000_000,
            ..Default::default()
        };
        CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .save(&seeded)
            .unwrap();
        let pinned = 1_080_000_000_000_000_000u128;
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(feeds(
                WAD,
                WAD,
                pinned,
                1_700_000_000,
            ))),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report.findings.iter().all(|a| a.kind != AlertKind::LstDepeg));
        assert_eq!(
            daemon.state().unwrap().bootstrapped_lst_anchor_wad,
            pinned
        );
    }

    #[tokio::test]
    async fn sent01_unwritable_incident_dir_still_dispatches_alerts() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let not_a_dir = dir.path().join("incident-dir-is-a-file");
        fs::write(&not_a_dir, b"blocks directory creation").unwrap();
        cfg.incident_dir = not_a_dir;
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(
            pool,
            PoolMock {
                market_id: 0,
                s_total: 1_000_000,
                b_total: 2_000_000,
                r_reserve: 0,
                ..PoolMock::default()
            },
        );
        let sender = Arc::new(RecordingSender {
            sent: Mutex::new(Vec::new()),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(sender.clone(), 300).unwrap());
        let mut daemon = SentinelDaemon::new(
            cfg.clone(),
            transport,
            Arc::new(StaticPriceProvider::new(feeds(WAD, WAD, WAD, 1_700_000_000))),
            Some(dispatcher),
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report.incidents.is_empty());
        assert!(report
            .findings
            .iter()
            .any(|a| a.key == "monitoring-degraded:incident-write"
                && a.kind == AlertKind::MonitoringDegraded));
        let sent = sender.sent.lock().unwrap();
        assert!(sent.iter().any(|a| a.kind == AlertKind::SolvencyBreach));
        assert!(sent.iter().any(|a| a.kind == AlertKind::UtilizationBreach));
        assert!(sent
            .iter()
            .any(|a| a.key == "monitoring-degraded:incident-write"));
        // Tick still checkpointed despite incident write failures.
        let saved = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.tick_count, 1);
    }

    #[tokio::test]
    async fn sent02_bootstrap_notice_once_and_rejects_out_of_bounds_ratio() {
        // Accepted healthy ratio emits one Info notice, then stays quiet.
        {
            let dir = tempdir().unwrap();
            let mut cfg = default_test_config(dir.path());
            let pool = addr(0x11);
            cfg.pool_addresses[0] = Some(pool);
            cfg.lst_anchor_auto = true;
            let transport = Arc::new(SentinelMockTransport::new());
            transport.set_pool(pool, PoolMock::default());
            let prices = Arc::new(MutablePriceFeed {
                feeds: Mutex::new(feeds(
                    WAD,
                    WAD,
                    1_080_000_000_000_000_000,
                    1_700_000_000,
                )),
            });
            let mut daemon =
                SentinelDaemon::new(cfg, transport, prices.clone(), None).unwrap();
            let r1 = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
            let notice = r1
                .findings
                .iter()
                .find(|a| a.key == "lst-anchor-bootstrapped")
                .expect("bootstrap notice");
            assert_eq!(notice.severity, AlertSeverity::Info);
            let details = notice.details.as_ref().unwrap();
            assert_eq!(
                details["ratioWad"],
                serde_json::json!("1080000000000000000")
            );
            *prices.feeds.lock().unwrap() = feeds(
                WAD,
                WAD,
                1_080_000_000_000_000_000,
                1_700_000_030,
            );
            let r2 = daemon.run_tick(Some(1_700_000_040)).await.unwrap();
            assert!(r2
                .findings
                .iter()
                .all(|a| a.key != "lst-anchor-bootstrapped"));
            assert_eq!(
                daemon.state().unwrap().bootstrapped_lst_anchor_wad,
                1_080_000_000_000_000_000
            );
        }
        // Out-of-bounds first-boot ratio (0.80 = already depegged) is rejected.
        {
            let dir = tempdir().unwrap();
            let mut cfg = default_test_config(dir.path());
            let pool = addr(0x11);
            cfg.pool_addresses[0] = Some(pool);
            cfg.lst_anchor_auto = true;
            let transport = Arc::new(SentinelMockTransport::new());
            transport.set_pool(pool, PoolMock::default());
            let mut daemon = SentinelDaemon::new(
                cfg,
                transport,
                Arc::new(StaticPriceProvider::new(feeds(
                    WAD,
                    WAD,
                    800_000_000_000_000_000,
                    1_700_000_000,
                ))),
                None,
            )
            .unwrap();
            let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
            let rejected = report
                .findings
                .iter()
                .find(|a| a.key == "lst-anchor-bootstrap-rejected")
                .expect("bootstrap rejection warning");
            assert_eq!(rejected.severity, AlertSeverity::Warning);
            assert!(report
                .findings
                .iter()
                .all(|a| a.key != "lst-anchor-bootstrapped"));
            assert_eq!(daemon.state().unwrap().bootstrapped_lst_anchor_wad, 0);
        }
    }

    #[tokio::test]
    async fn sent03_04_allow_stale_oracle_downgrades_without_incident() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        cfg.allow_stale_oracle = true;
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(
            pool,
            PoolMock {
                epoch_id: 100,
                epoch_ts: 1_700_000_000,
                ..PoolMock::default()
            },
        );
        let now = 1_700_000_000u64 + 86_400;
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(feeds(
                WAD,
                WAD,
                WAD,
                (now - 1) as u32,
            ))),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(now)).await.unwrap();
        let stale = report
            .findings
            .iter()
            .find(|a| a.kind == AlertKind::OracleEpochStale)
            .expect("stale oracle finding");
        assert_eq!(stale.severity, AlertSeverity::Warning);
        assert!(report.incidents.is_empty());
    }

    #[tokio::test]
    async fn sent04_daemon_rolls_offchain_baseline_for_stale_epoch() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        cfg.allow_stale_oracle = true;
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let transport = Arc::new(SentinelMockTransport::new());
        let mut pm = PoolMock {
            epoch_id: 100,
            epoch_ts: 1_700_000_000,
            ..PoolMock::default()
        };
        transport.set_pool(pool, pm.clone());
        let now1 = 1_700_000_500u64;
        let prices = Arc::new(MutablePriceFeed {
            feeds: Mutex::new(feeds(WAD, WAD, WAD, (now1 - 1) as u32)),
        });
        let mut daemon =
            SentinelDaemon::new(cfg.clone(), transport.clone(), prices.clone(), None).unwrap();
        let r1 = daemon.run_tick(Some(now1)).await.unwrap();
        assert!(r1
            .findings
            .iter()
            .all(|a| a.kind != AlertKind::PriceJump));
        let cp = CheckpointStore::<SentinelCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert!(!cp.feed_prev[&0].is_real_epoch_marker());

        // Off-chain price jumps 20% while on-chain epoch is still frozen.
        let now2 = now1 + 30;
        *prices.feeds.lock().unwrap() = feeds(
            1_200_000_000_000_000_000,
            WAD,
            WAD,
            (now2 - 1) as u32,
        );
        let r2 = daemon.run_tick(Some(now2)).await.unwrap();
        assert!(r2.findings.iter().any(|a| a.kind == AlertKind::PriceJump));

        // Next tick same price on frozen epoch: rolling baseline rolled, no
        // repeated permanent PriceJump.
        let now3 = now2 + 30;
        *prices.feeds.lock().unwrap() = feeds(
            1_200_000_000_000_000_000,
            WAD,
            WAD,
            (now3 - 1) as u32,
        );
        let r3 = daemon.run_tick(Some(now3)).await.unwrap();
        assert!(r3
            .findings
            .iter()
            .all(|a| a.kind != AlertKind::PriceJump));

        // Real epoch finally advances: no false jump from old epoch baseline.
        let now4 = now3 + 30;
        pm.epoch_id = 101;
        pm.epoch_ts = now4 as u32;
        transport.set_pool(pool, pm);
        *prices.feeds.lock().unwrap() = feeds(
            1_200_000_000_000_000_000,
            WAD,
            WAD,
            (now4 - 1) as u32,
        );
        let r4 = daemon.run_tick(Some(now4)).await.unwrap();
        assert!(r4
            .findings
            .iter()
            .all(|a| a.kind != AlertKind::PriceJump));
    }

    #[tokio::test]
    async fn sent06_log_only_gate_and_empty_env_fail_closed() {
        let empty_err = run_daemon_from_env(&EnvMap::new()).await.unwrap_err();
        assert!(
            empty_err.to_string().to_lowercase().contains("no monitored targets"),
            "{empty_err}"
        );
        let mut env = EnvMap::new();
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert(
            "WTON_MASTER_ADDRESS".to_string(),
            format!("0:{}", "44".repeat(32)),
        );
        let gate_err = run_daemon_from_env(&env).await.unwrap_err();
        assert!(
            gate_err
                .to_string()
                .contains("SENTINEL_ALLOW_LOG_ONLY_ALERTS"),
            "{gate_err}"
        );
    }

    #[tokio::test]
    async fn sent07_price_mode_none_skips_price_monitoring() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        cfg.price_mode = PriceMode::None;
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool, PoolMock::default());
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(Vec::new())),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(report.incidents.is_empty());
    }

    #[tokio::test]
    async fn sent11_zero_tston_feed_emits_degraded_without_pause_incident() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        let pool = addr(0x11);
        cfg.pool_addresses[0] = Some(pool);
        let transport = Arc::new(SentinelMockTransport::new());
        transport.set_pool(pool, PoolMock::default());
        let mut daemon = SentinelDaemon::new(
            cfg,
            transport,
            Arc::new(StaticPriceProvider::new(feeds(
                WAD,
                WAD,
                0,
                1_700_000_000,
            ))),
            None,
        )
        .unwrap();
        let report = daemon.run_tick(Some(1_700_000_010)).await.unwrap();
        assert!(report.findings.iter().any(|a| {
            a.key == "monitoring-degraded:price-feed"
                && a.kind == AlertKind::MonitoringDegraded
        }));
        assert!(report
            .findings
            .iter()
            .all(|a| a.kind != AlertKind::LstDepeg));
        assert!(report.incidents.is_empty());
    }
}
