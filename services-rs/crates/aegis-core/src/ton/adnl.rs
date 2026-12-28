//! ADNL-over-TCP encrypted transport for TON liteservers.
//!
//! Implements the TON Ed25519 handshake (`keys/encryptor.cpp`), continuous
//! AES-256-CTR frame encryption, SHA-256 frame integrity checks and the
//! liteserver query / ping request multiplexing used by a direct LiteClient.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard, OnceLock};
use std::time::{Duration, Instant};

use aes::Aes256;
use cipher::generic_array::GenericArray;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::montgomery::MontgomeryPoint;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio::sync::{oneshot, Mutex as TokioMutex};
use tokio::task::{AbortHandle, JoinHandle};
use zeroize::Zeroizing;

use crate::error::{CoreError, CoreResult};
use crate::ton::tl;

/// Maximum ADNL packet payload length field (including nonce + checksum).
pub const MAX_ADNL_PACKET_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of concurrent in-flight `query_lite` requests.
pub const MAX_INFLIGHT_QUERIES: usize = 64;
/// Default maximum idle time waiting for the next encrypted frame length.
pub const DEFAULT_ADNL_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Default maximum time to receive an entire encrypted frame body once its
/// length prefix has been read.
pub const DEFAULT_ADNL_FRAME_BODY_TIMEOUT: Duration = Duration::from_secs(20);
/// Maximum number of concurrent in-flight `ping` requests.
pub const MAX_INFLIGHT_PINGS: usize = 64;

const ADNL_MIN_PACKET_BYTES: usize = 64;
const HANDSHAKE_BYTES: usize = 256;
const AES_PARAMS_BYTES: usize = 160;

type QueryMap = HashMap<[u8; 32], oneshot::Sender<CoreResult<Vec<u8>>>>;
type PingMap = HashMap<i64, oneshot::Sender<CoreResult<()>>>;

fn closed_error() -> CoreError {
    CoreError::Io("ADNL connection is closed".to_string())
}

fn fill_random(buf: &mut [u8]) -> CoreResult<()> {
    getrandom::getrandom(buf).map_err(|e| CoreError::Crypto(format!("CSPRNG failure: {e}")))
}

/// Compute the 32-byte ADNL key ID (short ID) of an Ed25519 public key.
pub fn server_short_id(server_ed25519_pub: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(tl::TL_PUB_ED25519.to_le_bytes());
    hasher.update(server_ed25519_pub);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Validate a compressed Ed25519 public key and convert it to Montgomery form.
///
/// Rejects non-canonical / off-curve encodings and all small-order points.
pub fn validate_ed25519_pubkey(pub_bytes: &[u8; 32]) -> CoreResult<MontgomeryPoint> {
    let point = CompressedEdwardsY(*pub_bytes)
        .decompress()
        .ok_or_else(|| CoreError::Crypto("invalid Ed25519 public key: not a curve point".into()))?;
    if point.compress().to_bytes() != *pub_bytes {
        return Err(CoreError::Crypto(
            "invalid Ed25519 public key: non-canonical encoding".into(),
        ));
    }
    if point.is_small_order() || !point.is_torsion_free() {
        return Err(CoreError::Crypto(
            "invalid Ed25519 public key: small-order or mixed-torsion point".into(),
        ));
    }
    Ok(point.to_montgomery())
}

fn make_ctr_cipher(key: &[u8; 32], iv: &[u8; 16]) -> Ctr128BE<Aes256> {
    Ctr128BE::<Aes256>::new(GenericArray::from_slice(key), GenericArray::from_slice(iv))
}

struct ClientHandshake {
    bytes: Vec<u8>,
    rx_cipher: Ctr128BE<Aes256>,
    tx_cipher: Ctr128BE<Aes256>,
}

fn build_handshake(
    server_pub: &[u8; 32],
    server_mont: MontgomeryPoint,
) -> CoreResult<ClientHandshake> {
    let mut seed = Zeroizing::new([0u8; 32]);
    fill_random(&mut seed[..])?;
    let mut hash = Sha512::digest(&seed[..]);
    let mut h = Zeroizing::new([0u8; 64]);
    h.copy_from_slice(&hash);
    zeroize::Zeroize::zeroize(&mut hash[..]);
    let mut scalar_raw = Zeroizing::new([0u8; 32]);
    scalar_raw.copy_from_slice(&h[..32]);

    let client_ed_pub = EdwardsPoint::mul_base_clamped(*scalar_raw)
        .compress()
        .to_bytes();
    let shared_secret = Zeroizing::new(server_mont.mul_clamped(*scalar_raw).to_bytes());
    if bool::from(shared_secret[..].ct_eq(&[0u8; 32][..])) {
        return Err(CoreError::Crypto(
            "ADNL ECDH produced a zero shared secret".into(),
        ));
    }

    let mut aes_params = Zeroizing::new([0u8; AES_PARAMS_BYTES]);
    fill_random(&mut aes_params[..])?;

    let digest = Sha256::digest(&aes_params[..]);

    let mut hs_key = Zeroizing::new([0u8; 32]);
    hs_key[..16].copy_from_slice(&shared_secret[..16]);
    hs_key[16..].copy_from_slice(&digest[16..32]);

    let mut hs_iv = Zeroizing::new([0u8; 16]);
    hs_iv[..4].copy_from_slice(&digest[..4]);
    hs_iv[4..].copy_from_slice(&shared_secret[20..32]);

    let mut enc_params = Zeroizing::new([0u8; AES_PARAMS_BYTES]);
    enc_params.copy_from_slice(&aes_params[..]);
    let mut hs_cipher = make_ctr_cipher(&hs_key, &hs_iv);
    hs_cipher.apply_keystream(&mut enc_params[..]);

    let mut rx_key = Zeroizing::new([0u8; 32]);
    rx_key.copy_from_slice(&aes_params[0..32]);
    let mut tx_key = Zeroizing::new([0u8; 32]);
    tx_key.copy_from_slice(&aes_params[32..64]);
    let mut rx_iv = Zeroizing::new([0u8; 16]);
    rx_iv.copy_from_slice(&aes_params[64..80]);
    let mut tx_iv = Zeroizing::new([0u8; 16]);
    tx_iv.copy_from_slice(&aes_params[80..96]);

    let rx_cipher = make_ctr_cipher(&rx_key, &rx_iv);
    let tx_cipher = make_ctr_cipher(&tx_key, &tx_iv);

    let mut bytes = Vec::with_capacity(HANDSHAKE_BYTES);
    bytes.extend_from_slice(&server_short_id(server_pub));
    bytes.extend_from_slice(&client_ed_pub);
    bytes.extend_from_slice(&digest[..]);
    bytes.extend_from_slice(&enc_params[..]);
    if bytes.len() != HANDSHAKE_BYTES {
        return Err(CoreError::Protocol(
            "internal error: ADNL handshake size mismatch".into(),
        ));
    }

    Ok(ClientHandshake {
        bytes,
        rx_cipher,
        tx_cipher,
    })
}

// ---------------------------------------------------------------------------
// Raw TCP stream helpers (no tokio `io-util` feature required)
// ---------------------------------------------------------------------------

async fn read_exact_stream(stream: &TcpStream, buf: &mut [u8]) -> CoreResult<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        stream
            .readable()
            .await
            .map_err(|e| CoreError::Io(format!("ADNL TCP read readiness: {e}")))?;
        match stream.try_read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(CoreError::Io(
                    "ADNL TCP connection closed by peer".to_string(),
                ))
            }
            Ok(n) => offset += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue
            }
            Err(e) => return Err(CoreError::Io(format!("ADNL TCP read failed: {e}"))),
        }
    }
    Ok(())
}

/// Read exactly `len` bytes from `stream` into a fresh `Vec<u8>` in bounded
/// chunks, extending the vector only as bytes actually arrive.
async fn read_exact_incremental(stream: &TcpStream, len: usize) -> CoreResult<Vec<u8>> {
    const CHUNK_BYTES: usize = 16 * 1024;
    const INITIAL_CAP_BYTES: usize = 64 * 1024;
    let mut out = Vec::with_capacity(len.min(INITIAL_CAP_BYTES));
    let mut chunk = [0u8; CHUNK_BYTES];
    while out.len() < len {
        let remaining = len - out.len();
        let want = remaining.min(CHUNK_BYTES);
        read_exact_stream(stream, &mut chunk[..want]).await?;
        out.extend_from_slice(&chunk[..want]);
    }
    Ok(out)
}

async fn write_all_stream(stream: &TcpStream, buf: &[u8]) -> CoreResult<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        stream
            .writable()
            .await
            .map_err(|e| CoreError::Io(format!("ADNL TCP write readiness: {e}")))?;
        match stream.try_write(&buf[offset..]) {
            Ok(0) => {
                return Err(CoreError::Io(
                    "ADNL TCP write returned zero bytes".to_string(),
                ))
            }
            Ok(n) => offset += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue
            }
            Err(e) => return Err(CoreError::Io(format!("ADNL TCP write failed: {e}"))),
        }
    }
    Ok(())
}

fn verify_frame_checksum(body: &[u8]) -> CoreResult<()> {
    if body.len() < ADNL_MIN_PACKET_BYTES {
        return Err(CoreError::Protocol(format!(
            "ADNL frame too short: {} byte(s)",
            body.len()
        )));
    }
    let payload_end = body.len() - 32;
    let digest = Sha256::digest(&body[..payload_end]);
    let received = &body[payload_end..];
    if bool::from((&digest[..]).ct_eq(received)) {
        Ok(())
    } else {
        Err(CoreError::Protocol(
            "ADNL frame SHA-256 checksum mismatch".into(),
        ))
    }
}

async fn read_handshake_confirmation(
    stream: &TcpStream,
    rx_cipher: &mut Ctr128BE<Aes256>,
) -> CoreResult<()> {
    let mut len_raw = [0u8; 4];
    read_exact_stream(stream, &mut len_raw).await?;
    rx_cipher.apply_keystream(&mut len_raw);
    let len = u32::from_le_bytes(len_raw);
    if len != ADNL_MIN_PACKET_BYTES as u32 {
        return Err(CoreError::Protocol(format!(
            "ADNL handshake expected empty frame of {ADNL_MIN_PACKET_BYTES} bytes, got {len}"
        )));
    }
    let mut body = [0u8; ADNL_MIN_PACKET_BYTES];
    read_exact_stream(stream, &mut body).await?;
    rx_cipher.apply_keystream(&mut body);
    verify_frame_checksum(&body)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared connection state and background reader
// ---------------------------------------------------------------------------

struct WriteState {
    tx_cipher: Ctr128BE<Aes256>,
}

struct Inner {
    closed: AtomicBool,
    stream: Arc<TcpStream>,
    write: TokioMutex<WriteState>,
    pending_queries: StdMutex<QueryMap>,
    pending_pings: StdMutex<PingMap>,
    reader_abort: OnceLock<AbortHandle>,
}

fn lock<T>(mutex: &StdMutex<T>) -> StdMutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Inner {
    fn fail_all(&self, err: &CoreError) {
        self.closed.store(true, Ordering::Release);
        let query_senders: Vec<_> = {
            let mut map = lock(&self.pending_queries);
            map.drain().map(|(_, tx)| tx).collect()
        };
        for tx in query_senders {
            let _ = tx.send(Err(err.clone()));
        }
        let ping_senders: Vec<_> = {
            let mut map = lock(&self.pending_pings);
            map.drain().map(|(_, tx)| tx).collect()
        };
        for tx in ping_senders {
            let _ = tx.send(Err(err.clone()));
        }
    }

    fn abort_reader(&self) {
        if let Some(handle) = self.reader_abort.get() {
            handle.abort();
        }
    }

    fn shutdown(&self, err: &CoreError) {
        self.fail_all(err);
        self.abort_reader();
    }
}

fn handle_message(inner: &Inner, payload: &[u8]) -> CoreResult<()> {
    let mut reader = tl::TlReader::new(payload);
    let ctor = reader.read_u32()?;
    match ctor {
        tl::TL_ADNL_MESSAGE_ANSWER => {
            let query_id = reader.read_int256()?;
            let sender = {
                let mut map = lock(&inner.pending_queries);
                map.remove(&query_id)
            };
            match sender {
                Some(tx) => {
                    let answer = reader.read_bytes()?;
                    reader.ensure_consumed()?;
                    let _ = tx.send(Ok(answer));
                }
                None => {
                    // Unsolicited answer: validate framing without copying the
                    // potentially multi-megabyte payload into a Vec.
                    reader.skip_bytes()?;
                    reader.ensure_consumed()?;
                }
            }
            Ok(())
        }
        tl::TL_TCP_PONG => {
            let random_id = reader.read_i64()?;
            reader.ensure_consumed()?;
            let sender = {
                let mut map = lock(&inner.pending_pings);
                map.remove(&random_id)
            };
            if let Some(tx) = sender {
                let _ = tx.send(Ok(()));
            }
            Ok(())
        }
        other => Err(CoreError::Protocol(format!(
            "unexpected ADNL message constructor 0x{other:08x}"
        ))),
    }
}

async fn read_loop(
    inner: &Inner,
    rx_cipher: &mut Ctr128BE<Aes256>,
    idle_read_timeout: Duration,
    frame_body_timeout: Duration,
) -> CoreResult<()> {
    loop {
        let mut len_raw = [0u8; 4];
        tokio::time::timeout(
            idle_read_timeout,
            read_exact_stream(&inner.stream, &mut len_raw),
        )
        .await
        .map_err(|_| {
            CoreError::Timeout(format!(
                "ADNL read idle timeout after {} ms",
                idle_read_timeout.as_millis()
            ))
        })??;
        rx_cipher.apply_keystream(&mut len_raw);
        let len_u32 = u32::from_le_bytes(len_raw);
        if len_u32 < ADNL_MIN_PACKET_BYTES as u32 || len_u32 > MAX_ADNL_PACKET_BYTES as u32 {
            return Err(CoreError::Protocol(format!(
                "ADNL frame length {len_u32} out of bounds ({ADNL_MIN_PACKET_BYTES}..={MAX_ADNL_PACKET_BYTES})"
            )));
        }
        let len = usize::try_from(len_u32)
            .map_err(|_| CoreError::Protocol("ADNL frame length does not fit in usize".into()))?;
        let mut body = tokio::time::timeout(
            frame_body_timeout,
            read_exact_incremental(&inner.stream, len),
        )
        .await
        .map_err(|_| {
            CoreError::Timeout(format!(
                "ADNL frame body read timeout after {} ms",
                frame_body_timeout.as_millis()
            ))
        })??;
        rx_cipher.apply_keystream(&mut body);
        verify_frame_checksum(&body)?;
        let payload = &body[32..len - 32];
        if payload.is_empty() {
            continue;
        }
        handle_message(inner, payload)?;
    }
}

/// Ensures the shared connection state is failed closed if the reader task is
/// cancelled or panics outside of the normal error path.
struct ReaderPanicGuard {
    inner: Arc<Inner>,
    disarmed: bool,
}

impl Drop for ReaderPanicGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.inner.fail_all(&CoreError::Io(
                "ADNL reader task terminated unexpectedly".to_string(),
            ));
        }
    }
}

async fn reader_loop(
    inner: Arc<Inner>,
    mut rx_cipher: Ctr128BE<Aes256>,
    idle_read_timeout: Duration,
    frame_body_timeout: Duration,
) {
    let mut guard = ReaderPanicGuard {
        inner: Arc::clone(&inner),
        disarmed: false,
    };
    let err = match read_loop(
        &inner,
        &mut rx_cipher,
        idle_read_timeout,
        frame_body_timeout,
    )
    .await
    {
        Ok(()) => CoreError::Io("ADNL connection closed".to_string()),
        Err(e) => e,
    };
    guard.disarmed = true;
    drop(guard);
    inner.fail_all(&err);
}

// ---------------------------------------------------------------------------
// Public connection handle
// ---------------------------------------------------------------------------

/// An encrypted ADNL-over-TCP connection to a TON liteserver.
pub struct AdnlTcpConnection {
    inner: Arc<Inner>,
    reader_task: StdMutex<Option<JoinHandle<()>>>,
}

struct WriteAbortGuard<'a> {
    inner: &'a Inner,
    completed: bool,
}

impl Drop for WriteAbortGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.inner.shutdown(&CoreError::Io(
                "ADNL frame write aborted; connection closed".to_string(),
            ));
        }
    }
}

struct PendingQueryGuard {
    inner: Arc<Inner>,
    query_id: [u8; 32],
}

impl Drop for PendingQueryGuard {
    fn drop(&mut self) {
        let mut map = lock(&self.inner.pending_queries);
        map.remove(&self.query_id);
    }
}

struct PendingPingGuard {
    inner: Arc<Inner>,
    random_id: i64,
}

impl Drop for PendingPingGuard {
    fn drop(&mut self) {
        let mut map = lock(&self.inner.pending_pings);
        map.remove(&self.random_id);
    }
}

impl AdnlTcpConnection {
    /// Connect to an ADNL TCP endpoint, perform the 256-byte Ed25519 handshake
    /// and wait for the server's initial encrypted empty keepalive frame.
    pub async fn connect(
        addr: SocketAddr,
        server_pubkey: [u8; 32],
        connect_timeout: Duration,
        handshake_timeout: Duration,
    ) -> CoreResult<Self> {
        Self::connect_with_timeouts(
            addr,
            server_pubkey,
            connect_timeout,
            handshake_timeout,
            DEFAULT_ADNL_IDLE_READ_TIMEOUT,
            DEFAULT_ADNL_FRAME_BODY_TIMEOUT,
        )
        .await
    }

    /// Connect with explicit post-handshake idle-read and frame-body timeouts.
    pub async fn connect_with_timeouts(
        addr: SocketAddr,
        server_pubkey: [u8; 32],
        connect_timeout: Duration,
        handshake_timeout: Duration,
        idle_read_timeout: Duration,
        frame_body_timeout: Duration,
    ) -> CoreResult<Self> {
        let server_mont = validate_ed25519_pubkey(&server_pubkey)?;
        let ClientHandshake {
            bytes: handshake_bytes,
            rx_cipher,
            tx_cipher,
        } = build_handshake(&server_pubkey, server_mont)?;

        let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| CoreError::Timeout(format!("ADNL TCP connect to {addr} timed out")))?
            .map_err(|e| CoreError::Io(format!("ADNL TCP connect to {addr} failed: {e}")))?;
        stream
            .set_nodelay(true)
            .map_err(|e| CoreError::Io(format!("ADNL TCP set_nodelay failed: {e}")))?;

        let handshake_deadline = tokio::time::Instant::now() + handshake_timeout;
        tokio::time::timeout_at(
            handshake_deadline,
            write_all_stream(&stream, &handshake_bytes),
        )
        .await
        .map_err(|_| CoreError::Timeout("ADNL handshake write timed out".to_string()))??;

        let stream = Arc::new(stream);
        let mut rx_cipher = rx_cipher;
        tokio::time::timeout_at(
            handshake_deadline,
            read_handshake_confirmation(&stream, &mut rx_cipher),
        )
        .await
        .map_err(|_| CoreError::Timeout("ADNL handshake response timed out".to_string()))??;

        let inner = Arc::new(Inner {
            closed: AtomicBool::new(false),
            stream: Arc::clone(&stream),
            write: TokioMutex::new(WriteState { tx_cipher }),
            pending_queries: StdMutex::new(HashMap::new()),
            pending_pings: StdMutex::new(HashMap::new()),
            reader_abort: OnceLock::new(),
        });

        let reader_inner = Arc::clone(&inner);
        let handle = tokio::spawn(async move {
            reader_loop(
                reader_inner,
                rx_cipher,
                idle_read_timeout,
                frame_body_timeout,
            )
            .await;
        });
        let _ = inner.reader_abort.set(handle.abort_handle());

        Ok(Self {
            inner,
            reader_task: StdMutex::new(Some(handle)),
        })
    }

    async fn send_frame(
        &self,
        payload: &[u8],
        deadline: tokio::time::Instant,
    ) -> CoreResult<()> {
        if payload.len() > MAX_ADNL_PACKET_BYTES - ADNL_MIN_PACKET_BYTES {
            return Err(CoreError::InvalidInput(format!(
                "ADNL payload length {} exceeds maximum {}",
                payload.len(),
                MAX_ADNL_PACKET_BYTES - ADNL_MIN_PACKET_BYTES
            )));
        }
        let frame_payload_len = payload
            .len()
            .checked_add(ADNL_MIN_PACKET_BYTES)
            .ok_or_else(|| CoreError::Overflow("ADNL frame length overflow".into()))?;
        let len_u32 = u32::try_from(frame_payload_len)
            .map_err(|_| CoreError::Overflow("ADNL frame length exceeds u32".into()))?;
        if self.is_closed() {
            return Err(closed_error());
        }

        let mut write_guard = tokio::time::timeout_at(deadline, self.inner.write.lock())
            .await
            .map_err(|_| CoreError::Timeout("ADNL frame write lock timed out".into()))?;
        if self.is_closed() {
            return Err(closed_error());
        }

        let mut frame = Vec::with_capacity(4 + frame_payload_len);
        frame.extend_from_slice(&len_u32.to_le_bytes());
        let nonce_start = frame.len();
        frame.resize(nonce_start + 32, 0);
        fill_random(&mut frame[nonce_start..nonce_start + 32])?;
        frame.extend_from_slice(payload);
        let digest = {
            let mut hasher = Sha256::new();
            hasher.update(&frame[nonce_start..nonce_start + 32]);
            hasher.update(payload);
            hasher.finalize()
        };
        frame.extend_from_slice(&digest[..]);
        if frame.len() != 4 + frame_payload_len {
            return Err(CoreError::Protocol(
                "internal error: ADNL frame size mismatch".into(),
            ));
        }

        let mut abort_guard = WriteAbortGuard {
            inner: &self.inner,
            completed: false,
        };
        write_guard.tx_cipher.apply_keystream(&mut frame);
        let res =
            tokio::time::timeout_at(deadline, write_all_stream(&self.inner.stream, &frame)).await;
        match res {
            Ok(Ok(())) => {
                abort_guard.completed = true;
                drop(abort_guard);
                drop(write_guard);
                Ok(())
            }
            Ok(Err(err)) => {
                // Drop the abort guard before releasing the write mutex so that
                // shutdown() marks the connection closed and wakes waiters
                // before another task can observe an open-but-desynchronised
                // connection.
                drop(abort_guard);
                drop(write_guard);
                Err(err)
            }
            Err(_) => {
                drop(abort_guard);
                drop(write_guard);
                Err(CoreError::Timeout("ADNL frame write timed out".into()))
            }
        }
    }

    /// Send an encoded boxed `liteServer.*` request and await the raw
    /// liteserver response bytes (or a `liteServer.error` response).
    pub async fn query_lite(
        &self,
        lite_request_bytes: &[u8],
        timeout: Duration,
    ) -> CoreResult<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + timeout;
        if self.is_closed() {
            return Err(closed_error());
        }
        let lite_query = tl::wrap_lite_query(lite_request_bytes)?;
        let mut query_id = [0u8; 32];
        fill_random(&mut query_id)?;
        let adnl_query = tl::encode_adnl_query(query_id, &lite_query)?;

        let rx = {
            let mut map = lock(&self.inner.pending_queries);
            if self.is_closed() {
                return Err(closed_error());
            }
            if map.len() >= MAX_INFLIGHT_QUERIES {
                return Err(CoreError::Protocol(format!(
                    "too many in-flight ADNL queries (maximum {MAX_INFLIGHT_QUERIES})"
                )));
            }
            if map.contains_key(&query_id) {
                return Err(CoreError::Crypto("ADNL query ID collision".into()));
            }
            let (tx, rx) = oneshot::channel();
            map.insert(query_id, tx);
            rx
        };
        let _guard = PendingQueryGuard {
            inner: Arc::clone(&self.inner),
            query_id,
        };

        self.send_frame(&adnl_query, deadline).await?;
        match tokio::time::timeout_at(deadline, rx).await {
            Err(_) => Err(CoreError::Timeout("ADNL lite query timed out".into())),
            Ok(Err(_)) => Err(CoreError::Io(
                "ADNL connection closed while awaiting query response".into(),
            )),
            Ok(Ok(result)) => result,
        }
    }

    /// Send a `tcp.ping` and await the matching `tcp.pong`, returning the
    /// measured round-trip time.
    pub async fn ping(&self, timeout: Duration) -> CoreResult<Duration> {
        let deadline = tokio::time::Instant::now() + timeout;
        if self.is_closed() {
            return Err(closed_error());
        }
        let mut id_raw = [0u8; 8];
        fill_random(&mut id_raw)?;
        let random_id = i64::from_le_bytes(id_raw);
        let payload = tl::encode_tcp_ping(random_id);

        let rx = {
            let mut map = lock(&self.inner.pending_pings);
            if self.is_closed() {
                return Err(closed_error());
            }
            if map.len() >= MAX_INFLIGHT_PINGS {
                return Err(CoreError::Protocol(
                    "too many in-flight ADNL pings".into(),
                ));
            }
            if map.contains_key(&random_id) {
                return Err(CoreError::Crypto("ADNL ping ID collision".into()));
            }
            let (tx, rx) = oneshot::channel();
            map.insert(random_id, tx);
            rx
        };
        let _guard = PendingPingGuard {
            inner: Arc::clone(&self.inner),
            random_id,
        };

        let started = Instant::now();
        self.send_frame(&payload, deadline).await?;
        match tokio::time::timeout_at(deadline, rx).await {
            Err(_) => Err(CoreError::Timeout("ADNL ping timed out".into())),
            Ok(Err(_)) => Err(CoreError::Io(
                "ADNL connection closed while awaiting pong".into(),
            )),
            Ok(Ok(result)) => {
                result?;
                Ok(started.elapsed())
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Mark the connection closed, wake all pending waiters and abort the
    /// background reader task.
    pub fn close(&self) {
        self.inner.shutdown(&closed_error());
        let handle = {
            let mut slot = lock(&self.reader_task);
            slot.take()
        };
        if let Some(handle) = handle {
            handle.abort();
        }
    }
}

impl Drop for AdnlTcpConnection {
    fn drop(&mut self) {
        self.close();
    }
}

impl std::fmt::Debug for AdnlTcpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdnlTcpConnection")
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ton::tl::{
        self, decode_account_state, decode_current_time, decode_lite_response,
        decode_masterchain_info, decode_send_msg_status, decode_transaction_list,
        encode_get_account_state, encode_get_masterchain_info, encode_get_time,
        encode_get_transactions, encode_send_message, AccountId, BlockIdExt, LiteResponse,
        MasterchainInfo, TlReader, TlWriter, ZeroStateIdExt,
    };
    use tokio::net::TcpListener;

    const SUPPRESS_QUERY_COUNT: u32 = 0xffff_fffe;
    const DROP_CONNECTION_COUNT: u32 = 0xffff_fffd;
    const TAMPER_RESPONSE_COUNT: u32 = 0xffff_fffc;
    const OVERSIZED_FRAME_COUNT: u32 = 0xffff_fffb;
    const MOCK_NOW: i32 = 1_700_000_123;
    const MOCK_SEED: [u8; 32] = [0x42; 32];

    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    enum MockMode {
        #[default]
        Normal,
        StallIdle,
        StallBodyAfterMaxLen,
        IgnorePings,
        UnsolicitedAnswer,
    }

    #[derive(Clone, Copy, Default)]
    struct MockOptions {
        tamper_handshake_frame: bool,
        mode: MockMode,
    }

    fn mock_server_scalar(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let hash = Sha512::digest(&seed[..]);
        let mut scalar = Zeroizing::new([0u8; 32]);
        scalar.copy_from_slice(&hash[..32]);
        scalar
    }

    fn mock_server_public_key(seed: &[u8; 32]) -> [u8; 32] {
        let scalar = mock_server_scalar(seed);
        EdwardsPoint::mul_base_clamped(*scalar)
            .compress()
            .to_bytes()
    }

    fn mock_ctr_from_slices(key: &[u8], iv: &[u8]) -> Ctr128BE<Aes256> {
        let mut k = [0u8; 32];
        let mut i = [0u8; 16];
        k.copy_from_slice(key);
        i.copy_from_slice(iv);
        make_ctr_cipher(&k, &i)
    }

    async fn spawn_mock_server(
        seed: [u8; 32],
        opts: MockOptions,
    ) -> (SocketAddr, [u8; 32], JoinHandle<CoreResult<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_pub = mock_server_public_key(&seed);
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(CoreError::from)?;
            stream.set_nodelay(true).map_err(CoreError::from)?;
            mock_connection(stream, &seed, opts).await
        });
        (addr, server_pub, handle)
    }

    async fn mock_handshake(
        stream: &TcpStream,
        server_seed: &[u8; 32],
        opts: MockOptions,
    ) -> CoreResult<(Ctr128BE<Aes256>, Ctr128BE<Aes256>)> {
        let scalar = mock_server_scalar(server_seed);
        let server_pub = mock_server_public_key(server_seed);

        let mut hs = [0u8; HANDSHAKE_BYTES];
        read_exact_stream(stream, &mut hs).await?;
        let expected_short = server_short_id(&server_pub);
        if !bool::from(hs[..32].ct_eq(&expected_short[..])) {
            return Err(CoreError::Protocol(
                "mock: handshake server key id mismatch".into(),
            ));
        }
        let mut client_pub = [0u8; 32];
        client_pub.copy_from_slice(&hs[32..64]);
        let client_mont = validate_ed25519_pubkey(&client_pub)?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&hs[64..96]);
        let mut enc_params = [0u8; AES_PARAMS_BYTES];
        enc_params.copy_from_slice(&hs[96..256]);

        let shared_secret = Zeroizing::new(client_mont.mul_clamped(*scalar).to_bytes());
        let mut hs_key = Zeroizing::new([0u8; 32]);
        hs_key[..16].copy_from_slice(&shared_secret[..16]);
        hs_key[16..].copy_from_slice(&digest[16..32]);
        let mut hs_iv = Zeroizing::new([0u8; 16]);
        hs_iv[..4].copy_from_slice(&digest[..4]);
        hs_iv[4..].copy_from_slice(&shared_secret[20..32]);

        let mut params = Zeroizing::new([0u8; AES_PARAMS_BYTES]);
        params.copy_from_slice(&enc_params);
        let mut hs_cipher = make_ctr_cipher(&hs_key, &hs_iv);
        hs_cipher.apply_keystream(&mut params[..]);

        let computed_digest = Sha256::digest(&params[..]);
        if !bool::from((&computed_digest[..]).ct_eq(&digest[..])) {
            return Err(CoreError::Protocol(
                "mock: handshake parameter digest mismatch".into(),
            ));
        }

        // Server -> client uses client's rx key/iv; client -> server uses tx.
        let mut server_tx = mock_ctr_from_slices(&params[0..32], &params[64..80]);
        let server_rx = mock_ctr_from_slices(&params[32..64], &params[80..96]);

        let mut frame = build_mock_frame(&[], opts.tamper_handshake_frame);
        server_tx.apply_keystream(&mut frame);
        write_all_stream(stream, &frame).await?;

        Ok((server_rx, server_tx))
    }

    fn build_mock_frame(payload: &[u8], corrupt_checksum: bool) -> Vec<u8> {
        let len = 32 + payload.len() + 32;
        let mut frame = Vec::with_capacity(4 + len);
        frame.extend_from_slice(&(len as u32).to_le_bytes());
        let mut nonce = [0u8; 32];
        fill_random(&mut nonce).unwrap();
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(payload);
        let digest = Sha256::digest(&frame[4..]);
        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(&digest);
        if corrupt_checksum {
            checksum[0] ^= 0x01;
        }
        frame.extend_from_slice(&checksum);
        frame
    }

    async fn mock_send_frame(
        tx: &TokioMutex<Ctr128BE<Aes256>>,
        stream: &TcpStream,
        payload: &[u8],
        corrupt_checksum: bool,
    ) -> CoreResult<()> {
        let mut frame = build_mock_frame(payload, corrupt_checksum);
        let mut cipher = tx.lock().await;
        cipher.apply_keystream(&mut frame);
        write_all_stream(stream, &frame).await
    }

    fn mock_write_block_id(w: &mut TlWriter, id: &BlockIdExt) {
        w.write_i32(id.workchain);
        w.write_i64(id.shard);
        w.write_i32(id.seqno);
        w.write_int256(id.root_hash);
        w.write_int256(id.file_hash);
    }

    fn mock_read_block_id(r: &mut TlReader<'_>) -> CoreResult<BlockIdExt> {
        Ok(BlockIdExt {
            workchain: r.read_i32()?,
            shard: r.read_i64()?,
            seqno: r.read_i32()?,
            root_hash: r.read_int256()?,
            file_hash: r.read_int256()?,
        })
    }

    fn mock_write_zero_state(w: &mut TlWriter, id: &ZeroStateIdExt) {
        w.write_i32(id.workchain);
        w.write_int256(id.root_hash);
        w.write_int256(id.file_hash);
    }

    fn mock_read_account_id(r: &mut TlReader<'_>) -> CoreResult<AccountId> {
        Ok(AccountId {
            workchain: r.read_i32()?,
            id: r.read_int256()?,
        })
    }

    fn mock_adnl_answer(query_id: [u8; 32], answer: &[u8]) -> Vec<u8> {
        let mut w = TlWriter::new();
        w.write_u32(tl::TL_ADNL_MESSAGE_ANSWER);
        w.write_int256(query_id);
        w.write_bytes(answer).unwrap();
        w.into_bytes()
    }

    fn mock_tcp_pong(random_id: i64) -> Vec<u8> {
        let mut w = TlWriter::new();
        w.write_u32(tl::TL_TCP_PONG);
        w.write_i64(random_id);
        w.into_bytes()
    }

    fn mock_masterchain_info() -> MasterchainInfo {
        MasterchainInfo {
            last: BlockIdExt {
                workchain: -1,
                shard: i64::MIN,
                seqno: 1234,
                root_hash: [0x11; 32],
                file_hash: [0x22; 32],
            },
            state_root_hash: [0x33; 32],
            init: ZeroStateIdExt {
                workchain: -1,
                root_hash: [0x44; 32],
                file_hash: [0x55; 32],
            },
        }
    }

    fn mock_liteserver_response(request: &[u8]) -> CoreResult<Vec<u8>> {
        let mut r = TlReader::new(request);
        let ctor = r.read_u32()?;
        let mut w = TlWriter::new();
        match ctor {
            tl::TL_LITESERVER_GET_TIME => {
                r.ensure_consumed()?;
                w.write_u32(tl::TL_LITESERVER_CURRENT_TIME);
                w.write_i32(MOCK_NOW);
            }
            tl::TL_LITESERVER_GET_MASTERCHAIN_INFO => {
                r.ensure_consumed()?;
                let info = mock_masterchain_info();
                w.write_u32(tl::TL_LITESERVER_MASTERCHAIN_INFO);
                mock_write_block_id(&mut w, &info.last);
                w.write_int256(info.state_root_hash);
                mock_write_zero_state(&mut w, &info.init);
            }
            tl::TL_LITESERVER_GET_ACCOUNT_STATE => {
                let id = mock_read_block_id(&mut r)?;
                let account = mock_read_account_id(&mut r)?;
                r.ensure_consumed()?;
                let shardblk = BlockIdExt {
                    seqno: id.seqno.saturating_add(1),
                    ..id.clone()
                };
                w.write_u32(tl::TL_LITESERVER_ACCOUNT_STATE);
                mock_write_block_id(&mut w, &id);
                mock_write_block_id(&mut w, &shardblk);
                w.write_bytes(&[0xaa, 0x01])?;
                w.write_bytes(&[0xbb, 0x02, 0x03])?;
                let mut state = vec![0xcc, 0x04, 0x05, 0x06];
                state.push(account.workchain as u8);
                w.write_bytes(&state)?;
            }
            tl::TL_LITESERVER_GET_TRANSACTIONS => {
                let count = r.read_u32()?;
                let account = mock_read_account_id(&mut r)?;
                let lt = r.read_i64()?;
                let hash = r.read_int256()?;
                r.ensure_consumed()?;
                w.write_u32(tl::TL_LITESERVER_TRANSACTION_LIST);
                w.write_u32(2);
                mock_write_block_id(
                    &mut w,
                    &BlockIdExt {
                        workchain: account.workchain,
                        shard: 0x1234,
                        seqno: count as i32,
                        root_hash: hash,
                        file_hash: [0x5a; 32],
                    },
                );
                mock_write_block_id(
                    &mut w,
                    &BlockIdExt {
                        workchain: account.workchain,
                        shard: 0x1234,
                        seqno: (count as i32).wrapping_add(1),
                        root_hash: account.id,
                        file_hash: [0x5b; 32],
                    },
                );
                let mut tx_bytes = Vec::new();
                tx_bytes.extend_from_slice(&count.to_le_bytes());
                tx_bytes.extend_from_slice(&lt.to_le_bytes());
                tx_bytes.extend_from_slice(&hash);
                w.write_bytes(&tx_bytes)?;
            }
            tl::TL_LITESERVER_SEND_MESSAGE => {
                let body = r.read_bytes()?;
                r.ensure_consumed()?;
                w.write_u32(tl::TL_LITESERVER_SEND_MSG_STATUS);
                w.write_i32(if body.is_empty() { 0 } else { 1 });
            }
            _ => {
                w.write_u32(tl::TL_LITESERVER_ERROR);
                w.write_i32(-13);
                w.write_string("unsupported request")?;
            }
        }
        Ok(w.into_bytes())
    }

    async fn mock_connection(
        stream: TcpStream,
        server_seed: &[u8; 32],
        opts: MockOptions,
    ) -> CoreResult<()> {
        let stream = Arc::new(stream);
        let (mut rx_cipher, tx_cipher) = mock_handshake(&stream, server_seed, opts).await?;
        let tx = Arc::new(TokioMutex::new(tx_cipher));

        match opts.mode {
            MockMode::Normal | MockMode::IgnorePings => {}
            MockMode::StallIdle => {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Ok(());
            }
            MockMode::StallBodyAfterMaxLen => {
                let mut len_raw = (MAX_ADNL_PACKET_BYTES as u32).to_le_bytes();
                {
                    let mut cipher = tx.lock().await;
                    cipher.apply_keystream(&mut len_raw);
                }
                write_all_stream(&stream, &len_raw).await?;
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Ok(());
            }
            MockMode::UnsolicitedAnswer => {
                let unsolicited = mock_adnl_answer([0x99; 32], &[1, 2, 3, 4, 5, 6, 7, 8]);
                let mut frame = build_mock_frame(&unsolicited, false);
                {
                    let mut cipher = tx.lock().await;
                    cipher.apply_keystream(&mut frame);
                }
                write_all_stream(&stream, &frame).await?;
            }
        }

        loop {
            let mut len_raw = [0u8; 4];
            read_exact_stream(&stream, &mut len_raw).await?;
            rx_cipher.apply_keystream(&mut len_raw);
            let len_u32 = u32::from_le_bytes(len_raw);
            if len_u32 < ADNL_MIN_PACKET_BYTES as u32 || len_u32 > MAX_ADNL_PACKET_BYTES as u32 {
                return Err(CoreError::Protocol(format!(
                    "mock: invalid client frame length {len_u32}"
                )));
            }
            let len = len_u32 as usize;
            let mut body = vec![0u8; len];
            read_exact_stream(&stream, &mut body).await?;
            rx_cipher.apply_keystream(&mut body);
            verify_frame_checksum(&body)?;
            let payload = body[32..len - 32].to_vec();
            if payload.is_empty() {
                continue;
            }

            let mut r = TlReader::new(&payload);
            let ctor = r.read_u32()?;
            match ctor {
                tl::TL_ADNL_MESSAGE_QUERY => {
                    let query_id = r.read_int256()?;
                    let query = r.read_bytes()?;
                    r.ensure_consumed()?;
                    let mut lr = TlReader::new(&query);
                    if lr.read_u32()? != tl::TL_LITESERVER_QUERY {
                        return Err(CoreError::Protocol(
                            "mock: expected liteServer.query wrapper".into(),
                        ));
                    }
                    let data = lr.read_bytes()?;
                    lr.ensure_consumed()?;

                    let mut ir = TlReader::new(&data);
                    let inner_ctor = ir.read_u32()?;
                    let mut tx_count = None;
                    if inner_ctor == tl::TL_LITESERVER_GET_TRANSACTIONS {
                        let count = ir.read_u32()?;
                        match count {
                            SUPPRESS_QUERY_COUNT => continue,
                            DROP_CONNECTION_COUNT => return Ok(()),
                            OVERSIZED_FRAME_COUNT => {
                                let oversized = (MAX_ADNL_PACKET_BYTES as u32) + 1;
                                let mut header = oversized.to_le_bytes();
                                let mut cipher = tx.lock().await;
                                cipher.apply_keystream(&mut header);
                                write_all_stream(&stream, &header).await?;
                                drop(cipher);
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                return Ok(());
                            }
                            other => tx_count = Some(other),
                        }
                    }
                    let delay_ms = match tx_count {
                        Some(count) if count < 1000 => u64::from(count),
                        _ => 0,
                    };
                    let tamper = tx_count == Some(TAMPER_RESPONSE_COUNT);
                    let tx = Arc::clone(&tx);
                    let stream = Arc::clone(&stream);
                    tokio::spawn(async move {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        if let Ok(response) = mock_liteserver_response(&data) {
                            let answer = mock_adnl_answer(query_id, &response);
                            let _ = mock_send_frame(&tx, &stream, &answer, tamper).await;
                        }
                    });
                }
                tl::TL_TCP_PING => {
                    let random_id = r.read_i64()?;
                    r.ensure_consumed()?;
                    if opts.mode == MockMode::IgnorePings {
                        continue;
                    }
                    let tx = Arc::clone(&tx);
                    let stream = Arc::clone(&stream);
                    tokio::spawn(async move {
                        let pong = mock_tcp_pong(random_id);
                        let _ = mock_send_frame(&tx, &stream, &pong, false).await;
                    });
                }
                other => {
                    return Err(CoreError::Protocol(format!(
                        "mock: unexpected ADNL constructor 0x{other:08x}"
                    )))
                }
            }
        }
    }

    async fn connect_mock(addr: SocketAddr, server_pub: [u8; 32]) -> CoreResult<AdnlTcpConnection> {
        AdnlTcpConnection::connect(
            addr,
            server_pub,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
    }

    #[test]
    fn short_id_and_ed25519_pubkey_validation() {
        let seed = [9u8; 32];
        let scalar = mock_server_scalar(&seed);
        let pubkey = EdwardsPoint::mul_base_clamped(*scalar)
            .compress()
            .to_bytes();
        let mont = validate_ed25519_pubkey(&pubkey).unwrap();
        assert_eq!(
            mont.to_bytes(),
            CompressedEdwardsY(pubkey)
                .decompress()
                .unwrap()
                .to_montgomery()
                .to_bytes()
        );

        let mut expected_preimage = tl::TL_PUB_ED25519.to_le_bytes().to_vec();
        expected_preimage.extend_from_slice(&pubkey);
        let expected = Sha256::digest(&expected_preimage);
        assert_eq!(server_short_id(&pubkey), expected.as_slice());

        // Identity point is small-order.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(matches!(
            validate_ed25519_pubkey(&identity),
            Err(CoreError::Crypto(_))
        ));
        // Zero encoding decompresses to a small-order point (or fails).
        assert!(validate_ed25519_pubkey(&[0u8; 32]).is_err());
        // y = 2 has no corresponding curve point (x^2 is a non-residue).
        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        assert!(matches!(
            validate_ed25519_pubkey(&off_curve),
            Err(CoreError::Crypto(_))
        ));
    }

    #[tokio::test]
    async fn connect_rejects_small_order_server_key() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let err = AdnlTcpConnection::connect(
            addr,
            identity,
            Duration::from_millis(50),
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)));
    }

    #[tokio::test]
    async fn loopback_handshake_ping_and_liteserver_queries() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = connect_mock(addr, server_pub).await.unwrap();
        assert!(!conn.is_closed());

        let rtt = conn.ping(Duration::from_secs(2)).await.unwrap();
        assert!(rtt < Duration::from_secs(2));

        let raw = conn
            .query_lite(&encode_get_time(), Duration::from_secs(2))
            .await
            .unwrap();
        let decoded =
            decode_lite_response(&raw, tl::TL_LITESERVER_CURRENT_TIME, decode_current_time)
                .unwrap();
        assert_eq!(decoded, LiteResponse::Ok(MOCK_NOW));

        let raw = conn
            .query_lite(&encode_get_masterchain_info(), Duration::from_secs(2))
            .await
            .unwrap();
        let decoded = decode_lite_response(
            &raw,
            tl::TL_LITESERVER_MASTERCHAIN_INFO,
            decode_masterchain_info,
        )
        .unwrap();
        assert_eq!(decoded, LiteResponse::Ok(mock_masterchain_info()));

        let id = mock_masterchain_info().last;
        let account = AccountId {
            workchain: 0,
            id: [0x77; 32],
        };
        let raw = conn
            .query_lite(
                &encode_get_account_state(&id, &account),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let decoded =
            decode_lite_response(&raw, tl::TL_LITESERVER_ACCOUNT_STATE, decode_account_state)
                .unwrap();
        match decoded {
            LiteResponse::Ok(state) => {
                assert_eq!(state.id, id);
                assert_eq!(state.shardblk.seqno, id.seqno + 1);
                assert_eq!(state.shard_proof, vec![0xaa, 0x01]);
                assert_eq!(state.proof, vec![0xbb, 0x02, 0x03]);
                assert_eq!(state.state, vec![0xcc, 0x04, 0x05, 0x06, 0x00]);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let hash = [0x66u8; 32];
        let raw = conn
            .query_lite(
                &encode_get_transactions(7, &account, 0x1000_0000_0000_0007, hash),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let decoded = decode_lite_response(
            &raw,
            tl::TL_LITESERVER_TRANSACTION_LIST,
            decode_transaction_list,
        )
        .unwrap();
        match decoded {
            LiteResponse::Ok(list) => {
                assert_eq!(list.ids.len(), 2);
                assert_eq!(list.ids[0].seqno, 7);
                assert_eq!(list.ids[0].root_hash, hash);
                assert_eq!(list.ids[1].seqno, 8);
                assert_eq!(list.ids[1].root_hash, account.id);
                assert_eq!(&list.transactions[0..4], &7u32.to_le_bytes());
                assert_eq!(
                    &list.transactions[4..12],
                    &0x1000_0000_0000_0007u64.to_le_bytes()
                );
                assert_eq!(&list.transactions[12..44], &hash);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let raw = conn
            .query_lite(
                &encode_send_message(&[1, 2, 3]).unwrap(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let decoded = decode_lite_response(
            &raw,
            tl::TL_LITESERVER_SEND_MSG_STATUS,
            decode_send_msg_status,
        )
        .unwrap();
        assert_eq!(decoded, LiteResponse::Ok(1));

        conn.close();
        assert!(conn.is_closed());
        assert!(conn
            .query_lite(&encode_get_time(), Duration::from_secs(1))
            .await
            .is_err());
        server_task.abort();
    }

    #[tokio::test]
    async fn concurrent_queries_match_out_of_order_answers() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = connect_mock(addr, server_pub).await.unwrap();
        let counts = [30u32, 5, 25, 1, 20, 3, 15, 8, 10, 2];
        let account = AccountId {
            workchain: 0,
            id: [0x11; 32],
        };

        let futures = counts.iter().map(|&count| {
            let conn = &conn;
            let account = account.clone();
            async move {
                let lt = 1000u64 + u64::from(count);
                let hash = [count as u8; 32];
                let request = encode_get_transactions(count, &account, lt, hash);
                let raw = conn.query_lite(&request, Duration::from_secs(2)).await?;
                match decode_lite_response(
                    &raw,
                    tl::TL_LITESERVER_TRANSACTION_LIST,
                    decode_transaction_list,
                )? {
                    LiteResponse::Ok(list) => {
                        if list.ids.len() != 2 {
                            return Err(CoreError::Protocol("wrong id count".into()));
                        }
                        if list.ids[0].seqno != count as i32
                            || list.ids[1].seqno != count as i32 + 1
                            || list.ids[0].root_hash != hash
                            || list.ids[1].root_hash != account.id
                        {
                            return Err(CoreError::Protocol(format!(
                                "response mismatch for count {count}"
                            )));
                        }
                        if list.transactions.len() != 4 + 8 + 32
                            || &list.transactions[0..4] != &count.to_le_bytes()
                            || &list.transactions[4..12] != &lt.to_le_bytes()
                            || &list.transactions[12..44] != &hash
                        {
                            return Err(CoreError::Protocol(format!(
                                "transaction bytes mismatch for count {count}"
                            )));
                        }
                        Ok(())
                    }
                    LiteResponse::ServerError(e) => Err(CoreError::Protocol(e.to_string())),
                }
            }
        });
        let results: Vec<CoreResult<()>> = futures::future::join_all(futures).await;
        for result in results {
            result.unwrap();
        }
        assert!(lock(&conn.inner.pending_queries).is_empty());
        conn.close();
        server_task.abort();
    }

    #[tokio::test]
    async fn rejects_tampered_handshake_frame() {
        let opts = MockOptions {
            tamper_handshake_frame: true,
            mode: MockMode::Normal,
        };
        let (addr, server_pub, server_task) = spawn_mock_server(MOCK_SEED, opts).await;
        let err = connect_mock(addr, server_pub).await.unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)), "got {err:?}");
        server_task.abort();
    }

    #[tokio::test]
    async fn rejects_tampered_runtime_frame_and_closes() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = connect_mock(addr, server_pub).await.unwrap();
        let account = AccountId {
            workchain: 0,
            id: [0x22; 32],
        };
        let request = encode_get_transactions(TAMPER_RESPONSE_COUNT, &account, 1, [0x33; 32]);
        let err = conn
            .query_lite(&request, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(_) | CoreError::Io(_)),
            "got {err:?}"
        );
        assert!(conn.is_closed());
        assert!(lock(&conn.inner.pending_queries).is_empty());
        assert!(lock(&conn.inner.pending_pings).is_empty());
        server_task.abort();
    }

    #[tokio::test]
    async fn rejects_oversized_incoming_frame_length() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = connect_mock(addr, server_pub).await.unwrap();
        let account = AccountId {
            workchain: 0,
            id: [0x44; 32],
        };
        let request = encode_get_transactions(OVERSIZED_FRAME_COUNT, &account, 1, [0x55; 32]);
        let err = conn
            .query_lite(&request, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(_) | CoreError::Io(_)),
            "got {err:?}"
        );
        assert!(conn.is_closed());
        assert!(lock(&conn.inner.pending_queries).is_empty());
        server_task.abort();
    }

    #[tokio::test]
    async fn rejects_oversized_outgoing_payload_without_closing() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = connect_mock(addr, server_pub).await.unwrap();
        let too_large = vec![0u8; MAX_ADNL_PACKET_BYTES - ADNL_MIN_PACKET_BYTES + 1];
        let err = conn
            .send_frame(
                &too_large,
                tokio::time::Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)), "got {err:?}");
        assert!(!conn.is_closed());
        // Connection remains synchronized and usable.
        conn.ping(Duration::from_secs(2)).await.unwrap();
        conn.close();
        server_task.abort();
    }

    #[tokio::test]
    async fn timeout_cleans_up_inflight_query_and_connection_stays_usable() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = connect_mock(addr, server_pub).await.unwrap();
        let account = AccountId {
            workchain: 0,
            id: [0x88; 32],
        };
        let suppressed = encode_get_transactions(SUPPRESS_QUERY_COUNT, &account, 1, [0x99; 32]);
        let err = conn
            .query_lite(&suppressed, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Timeout(_)), "got {err:?}");
        assert!(lock(&conn.inner.pending_queries).is_empty());
        assert!(!conn.is_closed());

        let raw = conn
            .query_lite(&encode_get_time(), Duration::from_secs(2))
            .await
            .unwrap();
        let decoded =
            decode_lite_response(&raw, tl::TL_LITESERVER_CURRENT_TIME, decode_current_time)
                .unwrap();
        assert_eq!(decoded, LiteResponse::Ok(MOCK_NOW));
        conn.close();
        server_task.abort();
    }

    #[tokio::test]
    async fn cancelled_query_cleans_up_inflight_map() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = Arc::new(connect_mock(addr, server_pub).await.unwrap());
        let account = AccountId {
            workchain: 0,
            id: [0xaa; 32],
        };
        let suppressed = encode_get_transactions(SUPPRESS_QUERY_COUNT, &account, 1, [0xbb; 32]);
        let conn_task = Arc::clone(&conn);
        let handle = tokio::spawn(async move {
            conn_task
                .query_lite(&suppressed, Duration::from_secs(10))
                .await
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            if lock(&conn.inner.pending_queries).len() == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "query was not registered as in-flight"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        handle.abort();
        let _ = handle.await;
        assert!(lock(&conn.inner.pending_queries).is_empty());
        assert!(!conn.is_closed());
        conn.close();
        server_task.abort();
    }

    #[tokio::test]
    async fn abrupt_eof_wakes_all_pending_waiters() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = Arc::new(connect_mock(addr, server_pub).await.unwrap());
        let account = AccountId {
            workchain: 0,
            id: [0xcc; 32],
        };
        let suppressed = encode_get_transactions(SUPPRESS_QUERY_COUNT, &account, 1, [0xdd; 32]);
        let drop_request = encode_get_transactions(DROP_CONNECTION_COUNT, &account, 1, [0xee; 32]);

        let mut waiters = Vec::new();
        for _ in 0..2 {
            let conn_task = Arc::clone(&conn);
            let request = suppressed.clone();
            waiters.push(tokio::spawn(async move {
                conn_task.query_lite(&request, Duration::from_secs(5)).await
            }));
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            if lock(&conn.inner.pending_queries).len() == 2 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "pending queries were not registered"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let conn_task = Arc::clone(&conn);
        waiters.push(tokio::spawn(async move {
            conn_task
                .query_lite(&drop_request, Duration::from_secs(5))
                .await
        }));

        let all = tokio::time::timeout(Duration::from_secs(2), async {
            let mut results = Vec::new();
            for handle in waiters {
                results.push(handle.await.unwrap());
            }
            results
        })
        .await
        .expect("pending waiters did not wake on abrupt EOF");
        for result in all {
            assert!(result.is_err());
        }
        assert!(conn.is_closed());
        assert!(lock(&conn.inner.pending_queries).is_empty());
        assert!(lock(&conn.inner.pending_pings).is_empty());
        server_task.abort();
    }

    #[tokio::test]
    async fn drop_and_close_abort_reader_task() {
        // Drop stops the reader and closes the server-side socket.
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = connect_mock(addr, server_pub).await.unwrap();
        drop(conn);
        let joined = tokio::time::timeout(Duration::from_secs(1), server_task)
            .await
            .expect("server did not observe connection close after drop");
        assert!(joined.is_ok());

        // Explicit close also stops the reader and wakes waiters.
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = connect_mock(addr, server_pub).await.unwrap();
        conn.close();
        assert!(conn.is_closed());
        drop(conn);
        let joined = tokio::time::timeout(Duration::from_secs(1), server_task)
            .await
            .expect("server did not observe connection close after close()");
        assert!(joined.is_ok());
    }

    #[tokio::test]
    async fn enforces_max_inflight_queries() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = Arc::new(connect_mock(addr, server_pub).await.unwrap());
        let account = AccountId {
            workchain: 0,
            id: [0x12; 32],
        };
        let suppressed = encode_get_transactions(SUPPRESS_QUERY_COUNT, &account, 1, [0x34; 32]);

        let mut tasks = Vec::new();
        for _ in 0..MAX_INFLIGHT_QUERIES {
            let conn_task = Arc::clone(&conn);
            let request = suppressed.clone();
            tasks.push(tokio::spawn(async move {
                conn_task
                    .query_lite(&request, Duration::from_secs(10))
                    .await
            }));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if lock(&conn.inner.pending_queries).len() == MAX_INFLIGHT_QUERIES {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "queries were not registered"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let err = conn
            .query_lite(&encode_get_time(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)), "got {err:?}");

        conn.close();
        for task in tasks {
            let result = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("waiter stuck")
                .unwrap();
            assert!(result.is_err());
        }
        assert!(lock(&conn.inner.pending_queries).is_empty());
        server_task.abort();
    }

    #[tokio::test]
    async fn stalled_max_length_frame_body_times_out_and_closes() {
        let opts = MockOptions {
            tamper_handshake_frame: false,
            mode: MockMode::StallBodyAfterMaxLen,
        };
        let (addr, server_pub, server_task) = spawn_mock_server(MOCK_SEED, opts).await;
        let conn = AdnlTcpConnection::connect_with_timeouts(
            addr,
            server_pub,
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_millis(150),
        )
        .await
        .unwrap();
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !conn.is_closed() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "connection did not close after frame body timeout"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(120),
            "connection closed too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "connection close was not bounded by body timeout: {elapsed:?}"
        );
        let err = conn
            .query_lite(&encode_get_time(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Io(_) | CoreError::Timeout(_)));
        server_task.abort();
    }

    #[tokio::test]
    async fn idle_connection_times_out_and_closes() {
        let opts = MockOptions {
            tamper_handshake_frame: false,
            mode: MockMode::StallIdle,
        };
        let (addr, server_pub, server_task) = spawn_mock_server(MOCK_SEED, opts).await;
        let conn = AdnlTcpConnection::connect_with_timeouts(
            addr,
            server_pub,
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_millis(150),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !conn.is_closed() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "connection did not close after idle read timeout"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(120), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
        server_task.abort();
    }

    #[tokio::test]
    async fn pending_pings_are_capped() {
        let opts = MockOptions {
            tamper_handshake_frame: false,
            mode: MockMode::IgnorePings,
        };
        let (addr, server_pub, server_task) = spawn_mock_server(MOCK_SEED, opts).await;
        let conn = Arc::new(connect_mock(addr, server_pub).await.unwrap());
        let mut tasks = Vec::new();
        for _ in 0..MAX_INFLIGHT_PINGS {
            let conn_task = Arc::clone(&conn);
            tasks.push(tokio::spawn(async move {
                conn_task.ping(Duration::from_secs(10)).await
            }));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if lock(&conn.inner.pending_pings).len() == MAX_INFLIGHT_PINGS {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "pings were not registered"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let err = conn.ping(Duration::from_secs(1)).await.unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)), "got {err:?}");
        assert!(
            lock(&conn.inner.pending_pings).len() <= MAX_INFLIGHT_PINGS,
            "pending ping cap exceeded"
        );
        assert!(!conn.is_closed());
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        conn.close();
        assert!(lock(&conn.inner.pending_pings).is_empty());
        server_task.abort();
    }

    #[test]
    fn ed25519_pubkey_validation_rejects_noncanonical_and_mixed_torsion() {
        // y = p + 3 = 2^255 - 16, encoded little-endian: f0 ff ... ff 7f.
        let mut noncanonical = [0xffu8; 32];
        noncanonical[0] = 0xf0;
        noncanonical[31] = 0x7f;
        let decompressed = CompressedEdwardsY(noncanonical)
            .decompress()
            .expect("y = p + 3 reduces to the valid point y = 3");
        assert_ne!(decompressed.compress().to_bytes(), noncanonical);
        let err = validate_ed25519_pubkey(&noncanonical).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "got {err:?}");

        // Mixed-torsion point: prime-order base point + a small-order point.
        let seed = [9u8; 32];
        let scalar = mock_server_scalar(&seed);
        let prime_order = EdwardsPoint::mul_base_clamped(*scalar);
        let torsion = CompressedEdwardsY([0u8; 32])
            .decompress()
            .expect("y = 0 is a valid curve point of order 4");
        assert!(torsion.is_small_order());
        let mixed = prime_order + torsion;
        assert!(!mixed.is_small_order());
        assert!(!mixed.is_torsion_free());
        let mixed_bytes = mixed.compress().to_bytes();
        assert_eq!(
            CompressedEdwardsY(mixed_bytes)
                .decompress()
                .unwrap()
                .compress()
                .to_bytes(),
            mixed_bytes
        );
        let err = validate_ed25519_pubkey(&mixed_bytes).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn query_lite_enforces_single_end_to_end_deadline() {
        let (addr, server_pub, server_task) =
            spawn_mock_server(MOCK_SEED, MockOptions::default()).await;
        let conn = Arc::new(connect_mock(addr, server_pub).await.unwrap());
        let account = AccountId {
            workchain: 0,
            id: [0x55; 32],
        };
        let suppressed =
            encode_get_transactions(SUPPRESS_QUERY_COUNT, &account, 1, [0x56; 32]);

        // Simulate write contention by holding the write mutex for 200ms while
        // the query timeout is 300ms.
        let lock_holder = {
            let conn = Arc::clone(&conn);
            tokio::spawn(async move {
                let _guard = conn.inner.write.lock().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        let started = Instant::now();
        let err = conn
            .query_lite(&suppressed, Duration::from_millis(300))
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        assert!(matches!(err, CoreError::Timeout(_)), "got {err:?}");
        assert!(
            elapsed >= Duration::from_millis(250),
            "timed out too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(430),
            "deadline was not shared across write lock contention and response wait: {elapsed:?}"
        );
        lock_holder.await.unwrap();
        conn.close();
        server_task.abort();
    }

    #[tokio::test]
    async fn unsolicited_answer_is_skipped_and_connection_remains_usable() {
        let opts = MockOptions {
            tamper_handshake_frame: false,
            mode: MockMode::UnsolicitedAnswer,
        };
        let (addr, server_pub, server_task) = spawn_mock_server(MOCK_SEED, opts).await;
        let conn = connect_mock(addr, server_pub).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!conn.is_closed());

        conn.ping(Duration::from_secs(2)).await.unwrap();
        let raw = conn
            .query_lite(&encode_get_time(), Duration::from_secs(2))
            .await
            .unwrap();
        let decoded =
            decode_lite_response(&raw, tl::TL_LITESERVER_CURRENT_TIME, decode_current_time)
                .unwrap();
        assert_eq!(decoded, LiteResponse::Ok(MOCK_NOW));
        conn.close();
        server_task.abort();
    }
}
