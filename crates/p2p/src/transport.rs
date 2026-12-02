//! Engine-independent async byte streams and bounded P2P message framing.
//!
//! The application runtime supplies authenticated streams. This crate does not
//! bootstrap Tor, open production connections, or own transport identity keys.

use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::codec::frame;
use crate::message::{
    precheck_frame_header, precheck_frame_len, Message, MAX_FRAME_HEADER_LEN, MAX_MESSAGE_LEN,
};
use crate::{Error, Result};

// Bound simultaneous raw receive buffers across every application connection.
// The permit remains held through decoding, when raw and decoded bytes coexist.
// Queued decoded messages and Arti's own buffers have separate ownership/limits;
// this is not a total-process memory limit.
const MAX_INBOUND_FRAME_BYTES: usize = 128 * 1024 * 1024;
const INBOUND_CHUNK_LEN: usize = 64 * 1024;
static INBOUND_FRAME_BUDGET: OnceLock<Arc<Semaphore>> = OnceLock::new();

trait ByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> ByteStream for S {}

/// An owned async byte stream supplied by the application runtime.
///
/// Production callers supply an authenticated transport; framing does not
/// establish or authenticate connections. Test adapters require `test-support`.
pub struct Stream(Box<dyn ByteStream>);

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream").finish_non_exhaustive()
    }
}

impl Stream {
    /// Wraps an established transport while preserving its lifetime and drop behavior.
    pub fn new<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(stream: S) -> Self {
        Self(Box::new(stream))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(self.get_mut().0.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(self.get_mut().0.as_mut()).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(self.get_mut().0.as_mut()).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(self.get_mut().0.as_mut()).poll_shutdown(cx)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl From<tokio::net::TcpStream> for Stream {
    fn from(value: tokio::net::TcpStream) -> Self {
        Self::new(value)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl From<tokio::io::DuplexStream> for Stream {
    fn from(value: tokio::io::DuplexStream) -> Self {
        Self::new(value)
    }
}

/// Sending half of a framed application stream.
#[derive(Debug)]
pub struct ConnectionWriter {
    stream: tokio::io::WriteHalf<Stream>,
    sent_bytes: u64,
}
/// Receiving half of a framed application stream.
#[derive(Debug)]
pub struct ConnectionReader {
    stream: tokio::io::ReadHalf<Stream>,
    received_bytes: u64,
    inbound_budget: Arc<Semaphore>,
}

/// Splits an established stream into bounded framed application halves.
pub fn split(stream: impl Into<Stream>) -> (ConnectionWriter, ConnectionReader) {
    let (reader, writer) = tokio::io::split(stream.into());
    (
        ConnectionWriter {
            stream: writer,
            sent_bytes: 0,
        },
        ConnectionReader {
            stream: reader,
            received_bytes: 0,
            inbound_budget: Arc::clone(
                INBOUND_FRAME_BUDGET
                    .get_or_init(|| Arc::new(Semaphore::new(MAX_INBOUND_FRAME_BYTES))),
            ),
        },
    )
}

impl ConnectionWriter {
    /// Bytes in fully flushed application frames, including length prefixes.
    pub fn sent_bytes(&self) -> u64 {
        self.sent_bytes
    }

    /// Sends and flushes one bounded message.
    ///
    /// # Errors
    /// Fails on an oversized message or stream error.
    pub async fn send(&mut self, message: &Message) -> Result<()> {
        message.validate_wire_limits()?;
        let wire = frame(message);
        if wire.len() > MAX_MESSAGE_LEN.saturating_add(4) {
            return Err(Error::TooLarge(wire.len()));
        }
        self.stream.write_all(&wire).await?;
        self.stream.flush().await?;
        self.sent_bytes = self
            .sent_bytes
            .saturating_add(u64::try_from(wire.len()).unwrap_or(u64::MAX));
        Ok(())
    }
}
impl ConnectionReader {
    /// Bytes in fully received valid frames, including length prefixes.
    pub fn received_bytes(&self) -> u64 {
        self.received_bytes
    }

    /// Waits separately for traffic and for completion of the frame. An idle
    /// peer gets the idle deadline; a peer dripping a partial frame gets only
    /// the message deadline, measured from its first byte.
    ///
    /// # Errors
    /// Fails on inactivity, a stalled frame, EOF, or malformed framing.
    pub async fn recv_with_timeouts(
        &mut self,
        idle: Duration,
        message: Duration,
    ) -> Result<Message> {
        self.recv_with_timeouts_reserved(idle, message)
            .await
            .map(|(message, _permit)| message)
    }

    /// Receives one frame and retains its byte admission permit with the
    /// decoded message until the caller finishes its next admission step.
    ///
    /// # Errors
    /// Fails on inactivity, a stalled frame, EOF, or malformed framing.
    pub async fn recv_with_timeouts_reserved(
        &mut self,
        idle: Duration,
        message: Duration,
    ) -> Result<(Message, OwnedSemaphorePermit)> {
        let first = tokio::time::timeout(idle, self.stream.read_u8())
            .await
            .map_err(|_| Error::Tor("peer idle timeout".into()))??;
        tokio::time::timeout(message, async {
            let mut rest = [0u8; 3];
            self.stream.read_exact(&mut rest).await?;
            let [second, third, fourth] = rest;
            self.recv_body([first, second, third, fourth]).await
        })
        .await
        .map_err(|_| Error::Tor("peer message timeout".into()))?
    }

    /// Receives one frame, validating its size before allocation.
    ///
    /// # Errors
    /// Fails on EOF, invalid framing, oversized data, or stream errors.
    pub async fn recv(&mut self) -> Result<Message> {
        self.recv_reserved().await.map(|(message, _permit)| message)
    }

    /// Receives one frame and returns its byte admission permit with it.
    ///
    /// # Errors
    /// Fails on EOF, invalid framing, oversized data, or stream errors.
    pub async fn recv_reserved(&mut self) -> Result<(Message, OwnedSemaphorePermit)> {
        let mut prefix = [0u8; 4];
        self.stream.read_exact(&mut prefix).await?;
        self.recv_body(prefix).await
    }

    async fn recv_body(&mut self, prefix: [u8; 4]) -> Result<(Message, OwnedSemaphorePermit)> {
        let len =
            usize::try_from(u32::from_le_bytes(prefix)).map_err(|_| Error::TooLarge(usize::MAX))?;
        if len > MAX_MESSAGE_LEN {
            return Err(Error::TooLarge(len));
        }
        if len == 0 {
            return Err(protocol::Error::Malformed("unexpected end of input").into());
        }
        let tag = self.stream.read_u8().await?;
        let header_len = precheck_frame_len(tag, len)?;
        let mut header = [0u8; MAX_FRAME_HEADER_LEN];
        header[0] = tag;
        self.stream.read_exact(&mut header[1..header_len]).await?;
        precheck_frame_header(len, &header[..header_len])?;
        let (bytes, permit) = self.read_frame_bytes(len, &header[..header_len]).await?;
        let decoded = Message::decode(&bytes);
        drop(bytes);
        let message = decoded?;
        self.received_bytes = self
            .received_bytes
            .saturating_add(u64::try_from(len.saturating_add(4)).unwrap_or(u64::MAX));
        Ok((message, permit))
    }

    async fn read_frame_bytes(
        &mut self,
        len: usize,
        header: &[u8],
    ) -> Result<(Vec<u8>, OwnedSemaphorePermit)> {
        let mut permit = self.reserve_frame_bytes(0)?;
        let mut chunks = Vec::new();
        let mut unread = len;
        while unread > 0 {
            let chunk_len = unread.min(INBOUND_CHUNK_LEN);
            // Incremental admission prevents an otherwise plausible large
            // BLOCK prefix from reserving/allocating its whole declared body.
            permit.merge(self.reserve_frame_bytes(chunk_len)?);
            let mut chunk = vec![0u8; chunk_len];
            let copied = if chunks.is_empty() { header.len() } else { 0 };
            chunk[..copied].copy_from_slice(&header[..copied]);
            self.stream.read_exact(&mut chunk[copied..]).await?;
            chunks.push(chunk);
            unread -= chunk_len;
        }
        if chunks.len() == 1 {
            let bytes = chunks.pop().ok_or(Error::Closed)?;
            return Ok((bytes, permit));
        }

        // The decoder needs contiguous bytes. Account for both allocations
        // while joining, then release the chunks before decoding the message.
        let contiguous_permit = self.reserve_frame_bytes(len)?;
        let mut bytes = Vec::with_capacity(len);
        for chunk in &chunks {
            bytes.extend_from_slice(chunk);
        }
        drop(chunks);
        drop(permit);
        Ok((bytes, contiguous_permit))
    }

    fn reserve_frame_bytes(&self, len: usize) -> Result<OwnedSemaphorePermit> {
        // Fail immediately on local saturation: do not queue unbounded waiters
        // or extend the partial-frame deadline while waiting for RAM.
        let charge = u32::try_from(len).map_err(|_| Error::TooLarge(len))?;
        Arc::clone(&self.inbound_budget)
            .try_acquire_many_owned(charge)
            .map_err(|_| Error::InboundCapacity)
    }
}

/// Connects to an explicitly local RPC test listener.
///
/// # Errors
/// Rejects non-loopback addresses and connection failures.
#[cfg(any(test, feature = "test-support"))]
pub async fn connect_loopback_for_tests(
    address: std::net::SocketAddr,
) -> Result<tokio::net::TcpStream> {
    if address.ip() != std::net::Ipv4Addr::LOCALHOST {
        return Err(Error::BadAddress("test socket must use IPv4 loopback"));
    }
    Ok(tokio::net::TcpStream::connect(address).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::transaction::TRANSACTION_HEADER_LEN;

    #[tokio::test(start_paused = true)]
    async fn partial_frames_have_a_separate_deadline_from_idle_connections() {
        let (mut remote, local) = tokio::io::duplex(1024);
        let (_, mut reader) = split(local);
        let waiting = tokio::spawn(async move {
            reader
                .recv_with_timeouts(Duration::from_secs(100), Duration::from_secs(5))
                .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(
            !waiting.is_finished(),
            "idle is longer than the message timeout"
        );
        remote.write_all(&[1]).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(
            matches!(waiting.await.unwrap(), Err(Error::Tor(message)) if message == "peer message timeout")
        );
    }

    #[tokio::test]
    async fn decoded_message_keeps_frame_permit_until_the_caller_releases_it() {
        let message = Message::Ping(123);
        let message_len = message.encode().len();
        let (mut sender, receiver) = tokio::io::duplex(64);
        let (_, mut reader) = split(receiver);
        let budget = Arc::new(Semaphore::new(64));
        reader.inbound_budget = Arc::clone(&budget);

        sender.write_all(&frame(&message)).await.unwrap();
        let (received, permit) = reader
            .recv_with_timeouts_reserved(Duration::from_secs(1), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(received, message);
        assert_eq!(budget.available_permits(), 64 - message_len);

        drop(permit);
        assert_eq!(budget.available_permits(), 64);
    }

    #[tokio::test]
    async fn writer_rejects_oversized_block_txn_before_writing() {
        let transaction =
            crate::message::tests::sample_transaction(protocol::consensus::MAX_ACTIONS);
        let message = Message::BlockTxn {
            hash: protocol::block::BlockHash::ZERO,
            transactions: vec![transaction; protocol::block::max_block_transactions()],
        };
        let (local, _remote) = tokio::io::duplex(1);
        let (mut writer, _reader) = split(local);

        let result = tokio::time::timeout(Duration::from_secs(1), writer.send(&message)).await;
        assert!(matches!(result, Ok(Err(Error::TooLarge(_)))));
    }

    #[tokio::test]
    async fn frame_bound_is_checked_before_allocation() {
        let (mut client, server) = tokio::io::duplex(64);
        let (_, mut reader) = split(server);
        client.write_all(&u32::MAX.to_le_bytes()).await.unwrap();
        assert!(matches!(reader.recv().await, Err(Error::TooLarge(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn control_and_unknown_tags_are_rejected_without_waiting_for_payloads() {
        for tag in 0..=u8::MAX {
            let (mut client, server) = tokio::io::duplex(64);
            let (_, mut reader) = split(server);
            let budget = Arc::new(Semaphore::new(INBOUND_CHUNK_LEN));
            reader.inbound_budget = Arc::clone(&budget);
            client
                .write_all(&(MAX_MESSAGE_LEN as u32).to_le_bytes())
                .await
                .unwrap();
            client.write_all(&[tag]).await.unwrap();
            let result = tokio::time::timeout(Duration::from_secs(1), reader.recv())
                .await
                .expect("an impossible tag/size must fail immediately");
            assert!(result.is_err(), "tag {tag}");
            if tag == 0 || tag > 22 {
                assert!(matches!(result, Err(Error::UnknownTag(other)) if other == tag));
            }
            assert_eq!(budget.available_permits(), INBOUND_CHUNK_LEN);
        }
    }

    async fn stalled_block_reader(
        budget: Arc<Semaphore>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<Result<Message>>,
    ) {
        use protocol::block::{empty_header, BlockHash};
        use protocol::bytes::Encodable;
        use protocol::consensus::MAX_BLOCK_SIZE;
        use protocol::transaction::Anchor;

        let header = empty_header(
            0,
            BlockHash::ZERO,
            Anchor::from_base(crypto::pallas::Base::zero()),
        );
        let transaction_count = 100u32;
        let len = MAX_BLOCK_SIZE + 1;
        let (mut client, server) = tokio::io::duplex(1024);
        let (_, mut reader) = split(server);
        reader.inbound_budget = Arc::clone(&budget);
        client.write_all(&(len as u32).to_le_bytes()).await.unwrap();
        client.write_all(&[12]).await.unwrap();
        client.write_all(&header.to_vec()).await.unwrap();
        client
            .write_all(&transaction_count.to_le_bytes())
            .await
            .unwrap();
        let available = budget.available_permits();
        let reading = tokio::spawn(async move { reader.recv().await });
        tokio::time::timeout(Duration::from_secs(1), async {
            while budget.available_permits() == available && !reading.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader must either reserve its first chunk or fail admission");
        (client, reading)
    }

    #[tokio::test]
    async fn stalled_valid_large_block_prefixes_allocate_one_chunk_with_a_shared_cap() {
        let budget = Arc::new(Semaphore::new(2 * INBOUND_CHUNK_LEN));
        let (first, first_read) = stalled_block_reader(Arc::clone(&budget)).await;
        assert_eq!(budget.available_permits(), INBOUND_CHUNK_LEN);
        let (second, second_read) = stalled_block_reader(Arc::clone(&budget)).await;
        assert_eq!(budget.available_permits(), 0);
        let (_third, third_read) = stalled_block_reader(Arc::clone(&budget)).await;
        assert!(matches!(
            third_read.await.unwrap(),
            Err(Error::InboundCapacity)
        ));
        first_read.abort();
        let _ = first_read.await;
        assert_eq!(budget.available_permits(), INBOUND_CHUNK_LEN);
        drop(first);
        drop(second);
        assert!(second_read.await.unwrap().is_err());
        assert_eq!(budget.available_permits(), 2 * INBOUND_CHUNK_LEN);
    }

    #[tokio::test(start_paused = true)]
    async fn partial_frame_message_timeout_releases_receive_capacity() {
        let budget = Arc::new(Semaphore::new(9));
        let (mut client, server) = tokio::io::duplex(64);
        let (_, mut reader) = split(server);
        reader.inbound_budget = Arc::clone(&budget);
        client.write_all(&9u32.to_le_bytes()).await.unwrap();
        client.write_all(&[Message::Ping(1).tag()]).await.unwrap();
        let result = reader
            .recv_with_timeouts(Duration::from_secs(10), Duration::from_secs(2))
            .await;
        assert!(matches!(result, Err(Error::Tor(message)) if message == "peer message timeout"));
        assert_eq!(budget.available_permits(), 9);
    }

    #[tokio::test]
    async fn receive_capacity_is_released_after_decode_errors_and_complete_multichunk_frames() {
        let bad = [6u8]
            .into_iter()
            .chain(1u32.to_le_bytes())
            .chain([0; 44])
            .collect::<Vec<_>>();
        let budget = Arc::new(Semaphore::new(1024));
        let (mut client, server) = tokio::io::duplex(128);
        let (_, mut reader) = split(server);
        reader.inbound_budget = Arc::clone(&budget);
        client
            .write_all(&(bad.len() as u32).to_le_bytes())
            .await
            .unwrap();
        client.write_all(&bad).await.unwrap();
        assert!(matches!(reader.recv().await, Err(Error::BadAddress(_))));
        assert_eq!(budget.available_permits(), 1024);

        let message = Message::SnapshotChunk {
            snapshot_id: [1; 32],
            index: 0,
            chunk_count: 1,
            chunk_hash: [2; 32],
            bytes: vec![3; crate::message::MAX_SNAPSHOT_CHUNK_LEN],
        };
        let wire = frame(&message);
        let total = 2 * message.encode().len();
        let budget = Arc::new(Semaphore::new(total));
        let (mut client, server) = tokio::io::duplex(1024);
        let (_, mut reader) = split(server);
        reader.inbound_budget = Arc::clone(&budget);
        let sending = tokio::spawn(async move { client.write_all(&wire).await.unwrap() });
        assert_eq!(reader.recv().await.unwrap(), message);
        sending.await.unwrap();
        assert_eq!(budget.available_permits(), total);
    }

    #[tokio::test]
    async fn receive_capacity_is_released_when_the_contiguous_decode_buffer_does_not_fit() {
        let message = Message::SnapshotChunk {
            snapshot_id: [1; 32],
            index: 0,
            chunk_count: 1,
            chunk_hash: [2; 32],
            bytes: vec![3; crate::message::MAX_SNAPSHOT_CHUNK_LEN],
        };
        let wire = frame(&message);
        // Enough to receive every chunk, but not to hold a second raw copy.
        let total = message.encode().len();
        let budget = Arc::new(Semaphore::new(total));
        let (mut client, server) = tokio::io::duplex(1024);
        let (_, mut reader) = split(server);
        reader.inbound_budget = Arc::clone(&budget);
        let sending = tokio::spawn(async move { client.write_all(&wire).await.unwrap() });
        assert!(matches!(reader.recv().await, Err(Error::InboundCapacity)));
        sending.await.unwrap();
        assert_eq!(budget.available_permits(), total);
    }

    #[tokio::test]
    async fn all_message_prechecks_preserve_stream_boundaries() {
        let messages = crate::message::tests::samples();
        let wire: Vec<u8> = messages.iter().flat_map(frame).collect();
        let expected = wire.len() as u64;
        let (mut client, server) = tokio::io::duplex(1024);
        let sending = tokio::spawn(async move { client.write_all(&wire).await.unwrap() });
        let (_, mut reader) = split(server);
        for message in messages {
            assert_eq!(reader.recv().await.unwrap(), message);
        }
        sending.await.unwrap();
        assert_eq!(reader.received_bytes(), expected);
    }

    #[tokio::test(start_paused = true)]
    async fn transaction_frame_sizes_are_rejected_before_reading_the_header() {
        use crate::message::tests::sample_transaction;

        let transaction = sample_transaction(2);
        for message in [
            Message::Tx(Box::new(transaction.clone())),
            Message::StemTx(Box::new(transaction.clone())),
        ] {
            let correct_len = message.encode().len();
            for len in [1, correct_len - 1, correct_len + 1, MAX_MESSAGE_LEN] {
                let (mut client, server) = tokio::io::duplex(64);
                let (_, mut reader) = split(server);
                client
                    .write_all(&u32::try_from(len).unwrap().to_le_bytes())
                    .await
                    .unwrap();
                client.write_all(&[message.tag()]).await.unwrap();
                let result = tokio::time::timeout(Duration::from_secs(1), reader.recv())
                    .await
                    .expect("impossible TX sizes must fail without waiting for the header");
                assert!(matches!(
                    result,
                    Err(Error::Protocol(protocol::Error::Malformed(
                        "transaction length does not match action count"
                    )))
                ));
                assert_eq!(reader.received_bytes(), 0);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn transaction_action_count_is_checked_before_reading_the_body() {
        use crate::message::tests::sample_transaction;

        let transaction = sample_transaction(2);
        for message in [
            Message::Tx(Box::new(transaction.clone())),
            Message::StemTx(Box::new(transaction.clone())),
        ] {
            for actions in [0, 1, 3, 4, 17, u8::MAX] {
                let encoded = message.encode();
                let mut header = encoded[1..=TRANSACTION_HEADER_LEN].to_vec();
                header[TRANSACTION_HEADER_LEN - 1] = actions;
                let (mut client, server) = tokio::io::duplex(64);
                let (_, mut reader) = split(server);
                client
                    .write_all(&u32::try_from(encoded.len()).unwrap().to_le_bytes())
                    .await
                    .unwrap();
                client.write_all(&[message.tag()]).await.unwrap();
                client.write_all(&header).await.unwrap();
                let result = tokio::time::timeout(Duration::from_secs(1), reader.recv())
                    .await
                    .expect("the fixed TX header must be enough to reject a bad count/length pair");
                if actions == 4 {
                    assert!(matches!(
                        result,
                        Err(Error::Protocol(protocol::Error::Malformed(
                            "transaction length does not match action count"
                        )))
                    ));
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::Protocol(protocol::Error::InvalidTransaction(
                            "action count is not an allowed class"
                        )))
                    ));
                }
                assert_eq!(reader.received_bytes(), 0);
            }
        }
    }

    #[tokio::test]
    async fn transaction_prechecks_preserve_consecutive_frames_and_byte_counts() {
        use crate::message::tests::sample_transaction;

        let messages = [
            Message::Tx(Box::new(sample_transaction(2))),
            Message::StemTx(Box::new(sample_transaction(16))),
            Message::Ping(123),
            Message::Verack,
        ];
        let wire: Vec<u8> = messages.iter().flat_map(frame).collect();
        let expected_bytes = u64::try_from(wire.len()).unwrap();
        let (mut client, server) = tokio::io::duplex(64);
        let sending = tokio::spawn(async move { client.write_all(&wire).await.unwrap() });
        let (_, mut reader) = split(server);
        for message in messages {
            assert_eq!(reader.recv().await.unwrap(), message);
        }
        sending.await.unwrap();
        assert_eq!(reader.received_bytes(), expected_bytes);
    }

    #[tokio::test(start_paused = true)]
    async fn empty_frames_are_rejected_without_reading_the_next_tag() {
        let (mut client, server) = tokio::io::duplex(64);
        let (_, mut reader) = split(server);
        client.write_all(&0u32.to_le_bytes()).await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), reader.recv())
                .await
                .expect("an empty frame needs no payload read"),
            Err(Error::Protocol(protocol::Error::Malformed(
                "unexpected end of input"
            )))
        ));
        client.write_all(&frame(&Message::Ping(7))).await.unwrap();
        assert_eq!(reader.recv().await.unwrap(), Message::Ping(7));
    }
}
