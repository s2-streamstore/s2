//! `WalWriter` and `WalObserver` implementations backed by an S2 [`Producer`].

use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use s2_sdk::producer::{Producer, RecordTicket};
use slatedb::{
    RowEntry,
    wal::{
        FlushResultFuture, WalError, WalEvent, WalFlushResult, WalObserver, WalStatus,
        WalStatusListener, WalWriter,
    },
};
use tokio::sync::{mpsc, oneshot};

use crate::{
    codec::encode_batch,
    crypto::StreamCrypto,
    error::{internal_error, map_append_error},
    framing::{encode_s2_record, split_payload},
};

struct ObserverState {
    status: WalStatus,
    listeners: Vec<WalStatusListener>,
}

/// Shared WAL status and subscriber registry; single source of truth for terminal errors.
#[derive(Clone)]
struct ObserverShared {
    inner: Arc<Mutex<ObserverState>>,
}

impl ObserverShared {
    fn new(initial_last_flushed_wal_id: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ObserverState {
                status: WalStatus {
                    closed_reason: None,
                    estimated_bytes: 0,
                    last_flushed_wal_id: initial_last_flushed_wal_id,
                    last_flushed_seq: None,
                    buffered_wal_entries_count: 0,
                },
                listeners: Vec::new(),
            })),
        }
    }

    fn status(&self) -> Result<WalStatus, WalStatus> {
        let status = self.inner.lock().status.clone();
        if status.closed_reason.is_some() {
            Err(status)
        } else {
            Ok(status)
        }
    }

    fn subscribe(&self, listener: WalStatusListener) -> Result<(), WalError> {
        let already_closed = {
            let mut state = self.inner.lock();
            if state.status.closed_reason.is_some() {
                Some(state.status.clone())
            } else {
                state.listeners.push(listener.clone());
                None
            }
        };
        if let Some(final_status) = already_closed {
            listener(WalEvent::WalClosed(final_status));
        }
        Ok(())
    }

    fn update_buffered(&self, estimated_bytes: usize, buffered_entries: usize) {
        let mut state = self.inner.lock();
        if state.status.closed_reason.is_none() {
            state.status.estimated_bytes = estimated_bytes;
            state.status.buffered_wal_entries_count = buffered_entries;
        }
    }

    fn record_flushed(
        &self,
        wal_id: u64,
        seq: u64,
        estimated_bytes: usize,
        buffered_entries: usize,
    ) {
        let (status, listeners) = {
            let mut state = self.inner.lock();
            if state.status.closed_reason.is_some() {
                return;
            }
            state.status.last_flushed_wal_id = state.status.last_flushed_wal_id.max(wal_id);
            state.status.last_flushed_seq = Some(
                state
                    .status
                    .last_flushed_seq
                    .map_or(seq, |prev| prev.max(seq)),
            );
            state.status.estimated_bytes = estimated_bytes;
            state.status.buffered_wal_entries_count = buffered_entries;
            (state.status.clone(), state.listeners.clone())
        };
        for listener in listeners {
            listener(WalEvent::WalFlushed(status.clone()));
        }
    }

    /// Transitions to closed exactly once (first error wins) and notifies subscribers.
    fn mark_closed(&self, reason: WalError) {
        let (status, listeners) = {
            let mut state = self.inner.lock();
            if state.status.closed_reason.is_some() {
                return;
            }
            state.status.closed_reason = Some(reason);
            state.status.estimated_bytes = 0;
            state.status.buffered_wal_entries_count = 0;
            (state.status.clone(), state.listeners.clone())
        };
        for listener in listeners {
            listener(WalEvent::WalClosed(status.clone()));
        }
    }

    fn closed_error(&self) -> Option<WalError> {
        self.inner.lock().status.closed_reason.clone()
    }
}

#[derive(Clone)]
struct S2WalObserver {
    shared: ObserverShared,
}

impl WalObserver for S2WalObserver {
    fn status(&self) -> Result<WalStatus, WalStatus> {
        self.shared.status()
    }

    fn subscribe(&self, listener: WalStatusListener) -> Result<(), WalError> {
        self.shared.subscribe(listener)
    }
}

enum AckTaskCmd {
    Part {
        ticket: RecordTicket,
        /// Set only on the final physical part of a logical batch so durability and
        /// `WalEvent::WalFlushed` advance strictly on atomic batch boundaries.
        final_batch_seq: Option<u64>,
    },
    FlushBarrier {
        tx: oneshot::Sender<Result<u64, WalError>>,
    },
    Close {
        tx: oneshot::Sender<()>,
    },
}

async fn run_ack_watcher(
    mut rx: mpsc::UnboundedReceiver<AckTaskCmd>,
    producer: Arc<Producer>,
    observer: ObserverShared,
) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            AckTaskCmd::Part {
                ticket,
                final_batch_seq,
            } => {
                if observer.closed_error().is_some() {
                    continue;
                }
                match ticket.await {
                    Ok(ack) => {
                        let pstate = producer.state();
                        if let Some(seq) = final_batch_seq {
                            let wal_id = ack.seq_num.saturating_add(1);
                            observer.record_flushed(
                                wal_id,
                                seq,
                                pstate.unacked_bytes,
                                pstate.unacked_records,
                            );
                        } else {
                            observer.update_buffered(pstate.unacked_bytes, pstate.unacked_records);
                        }
                    }
                    Err(err) => observer.mark_closed(map_append_error(&err)),
                }
            }
            AckTaskCmd::FlushBarrier { tx } => {
                let reply = observer
                    .status()
                    .map(|status| status.last_flushed_wal_id)
                    .map_err(WalError::from);
                let _ = tx.send(reply);
            }
            AckTaskCmd::Close { tx } => {
                observer.mark_closed(WalError::Closed);
                let _ = tx.send(());
                break;
            }
        }
    }
}

/// [`WalWriter`] implementation backed by an S2 [`Producer`].
pub(crate) struct S2WalWriter {
    producer: Arc<Producer>,
    writer_epoch: u64,
    next_writer_seq: u64,
    max_part_bytes: usize,
    max_wal_files_before_l0_flush: Option<u64>,
    crypto: Option<StreamCrypto>,
    observer: ObserverShared,
    ack_tx: mpsc::UnboundedSender<AckTaskCmd>,
    close_called: bool,
}

impl S2WalWriter {
    pub(crate) fn new(
        producer: Producer,
        writer_epoch: u64,
        initial_last_flushed_wal_id: u64,
        max_part_bytes: usize,
        max_wal_files_before_l0_flush: Option<u64>,
        crypto: Option<StreamCrypto>,
    ) -> Self {
        let producer = Arc::new(producer);
        let observer = ObserverShared::new(initial_last_flushed_wal_id);
        let (ack_tx, ack_rx) = mpsc::unbounded_channel();

        tokio::spawn(run_ack_watcher(
            ack_rx,
            Arc::clone(&producer),
            observer.clone(),
        ));

        Self {
            producer,
            writer_epoch,
            next_writer_seq: 0,
            max_part_bytes,
            max_wal_files_before_l0_flush,
            crypto,
            observer,
            ack_tx,
            close_called: false,
        }
    }

    fn check_open(&self) -> Result<(), WalError> {
        if let Some(err) = self.observer.closed_error() {
            return Err(err);
        }
        if self.close_called {
            return Err(WalError::Closed);
        }
        Ok(())
    }

    fn fail_writer(&mut self, err: WalError) -> WalError {
        self.producer.abort();
        self.observer.mark_closed(err.clone());
        self.observer.closed_error().unwrap_or(err)
    }
}

impl Drop for S2WalWriter {
    fn drop(&mut self) {
        if !self.close_called {
            self.producer.abort();
            self.observer.mark_closed(WalError::Closed);
        }
    }
}

#[async_trait]
impl WalWriter for S2WalWriter {
    async fn append(&mut self, write_batch: &[RowEntry]) -> Result<(), WalError> {
        self.check_open()?;
        if write_batch.is_empty() {
            return Ok(());
        }

        let batch_seq = write_batch
            .iter()
            .map(|row| row.seq)
            .max()
            .expect("non-empty write batch");

        let encoded = encode_batch(write_batch).map_err(internal_error)?;
        let parts = split_payload(encoded, self.max_part_bytes).map_err(internal_error)?;
        let part_count = parts.len();

        let last_wseq = self.next_writer_seq.checked_add((part_count - 1) as u64);
        let max_wseq = self
            .crypto
            .as_ref()
            .map_or(u64::MAX, |c| c.cipher().max_writer_seq_num());
        if self
            .next_writer_seq
            .checked_add(part_count as u64)
            .is_none()
            || last_wseq.is_none_or(|last| last > max_wseq)
        {
            return Err(self.fail_writer(internal_error(std::io::Error::other(
                "WAL writer sequence number or cipher nonce limit exceeded",
            ))));
        }

        for (idx, (part_header, chunk)) in parts.into_iter().enumerate() {
            let wseq = self.next_writer_seq;
            self.next_writer_seq += 1;
            let s2_record = match encode_s2_record(
                self.writer_epoch,
                wseq,
                part_header,
                chunk,
                self.crypto.as_mut(),
            ) {
                Ok(record) => record,
                Err(err) => return Err(self.fail_writer(internal_error(err))),
            };

            let ticket = match self.producer.submit(s2_record).await {
                Ok(ticket) => ticket,
                Err(err) => return Err(self.fail_writer(map_append_error(&err))),
            };

            let pstate = self.producer.state();
            self.observer
                .update_buffered(pstate.unacked_bytes, pstate.unacked_records);

            let final_batch_seq = (idx + 1 == part_count).then_some(batch_seq);
            if self
                .ack_tx
                .send(AckTaskCmd::Part {
                    ticket,
                    final_batch_seq,
                })
                .is_err()
            {
                let err = self.observer.closed_error().unwrap_or(WalError::Closed);
                return Err(self.fail_writer(err));
            }
        }

        Ok(())
    }

    async fn flush(&mut self) -> Result<WalFlushResult, WalError> {
        self.check_open()?;

        if let Err(err) = self.producer.flush().await {
            return Err(self.fail_writer(map_append_error(&err)));
        }

        let (tx, rx) = oneshot::channel();
        if self.ack_tx.send(AckTaskCmd::FlushBarrier { tx }).is_err() {
            let err = self.observer.closed_error().unwrap_or(WalError::Closed);
            return Err(self.fail_writer(err));
        }

        let wal_id = match rx.await {
            Ok(Ok(wal_id)) => wal_id,
            Ok(Err(err)) => return Err(self.fail_writer(err)),
            Err(_) => {
                let err = self.observer.closed_error().unwrap_or(WalError::Closed);
                return Err(self.fail_writer(err));
            }
        };

        Ok(WalFlushResult {
            wal_id,
            completion: Box::pin(std::future::ready(Ok(()))),
        })
    }

    async fn request_flush(&mut self) -> Result<FlushResultFuture, WalError> {
        self.check_open()?;

        let (tx, rx) = oneshot::channel();
        if self.ack_tx.send(AckTaskCmd::FlushBarrier { tx }).is_err() {
            let err = self.observer.closed_error().unwrap_or(WalError::Closed);
            return Err(self.fail_writer(err));
        }

        // Start `Producer::flush` immediately so the flush cut is queued before the caller polls.
        let producer = Arc::clone(&self.producer);
        let observer = self.observer.clone();
        let flush_task = tokio::spawn(async move {
            if let Err(err) = producer.flush().await {
                producer.abort();
                let mapped = map_append_error(&err);
                observer.mark_closed(mapped.clone());
                return Err(observer.closed_error().unwrap_or(mapped));
            }
            Ok(())
        });

        let observer_for_fut = self.observer.clone();
        Ok(Box::pin(async move {
            flush_task
                .await
                .map_err(|err| WalError::InternalError(Arc::new(err)))??;
            let barrier_res = rx
                .await
                .map_err(|_| observer_for_fut.closed_error().unwrap_or(WalError::Closed))?;
            barrier_res.map(|_wal_id| ())
        }))
    }

    fn should_flush_memtable(&self, replay_after_wal_id: u64) -> bool {
        let Some(max_gap) = self.max_wal_files_before_l0_flush else {
            return false;
        };
        let last_flushed = match self.observer.status() {
            Ok(s) | Err(s) => s.last_flushed_wal_id,
        };
        last_flushed.saturating_sub(replay_after_wal_id) >= max_gap
    }

    fn observer(&self) -> Box<dyn WalObserver> {
        Box::new(S2WalObserver {
            shared: self.observer.clone(),
        })
    }

    fn status(&self) -> Result<WalStatus, WalStatus> {
        self.observer.status()
    }

    async fn close(&mut self) -> Result<(), WalError> {
        if self.close_called {
            return Ok(());
        }
        self.close_called = true;

        if let Err(err) = self.producer.close().await {
            self.observer.mark_closed(map_append_error(&err));
        }

        let (tx, rx) = oneshot::channel();
        if self.ack_tx.send(AckTaskCmd::Close { tx }).is_ok() {
            let _ = rx.await;
        }
        self.observer.mark_closed(WalError::Closed);

        match self.observer.closed_error() {
            Some(WalError::Closed) | None => Ok(()),
            Some(err) => Err(err),
        }
    }
}
