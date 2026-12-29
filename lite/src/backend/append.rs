use std::{
    collections::VecDeque,
    ops::{DerefMut as _, Range, RangeTo},
    sync::Arc,
    time::Duration,
};

use futures::{
    Stream, StreamExt as _,
    future::{BoxFuture, OptionFuture},
    stream::FuturesOrdered,
};
use s2_common::{
    basin::BasinName,
    config::OptionalStreamConfig,
    encryption::{EncryptionKey, EncryptionSpec},
    record::{SeqNum, StreamPosition},
    stream::{AppendAck, AppendInput, StreamName},
};
use s2_storage::record::encrypt_append_input;
use tokio::{sync::oneshot, time::Instant};

use super::{Backend, StreamHandle, core::AutoCreateOn};
use crate::backend::error::{AppendError, AppendErrorInternal, StorageError};

impl Backend {
    /// Open a stream for an append or append session.
    ///
    /// `stream_config` is applied if the stream is created on append. Unset fields inherit the
    /// basin's default stream configuration. Ignored if the stream already exists.
    pub async fn open_for_append(
        &self,
        basin: &BasinName,
        stream: &StreamName,
        encryption_key: Option<EncryptionKey>,
        stream_config: OptionalStreamConfig,
    ) -> Result<StreamHandle, AppendError> {
        self.stream_handle_with_auto_create::<AppendError>(
            basin,
            stream,
            AutoCreateOn::Append,
            stream_config,
            |cipher| Ok(EncryptionSpec::resolve(cipher, encryption_key)?),
        )
        .await
    }
}

impl StreamHandle {
    pub async fn append(self, input: AppendInput) -> Result<AppendAck, AppendError> {
        let input = encrypt_append_input(input, &self.encryption, &self.encryption_aad);
        let ack = self.client.append_permit(input).await?.submit().await?;
        Ok(ack)
    }

    pub fn append_session<S>(self, inputs: S) -> impl Stream<Item = Result<AppendAck, AppendError>>
    where
        S: Stream<Item = AppendInput>,
    {
        self.append_session_with_timeout(inputs, None)
    }

    pub fn append_session_with_timeout<S>(
        self,
        inputs: S,
        ack_timeout: Option<Duration>,
    ) -> impl Stream<Item = Result<AppendAck, AppendError>>
    where
        S: Stream<Item = AppendInput>,
    {
        let StreamHandle {
            client,
            encryption,
            encryption_aad,
            ..
        } = self;
        let session = SessionHandle::new();
        async_stream::stream! {
            tokio::pin!(inputs);
            let mut inputs_done = false;
            let mut permit_opt: Option<
                BoxFuture<
                    '_,
                    Result<
                        super::streamer::AppendPermit<'_>,
                        super::error::StreamerMissingInActionError,
                    >,
                >,
            > = None;
            let mut permit_deadline: Option<Instant> = None;
            let mut append_futs = FuturesOrdered::new();
            let mut inflight_deadlines: VecDeque<Instant> = VecDeque::new();
            let mut ack_timer = std::pin::pin!(None::<tokio::time::Sleep>);
            let mut armed_deadline: Option<Instant> = None;
            loop {
                let next_deadline = inflight_deadlines.front().copied().or(permit_deadline);
                if armed_deadline != next_deadline {
                    match next_deadline {
                        Some(deadline) => match ack_timer.as_mut().as_pin_mut() {
                            Some(sleep) => sleep.reset(deadline),
                            None => ack_timer.set(Some(tokio::time::sleep_until(deadline))),
                        },
                        None => ack_timer.set(None),
                    }
                    armed_deadline = next_deadline;
                }

                tokio::select! {
                    biased;
                    Some(res) = append_futs.next(), if !append_futs.is_empty() => {
                        inflight_deadlines.pop_front();
                        match res {
                            Ok(ack) => {
                                yield Ok(ack);
                            }
                            Err(e) => {
                                yield Err(AppendError::from(e));
                                break;
                            }
                        }
                    }
                    Some(()) = OptionFuture::from(ack_timer.as_mut().as_pin_mut()) => {
                        yield Err(AppendError::Timeout);
                        break;
                    }
                    Some(res) = OptionFuture::from(permit_opt.as_mut()) => {
                        permit_opt = None;
                        let deadline = permit_deadline.take();
                        match res {
                            Ok(permit) => {
                                append_futs.push_back(permit.submit_session(session.clone()));
                                if let Some(deadline) = deadline {
                                    inflight_deadlines.push_back(deadline);
                                }
                            }
                            Err(e) => {
                                yield Err(e.into());
                                break;
                            }
                        }
                    }
                    res = inputs.next(), if !inputs_done && permit_opt.is_none() => {
                        match res {
                            Some(input) => {
                                permit_deadline =
                                    ack_timeout.and_then(|d| Instant::now().checked_add(d));
                                permit_opt = Some(Box::pin(client.append_permit(
                                    encrypt_append_input(input, &encryption, &encryption_aad),
                                )));
                            }
                            None => {
                                inputs_done = true;
                            }
                        }
                    }
                    else => {
                        break;
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct SessionState {
    last_ack_end: RangeTo<SeqNum>,
    poisoned: bool,
}

#[derive(Debug, Clone)]
pub struct SessionHandle(Arc<parking_lot::Mutex<SessionState>>);

impl SessionHandle {
    pub fn new() -> Self {
        Self(Arc::new(parking_lot::Mutex::new(SessionState {
            last_ack_end: ..SeqNum::MIN,
            poisoned: false,
        })))
    }
}

#[must_use]
pub fn admit(
    tx: oneshot::Sender<Result<AppendAck, AppendErrorInternal>>,
    session: Option<SessionHandle>,
) -> Option<Ticket> {
    if tx.is_closed() {
        return None;
    }
    match session {
        None => Some(Ticket { tx, session: None }),
        Some(session) => {
            let session = session.0.lock_arc();
            if session.poisoned {
                None
            } else {
                Some(Ticket {
                    tx,
                    session: Some(session),
                })
            }
        }
    }
}

const MIN_PENDING_APPENDS_CAPACITY: usize = 16;

#[derive(Debug, Default)]
pub struct PendingAppends {
    queue: VecDeque<BlockedReplySender>,
    next_ack_pos: Option<StreamPosition>,
}

impl PendingAppends {
    pub fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            next_ack_pos: None,
        }
    }

    pub fn next_ack_pos(&self) -> Option<StreamPosition> {
        self.next_ack_pos
    }

    pub fn accept(&mut self, ticket: Ticket, ack_range: Range<StreamPosition>) {
        if let Some(prev_pos) = self.next_ack_pos.replace(StreamPosition {
            seq_num: ack_range.end.seq_num,
            timestamp: ack_range.end.timestamp,
        }) {
            assert_eq!(ack_range.start.seq_num, prev_pos.seq_num);
            assert!(ack_range.start.timestamp >= prev_pos.timestamp);
        }
        let sender = ticket.accept(ack_range);
        if let Some(prev) = self.queue.back() {
            assert!(prev.durability_dependency.end < sender.durability_dependency.end);
        }
        self.queue.push_back(sender);
    }

    pub fn reject(&mut self, ticket: Ticket, err: AppendErrorInternal, stable_pos: StreamPosition) {
        if let Some(sender) = ticket.reject(err, stable_pos) {
            let dd = sender.durability_dependency;
            let insert_pos = self
                .queue
                .partition_point(|x| x.durability_dependency.end <= dd.end);
            self.queue.insert(insert_pos, sender);
        }
    }

    pub fn on_stable(&mut self, stable_pos: StreamPosition) {
        let completable = self
            .queue
            .iter()
            .take_while(|sender| sender.durability_dependency.end <= stable_pos.seq_num)
            .count();
        for sender in self.queue.drain(..completable) {
            sender.unblock(Ok(stable_pos));
        }
        // Lots of small appends could cause this,
        // as we bound only on total bytes not num batches.
        // Keep a small buffer to reuse across ordinary drain/refill cycles.
        if self.queue.capacity() > MIN_PENDING_APPENDS_CAPACITY
            && self.queue.capacity() >= 4 * self.queue.len()
        {
            self.queue
                .shrink_to((self.queue.len() * 2).max(MIN_PENDING_APPENDS_CAPACITY));
        }
    }

    pub fn on_durability_failed(self, err: slatedb::Error) {
        let err = StorageError::from(err);
        for sender in self.queue {
            sender.unblock(Err(err.clone()));
        }
    }
}

pub struct Ticket {
    tx: oneshot::Sender<Result<AppendAck, AppendErrorInternal>>,
    session: Option<parking_lot::ArcMutexGuard<parking_lot::RawMutex, SessionState>>,
}

impl Ticket {
    #[must_use]
    fn accept(self, ack_range: Range<StreamPosition>) -> BlockedReplySender {
        let durability_dependency = ..ack_range.end.seq_num;
        if let Some(mut session) = self.session {
            let session = session.deref_mut();
            assert!(!session.poisoned, "thanks to typestate");
            session.last_ack_end = durability_dependency;
        }
        BlockedReplySender {
            reply: Ok(ack_range),
            durability_dependency,
            tx: self.tx,
        }
    }

    #[must_use]
    fn reject(
        self,
        append_err: AppendErrorInternal,
        stable_pos: StreamPosition,
    ) -> Option<BlockedReplySender> {
        let mut durability_dependency = append_err.durability_dependency();
        if let Some(mut session) = self.session {
            let session = session.deref_mut();
            assert!(!session.poisoned, "thanks to typestate");
            session.poisoned = true;
            durability_dependency = ..durability_dependency.end.max(session.last_ack_end.end);
        }
        if durability_dependency.end <= stable_pos.seq_num {
            let _ = self.tx.send(Err(append_err));
            None
        } else {
            Some(BlockedReplySender {
                reply: Err(append_err),
                durability_dependency,
                tx: self.tx,
            })
        }
    }
}

#[derive(Debug)]
struct BlockedReplySender {
    reply: Result<Range<StreamPosition>, AppendErrorInternal>,
    durability_dependency: RangeTo<SeqNum>,
    tx: oneshot::Sender<Result<AppendAck, AppendErrorInternal>>,
}

impl BlockedReplySender {
    fn unblock(self, stable_pos: Result<StreamPosition, StorageError>) {
        let reply = match stable_pos {
            Ok(tail) => {
                assert!(self.durability_dependency.end <= tail.seq_num);
                self.reply.map(|ack| AppendAck {
                    start: ack.start,
                    end: ack.end,
                    tail,
                })
            }
            Err(e) => Err(e.into()),
        };
        let _ = self.tx.send(reply);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position(seq_num: SeqNum) -> StreamPosition {
        StreamPosition {
            seq_num,
            timestamp: seq_num,
        }
    }

    fn accept(
        pending: &mut PendingAppends,
        seq_num: SeqNum,
    ) -> oneshot::Receiver<Result<AppendAck, AppendErrorInternal>> {
        let (tx, rx) = oneshot::channel();
        let ticket = admit(tx, None).expect("open receiver");
        pending.accept(ticket, position(seq_num)..position(seq_num + 1));
        rx
    }

    #[rstest::rstest]
    #[case(1)]
    #[case(16)]
    fn small_append_bursts_reuse_queue_capacity(#[case] burst_size: SeqNum) {
        let mut pending = PendingAppends::new();
        let mut retained_capacity = None;
        for burst in 0..4 {
            let start = burst * burst_size;
            let receivers: Vec<_> = (start..start + burst_size)
                .map(|seq_num| accept(&mut pending, seq_num))
                .collect();
            let capacity = *retained_capacity.get_or_insert(pending.queue.capacity());
            assert_eq!(pending.queue.capacity(), capacity);

            // The streamer advances durability one append at a time, even when
            // the whole burst became durable in the same WAL flush.
            for (offset, mut rx) in receivers.into_iter().enumerate() {
                let seq_num = start + offset as SeqNum;
                assert!(matches!(
                    rx.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
                pending.on_stable(position(seq_num + 1));
                let ack = rx
                    .try_recv()
                    .expect("ack delivered")
                    .expect("append accepted");
                assert_eq!(ack.start, position(seq_num));
                assert_eq!(ack.end, position(seq_num + 1));
                assert_eq!(ack.tail, position(seq_num + 1));
                assert_eq!(pending.queue.capacity(), capacity);
            }
            assert!(pending.queue.is_empty());
        }
    }

    #[test]
    fn unused_queue_stays_unallocated() {
        let mut pending = PendingAppends::new();
        pending.on_stable(StreamPosition::MIN);
        assert_eq!(pending.queue.capacity(), 0);
    }

    #[test]
    fn large_append_burst_releases_excess_capacity() {
        let mut pending = PendingAppends::new();
        let mut receivers: Vec<_> = (0..128)
            .map(|seq_num| accept(&mut pending, seq_num))
            .collect();
        let peak_capacity = pending.queue.capacity();

        pending.on_stable(position(96));
        assert_eq!(pending.queue.len(), 32);
        let reduced_capacity = pending.queue.capacity();
        assert!(reduced_capacity < peak_capacity);
        for (seq_num, rx) in receivers.iter_mut().enumerate() {
            if seq_num < 96 {
                let ack = rx
                    .try_recv()
                    .expect("ack delivered")
                    .expect("append accepted");
                assert_eq!(ack.start, position(seq_num as SeqNum));
                assert_eq!(ack.end, position(seq_num as SeqNum + 1));
                assert_eq!(ack.tail, position(96));
            } else {
                assert!(matches!(
                    rx.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
            }
        }

        // A small change in occupancy should not immediately shrink again.
        pending.on_stable(position(97));
        assert_eq!(pending.queue.capacity(), reduced_capacity);
        pending.on_stable(position(128));
        assert!(pending.queue.is_empty());
        assert!(pending.queue.capacity() > 0);
        assert!(pending.queue.capacity() <= MIN_PENDING_APPENDS_CAPACITY);
        for (seq_num, rx) in receivers.iter_mut().enumerate().skip(96) {
            let ack = rx
                .try_recv()
                .expect("ack delivered")
                .expect("append accepted");
            assert_eq!(ack.start, position(seq_num as SeqNum));
            assert_eq!(ack.end, position(seq_num as SeqNum + 1));
            assert_eq!(ack.tail, position(if seq_num == 96 { 97 } else { 128 }));
        }
    }
}
