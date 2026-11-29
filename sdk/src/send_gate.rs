use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

const UNSENT: u8 = 0;
const SENT_BIT: u8 = 0b01;
const STOPPED_BIT: u8 = 0b10;

/// Race-free atomic gate tracking whether a unary request body has written any data frame (`Terms:
/// Sent`, `T10`).
///
/// The first data frame handed to `h2::SendStream::send_data` after acquiring HTTP/2 flow-control
/// capacity transitions `UNSENT -> SENT`. Calling [`stop`](Self::stop) when an attempt ends
/// atomically seals the gate: if the state was still `UNSENT`, it transitions to `STOPPED_UNSENT`
/// and any subsequent send attempt resets the stream without emitting DATA frames, guaranteeing
/// that an attempt classified as unsent can never send bytes afterward.
#[derive(Debug, Clone)]
pub(crate) struct SendGate(Arc<AtomicU8>);

impl SendGate {
    /// Create a new unsent [`SendGate`].
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicU8::new(UNSENT)))
    }

    /// Returns `true` if at least one body frame passed the gate.
    pub(crate) fn was_sent(&self) -> bool {
        (self.0.load(Ordering::Acquire) & SENT_BIT) != 0
    }

    /// Atomically allow a frame to be sent, marking the request as sent.
    ///
    /// Returns `false` if the attempt has already been stopped.
    pub(crate) fn try_mark_sent(&self) -> bool {
        match self
            .0
            .compare_exchange(UNSENT, SENT_BIT, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) | Err(SENT_BIT) => true,
            Err(_) => false,
        }
    }

    /// Stop the attempt so no further frames can be sent.
    ///
    /// Returns `true` if and only if no frame was ever sent before stopping.
    pub(crate) fn stop(&self) -> bool {
        (self.0.fetch_or(STOPPED_BIT, Ordering::AcqRel) & SENT_BIT) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_gate_tracks_sent_and_stop_atomically() {
        let gate = SendGate::new();
        assert!(!gate.was_sent());
        assert!(gate.try_mark_sent());
        assert!(gate.was_sent());
        assert!(!gate.stop());
        assert!(gate.was_sent());
    }

    // spec: r1 T10
    #[test]
    fn stop_before_send_blocks_future_sends_and_preserves_unsent_state() {
        let gate = SendGate::new();
        assert!(gate.stop(), "stopped before send must report unsent");
        assert!(!gate.was_sent());
        assert!(
            !gate.try_mark_sent(),
            "late send after stop must be rejected"
        );
        assert!(
            !gate.was_sent(),
            "late send after stop must never flip unsent to sent"
        );
    }

    // spec: r1 T10
    #[test]
    fn stop_after_first_frame_blocks_subsequent_frames_and_preserves_sent_state() {
        let gate = SendGate::new();
        assert!(gate.try_mark_sent());
        assert!(gate.was_sent());
        assert!(!gate.stop(), "already sent must report was_unsent=false");
        assert!(gate.was_sent());
        assert!(
            !gate.try_mark_sent(),
            "stopped gate must block later frames"
        );
        assert!(gate.was_sent());
    }
}
