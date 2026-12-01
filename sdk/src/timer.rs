use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::time::{Instant, Sleep};

/// Lazily-boxed Tokio [`Sleep`] that rebinds cleanly if moved across Tokio runtimes.
///
/// Boxing keeps caller-owned `Send` streams (`Batcher`, `TryBatcher`, `ReadSession`) `Unpin`, and
/// checking `Handle::current().id()` prevents resetting a timer bound to a dropped runtime's wheel.
#[derive(Default)]
pub(crate) struct ReusableSleep {
    sleep: Option<(tokio::runtime::Id, Pin<Box<Sleep>>)>,
}

impl ReusableSleep {
    #[cfg(test)]
    pub(crate) fn is_armed(&self) -> bool {
        self.sleep.is_some()
    }

    #[cfg(test)]
    pub(crate) fn sleep_addr(&self) -> Option<usize> {
        self.sleep
            .as_ref()
            .map(|(_, s)| s.as_ref().get_ref() as *const Sleep as usize)
    }

    pub(crate) fn poll_until(&mut self, deadline: Instant, cx: &mut Context<'_>) -> Poll<()> {
        if Instant::now() >= deadline {
            return Poll::Ready(());
        }
        let runtime_id = tokio::runtime::Handle::current().id();
        if self.sleep.as_ref().is_some_and(|(id, _)| *id != runtime_id) {
            self.sleep = None;
        }
        let (_, sleep) = self
            .sleep
            .get_or_insert_with(|| (runtime_id, Box::pin(tokio::time::sleep_until(deadline))));
        if sleep.deadline() != deadline {
            sleep.as_mut().reset(deadline);
        }
        sleep.as_mut().poll(cx)
    }
}

/// Reusable linger timer shared by [`crate::batching::Batcher`] and [`crate::producer::Producer`].
///
/// Tracks the logical deadline separately from the Tokio timer wheel so records arriving before
/// the deadline never reset a `Sleep` unnecessarily.
pub(crate) struct Linger {
    duration: Duration,
    deadline: Option<Instant>,
    sleep: ReusableSleep,
}

impl Linger {
    pub(crate) fn new(duration: Duration) -> Self {
        Self {
            duration,
            deadline: None,
            sleep: ReusableSleep::default(),
        }
    }

    pub(crate) fn duration(&self) -> Duration {
        self.duration
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.duration.is_zero()
    }

    pub(crate) fn arm_now(&mut self) {
        if !self.duration.is_zero() {
            self.deadline = Instant::now().checked_add(self.duration);
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.deadline = None;
    }

    pub(crate) fn elapsed(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    pub(crate) fn poll_sleep(&mut self, cx: &mut Context<'_>) -> bool {
        self.deadline
            .is_some_and(|dl| self.sleep.poll_until(dl, cx).is_ready())
    }

    pub(crate) fn is_armed(&self) -> bool {
        self.deadline.is_some()
    }

    pub(crate) async fn wait(&mut self) {
        std::future::poll_fn(|cx| {
            if self.poll_sleep(cx) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}
