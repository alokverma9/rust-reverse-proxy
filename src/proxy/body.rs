//! Response body wrapper that observes stream completion, errors, and drops.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Buf;
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;

/// Lifecycle observer invoked once when an [`ObservedBody`] finishes, errors,
/// or is dropped before completion.
pub trait BodyObserver: Send {
    /// Called once when the body stream reaches end-of-stream cleanly.
    fn on_complete(self, bytes_sent: u64);

    /// Called once when the body stream yields an error.
    fn on_error(self, error: &dyn fmt::Display, bytes_sent: u64);

    /// Called once when the body is dropped before reaching end-of-stream.
    fn on_cancel(self, bytes_sent: u64);
}

pin_project! {
    /// Streaming [`Body`] wrapper that guarantees exactly one lifecycle hook
    /// (`on_complete`, `on_error`, or `on_cancel`) is called.
    pub struct ObservedBody<B: Body, O: BodyObserver> {
        #[pin]
        inner: B,
        observer: Option<O>,
        bytes_sent: u64,
    }

    impl<B: Body, O: BodyObserver> PinnedDrop for ObservedBody<B, O> {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            if let Some(observer) = this.observer.take() {
                if this.inner.is_end_stream() {
                    observer.on_complete(*this.bytes_sent);
                } else {
                    observer.on_cancel(*this.bytes_sent);
                }
            }
        }
    }
}

impl<B: Body, O: BodyObserver> ObservedBody<B, O> {
    /// Wrap `inner` with `observer`.
    #[must_use]
    pub fn new(inner: B, observer: O) -> Self {
        Self {
            inner,
            observer: Some(observer),
            bytes_sent: 0,
        }
    }
}

impl<B, O> Body for ObservedBody<B, O>
where
    B: Body,
    B::Data: bytes::Buf,
    B::Error: fmt::Display,
    O: BodyObserver,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                if let Some(observer) = this.observer.take() {
                    observer.on_complete(*this.bytes_sent);
                }
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    *this.bytes_sent = this
                        .bytes_sent
                        .saturating_add(u64::try_from(data.remaining()).unwrap_or(u64::MAX));
                }
                if this.inner.is_end_stream()
                    && let Some(observer) = this.observer.take()
                {
                    observer.on_complete(*this.bytes_sent);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                if let Some(observer) = this.observer.take() {
                    observer.on_error(&err, *this.bytes_sent);
                }
                Poll::Ready(Some(Err(err)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty, Full};

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Event {
        Complete(u64),
        Error(u64),
        Cancel(u64),
    }

    struct RecordingObserver {
        events: Arc<Mutex<Vec<Event>>>,
    }

    impl BodyObserver for RecordingObserver {
        fn on_complete(self, bytes_sent: u64) {
            self.events
                .lock()
                .unwrap()
                .push(Event::Complete(bytes_sent));
        }

        fn on_error(self, _error: &dyn fmt::Display, bytes_sent: u64) {
            self.events.lock().unwrap().push(Event::Error(bytes_sent));
        }

        fn on_cancel(self, bytes_sent: u64) {
            self.events.lock().unwrap().push(Event::Cancel(bytes_sent));
        }
    }

    #[tokio::test]
    async fn invokes_on_complete_once_for_full_body() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let body = ObservedBody::new(
            Full::new(Bytes::from_static(b"hello")),
            RecordingObserver {
                events: Arc::clone(&events),
            },
        );

        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected.as_ref(), b"hello");
        assert_eq!(*events.lock().unwrap(), vec![Event::Complete(5)]);
    }

    #[tokio::test]
    async fn invokes_on_complete_once_for_empty_body() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let body = ObservedBody::new(
            Empty::<Bytes>::new(),
            RecordingObserver {
                events: Arc::clone(&events),
            },
        );

        let collected = body.collect().await.unwrap().to_bytes();
        assert!(collected.is_empty());
        assert_eq!(*events.lock().unwrap(), vec![Event::Complete(0)]);
    }

    #[tokio::test]
    async fn invokes_on_cancel_when_dropped_mid_stream() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let chunks: Vec<Result<Frame<Bytes>, std::io::Error>> = vec![
            Ok(Frame::data(Bytes::from_static(b"chunk1"))),
            Ok(Frame::data(Bytes::from_static(b"chunk2"))),
        ];
        let mut body = ObservedBody::new(
            VecBody::from(chunks),
            RecordingObserver {
                events: Arc::clone(&events),
            },
        );

        let first = body.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap().as_ref(), b"chunk1");
        drop(body);

        assert_eq!(*events.lock().unwrap(), vec![Event::Cancel(6)]);
    }

    #[tokio::test]
    async fn invokes_on_error_once_on_stream_failure() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let chunks: Vec<Result<Frame<Bytes>, std::io::Error>> = vec![
            Ok(Frame::data(Bytes::from_static(b"ok"))),
            Err(std::io::Error::other("boom")),
        ];
        let mut body = ObservedBody::new(
            VecBody::from(chunks),
            RecordingObserver {
                events: Arc::clone(&events),
            },
        );

        let _ = body.frame().await.unwrap().unwrap();
        let err = body.frame().await.unwrap().unwrap_err();
        assert_eq!(err.to_string(), "boom");
        drop(body);

        assert_eq!(*events.lock().unwrap(), vec![Event::Error(2)]);
    }

    struct VecBody {
        items: VecDeque<Result<Frame<Bytes>, std::io::Error>>,
    }

    impl From<Vec<Result<Frame<Bytes>, std::io::Error>>> for VecBody {
        fn from(items: Vec<Result<Frame<Bytes>, std::io::Error>>) -> Self {
            Self {
                items: items.into(),
            }
        }
    }

    impl Body for VecBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.items.pop_front())
        }
    }
}
