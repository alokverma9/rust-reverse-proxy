//! Effective timeout resolution and streaming body idle/total timeout enforcement.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;
use thiserror::Error;
use tokio::time::{Instant, Sleep, sleep_until};

use crate::config::model::{TimeoutDefaults, TimeoutOverrides};

/// Resolved timeout policy for a single request (`route > upstream > defaults`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveTimeouts {
    /// TCP/TLS connect timeout.
    pub connect: Duration,
    /// Maximum wait for upstream response headers.
    pub response_header: Duration,
    /// Maximum idle gap between consecutive body frames.
    pub idle: Duration,
    /// Optional overall deadline for the entire request/response exchange.
    pub total: Option<Duration>,
}

impl EffectiveTimeouts {
    /// Resolve effective timeouts from global defaults, upstream overrides, and
    /// route overrides (`route > upstream > defaults`).
    #[must_use]
    pub fn resolve(
        defaults: &TimeoutDefaults,
        upstream: &TimeoutOverrides,
        route: &TimeoutOverrides,
    ) -> Self {
        Self {
            connect: route
                .connect
                .or(upstream.connect)
                .unwrap_or(defaults.connect),
            response_header: route
                .response_header
                .or(upstream.response_header)
                .unwrap_or(defaults.response_header),
            idle: route.idle.or(upstream.idle).unwrap_or(defaults.idle),
            total: route.total.or(upstream.total).or(defaults.total),
        }
    }

    /// Build [`EffectiveTimeouts`] directly from [`TimeoutDefaults`].
    #[must_use]
    pub const fn from_defaults(defaults: &TimeoutDefaults) -> Self {
        Self {
            connect: defaults.connect,
            response_header: defaults.response_header,
            idle: defaults.idle,
            total: defaults.total,
        }
    }

    /// Compute the effective response-header timeout given an optional total deadline.
    #[must_use]
    pub fn response_header_budget(&self, total_deadline: Option<Instant>) -> Duration {
        match total_deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                self.response_header.min(remaining)
            }
            None => self.response_header,
        }
    }
}

/// Errors emitted by [`IdleTimeoutBody`].
#[derive(Debug, Error)]
pub enum TimeoutBodyError<E> {
    /// No frame arrived from the inner body within the configured idle timeout.
    #[error("body stream idle timeout exceeded")]
    IdleTimeout,

    /// The overall request total timeout elapsed while streaming the body.
    #[error("request total timeout exceeded")]
    TotalTimeout,

    /// Underlying body stream error.
    #[error(transparent)]
    Inner(#[from] E),
}

pin_project! {
    /// Streaming [`Body`] wrapper that enforces an idle timeout between frames
    /// and an optional total deadline across the entire stream.
    pub struct IdleTimeoutBody<B> {
        #[pin]
        inner: B,
        idle_timeout: Duration,
        #[pin]
        idle_sleep: Sleep,
        #[pin]
        total_sleep: Option<Sleep>,
    }
}

impl<B> IdleTimeoutBody<B> {
    /// Wrap `inner` with per-frame `idle_timeout` and optional `total_deadline`.
    #[must_use]
    pub fn new(inner: B, idle_timeout: Duration, total_deadline: Option<Instant>) -> Self {
        let now = Instant::now();
        Self {
            inner,
            idle_timeout,
            idle_sleep: sleep_until(now + idle_timeout),
            total_sleep: total_deadline.map(sleep_until),
        }
    }
}

impl<B> Body for IdleTimeoutBody<B>
where
    B: Body,
{
    type Data = B::Data;
    type Error = TimeoutBodyError<B::Error>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();

        if let Some(total_sleep) = this.total_sleep.as_pin_mut()
            && total_sleep.poll(cx).is_ready()
        {
            return Poll::Ready(Some(Err(TimeoutBodyError::TotalTimeout)));
        }

        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.idle_sleep
                    .as_mut()
                    .reset(Instant::now() + *this.idle_timeout);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(TimeoutBodyError::Inner(err)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if this.idle_sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Some(Err(TimeoutBodyError::IdleTimeout)));
                }
                Poll::Pending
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

    use bytes::Bytes;
    use http_body_util::BodyExt;

    use super::*;

    type ScriptedChunk = Poll<Option<Result<Frame<Bytes>, &'static str>>>;

    struct ScriptedBody {
        chunks: VecDeque<ScriptedChunk>,
    }

    impl Body for ScriptedBody {
        type Data = Bytes;
        type Error = &'static str;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            self.chunks.pop_front().unwrap_or(Poll::Pending)
        }
    }

    #[test]
    fn resolves_timeouts_with_route_over_upstream_over_defaults() {
        let defaults = TimeoutDefaults::default();
        let upstream = TimeoutOverrides {
            connect: Some(Duration::from_secs(5)),
            response_header: Some(Duration::from_secs(15)),
            idle: None,
            total: Some(Duration::from_secs(45)),
        };
        let route = TimeoutOverrides {
            connect: None,
            response_header: Some(Duration::from_secs(7)),
            idle: Some(Duration::from_secs(12)),
            total: None,
        };

        let resolved = EffectiveTimeouts::resolve(&defaults, &upstream, &route);
        assert_eq!(resolved.connect, Duration::from_secs(5));
        assert_eq!(resolved.response_header, Duration::from_secs(7));
        assert_eq!(resolved.idle, Duration::from_secs(12));
        assert_eq!(resolved.total, Some(Duration::from_secs(45)));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timeout_fires_when_no_frame_arrives() {
        let inner = ScriptedBody {
            chunks: VecDeque::from([Poll::Pending]),
        };
        let body = IdleTimeoutBody::new(inner, Duration::from_secs(5), None);

        let task = tokio::spawn(async move {
            tokio::pin!(body);
            body.frame().await
        });
        tokio::time::advance(Duration::from_secs(5)).await;

        let res = task.await.unwrap().expect("expected error frame");
        assert!(matches!(res, Err(TimeoutBodyError::IdleTimeout)));
    }

    #[tokio::test(start_paused = true)]
    async fn total_timeout_fires_across_stream() {
        let inner = ScriptedBody {
            chunks: VecDeque::from([Poll::Pending]),
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        let body = IdleTimeoutBody::new(inner, Duration::from_secs(10), Some(deadline));

        let task = tokio::spawn(async move {
            tokio::pin!(body);
            body.frame().await
        });
        tokio::time::advance(Duration::from_secs(3)).await;

        let res = task.await.unwrap().expect("expected error frame");
        assert!(matches!(res, Err(TimeoutBodyError::TotalTimeout)));
    }
}
