//! Spans for work that happened before this process heard of it: a call another
//! process made and reported afterwards, or a job whose start was only known
//! once it finished.
//!
//! tracing-opentelemetry stamps a span's start when it is created and its end
//! when it is last exited, and has no way to set either. So
//! [`set_span_times`] puts the real times on the span as two attributes, and
//! [`SpanTimes`], wrapped round the export processor by `init`, moves them into
//! the exported span's start and end and drops the attributes. Everything else
//! about the span (its parent, its fields, its events, the span-metrics layer)
//! goes the ordinary `tracing` way.
//!
//! Events recorded on such a span (its log lines) happen now, after the end it
//! is given, so [`SpanTimes`] moves any event outside the span's new interval to
//! its end. Child spans are not touched: give each its own times.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opentelemetry::{Key, Value};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{Span, SpanData, SpanProcessor};
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

/// The span attribute carrying the start [`set_span_times`] gave, in Unix nanoseconds.
pub(crate) const START_ATTR: &str = "hs.span.start_time_unix_nano";
/// The span attribute carrying the end [`set_span_times`] gave, in Unix nanoseconds.
pub(crate) const END_ATTR: &str = "hs.span.end_time_unix_nano";

fn unix_nanos(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

fn from_unix_nanos(n: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(u64::try_from(n).unwrap_or(0))
}

/// Export `span` as running from `start` to `end` rather than from its creation
/// to its close. An `end` before `start` is taken as `start` (an instant).
/// A no-op on a disabled span.
pub(crate) fn set_span_times(span: &tracing::Span, start: SystemTime, end: SystemTime) {
    if span.is_disabled() {
        return;
    }
    span.set_attribute(START_ATTR, unix_nanos(start));
    span.set_attribute(END_ATTR, unix_nanos(end.max(start)));
}

/// A [`SpanProcessor`] that applies [`set_span_times`] before handing each
/// finished span to the processor it wraps.
#[derive(Debug)]
pub(crate) struct SpanTimes<P>(pub(crate) P);

impl<P: SpanProcessor> SpanProcessor for SpanTimes<P> {
    fn on_start(&self, span: &mut Span, cx: &opentelemetry::Context) {
        self.0.on_start(span, cx);
    }

    fn on_end(&self, mut span: SpanData) {
        retime(&mut span);
        self.0.on_end(span);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.0.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.0.set_resource(resource);
    }
}

/// Move a span carrying [`START_ATTR`] / [`END_ATTR`] to those times; anything
/// else is left as it is.
fn retime(span: &mut SpanData) {
    let (start_key, end_key) = (Key::from_static_str(START_ATTR), Key::from_static_str(END_ATTR));
    let (mut start, mut end) = (None, None);
    for kv in &span.attributes {
        if let Value::I64(n) = kv.value {
            if kv.key == start_key {
                start = Some(n);
            } else if kv.key == end_key {
                end = Some(n);
            }
        }
    }
    let Some(start) = start else { return };
    let start = from_unix_nanos(start);
    let end = end.map(from_unix_nanos).unwrap_or(start).max(start);
    span.attributes.retain(|kv| kv.key != start_key && kv.key != end_key);
    span.start_time = start;
    span.end_time = end;
    for event in span.events.events.iter_mut() {
        if event.timestamp < start || event.timestamp > end {
            event.timestamp = end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otel::test_export;
    use opentelemetry::trace::SpanKind;

    fn attr<'a>(s: &'a SpanData, k: &str) -> Option<&'a Value> {
        s.attributes.iter().find(|kv| kv.key.as_str() == k).map(|kv| &kv.value)
    }

    #[test]
    fn a_span_given_times_is_exported_with_them_and_its_events_inside() {
        let export = test_export::install("info");
        let start = SystemTime::now() - Duration::from_secs(3600);
        let end = start + Duration::from_secs(90);
        let parent = tracing::info_span!("handler");
        parent.in_scope(|| {
            let job = tracing::info_span!("job", job.outcome = "succeeded");
            set_span_times(&job, start, end);
            tracing::info!(parent: &job, "job finished");
        });
        drop(parent);
        let spans = export.finished();
        let job = spans.iter().find(|s| s.name == "job").expect("job exported");
        let handler = spans.iter().find(|s| s.name == "handler").expect("handler exported");
        assert_eq!(job.start_time, start);
        assert_eq!(job.end_time, end);
        assert_eq!(job.parent_span_id, handler.span_context.span_id(), "parented as usual");
        assert!(attr(job, START_ATTR).is_none() && attr(job, END_ATTR).is_none(), "markers dropped");
        assert!(attr(job, "job.outcome").is_some(), "its own fields kept");
        assert!(!job.events.events.is_empty());
        assert!(job.events.events.iter().all(|e| e.timestamp == end), "events moved to the end");
        assert!(handler.start_time > end, "an ordinary span keeps its own times");
    }

    #[test]
    fn an_end_before_the_start_is_an_instant() {
        let export = test_export::install("info");
        let start = SystemTime::now() - Duration::from_secs(60);
        let s = tracing::info_span!("backwards");
        set_span_times(&s, start, start - Duration::from_secs(5));
        drop(s);
        let spans = export.finished();
        let s = spans.iter().find(|s| s.name == "backwards").unwrap();
        assert_eq!((s.start_time, s.end_time), (start, start));
    }

    #[cfg(feature = "genai")]
    #[test]
    fn a_reported_genai_call_is_exported_at_the_reporters_times() {
        use crate::genai::{operation, provider, record_completed, Reported, Usage};
        let export = test_export::install("info");
        let at = SystemTime::now() - Duration::from_secs(300);
        let mut call = Reported::new(operation::CHAT, provider::ANTHROPIC, "claude-x", "worker.turn", at);
        call.duration = Some(Duration::from_millis(4500));
        call.result = Some("ok");
        let job = tracing::info_span!("job");
        job.in_scope(|| {
            record_completed(
                &call,
                &Usage { input_tokens: Some(100), output_tokens: Some(9), cache_read_input_tokens: Some(80), ..Default::default() },
            )
        });
        drop(job);
        let spans = export.finished();
        let g = spans.iter().find(|s| s.name == "chat claude-x").expect("gen_ai span exported");
        let job = spans.iter().find(|s| s.name == "job").unwrap();
        assert_eq!(g.parent_span_id, job.span_context.span_id(), "a child of the current span");
        assert_eq!(g.span_kind, SpanKind::Client);
        assert_eq!((g.start_time, g.end_time), (at, at + Duration::from_millis(4500)));
        assert_eq!(attr(g, "hs.gen_ai.reported"), Some(&Value::Bool(true)));
        assert_eq!(attr(g, "gen_ai.usage.cache_read.input_tokens"), Some(&Value::I64(80)));
        assert_eq!(attr(g, "hs.gen_ai.duration_s"), Some(&Value::F64(4.5)));
        assert_eq!(attr(g, "hs.gen_ai.result").map(|v| v.as_str().to_string()), Some("ok".into()));
        assert!(g.events.events.iter().any(|e| e.name == "gen_ai call reported"), "{:?}", g.events);
    }
}
