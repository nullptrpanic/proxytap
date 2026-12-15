//! A recorded HTTP request owns its completion until it hands off to a body or upgrade.
use std::sync::{Arc, atomic::AtomicBool};

use hyper::{
    StatusCode, Version,
    http::{request, response},
};
use proxytap_mitm::HttpRequestPolicy;
use proxytap_traffic::{
    HeaderRewriteRecord, HttpAction, HttpKind, HttpRewriteSummary, TrafficEvent, TrafficReporter,
    now_unix_ms,
};

use super::body_rewrite::BodyRewriteResult;
use super::telemetry_body::{
    LiveAuthGate, ProxyBody, TelemetryBody, estimate_header_bytes, estimate_header_pair_bytes,
    has_content_encoding, headers_to_pairs,
};

pub(super) struct RequestTarget<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub path: String,
}

struct Recording {
    conn_id: u64,
    id: u64,
    reporter: TrafficReporter,
    protocol: &'static str,
    started_at_ms: i64,
    gap: Arc<AtomicBool>,
    cancel_error: &'static str,
}

impl Recording {
    fn emit(&self, action: HttpAction, rewrite: Option<Box<HttpRewriteSummary>>) {
        self.reporter
            .emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id: self.conn_id,
                action,
                rewrite,
            });
    }

    fn finish(&self, aborted: bool, error: Option<String>) {
        self.emit(
            HttpAction::ResponseFinished {
                exchange_id: self.id,
                timestamp_ms: now_unix_ms(),
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted,
                error,
            },
            None,
        );
    }
}

#[derive(Default)]
pub(super) struct Exchange(Option<Recording>);

impl Exchange {
    pub(super) fn begin(
        telemetry: Option<&(u64, TrafficReporter)>,
        id: u64,
        req: &request::Parts,
        target: RequestTarget<'_>,
        plan: &HttpRequestPolicy,
        request_changes: Vec<HeaderRewriteRecord>,
        body: BodyRewriteResult,
    ) -> (Self, ProxyBody) {
        let Some((conn_id, reporter)) = telemetry.filter(|(_, r)| r.is_recording()) else {
            return (Self(None), body.body);
        };
        let started_at_ms = now_unix_ms();
        let h2 = req.version == Version::HTTP_2;
        let protocol = if h2 { "HTTP/2" } else { "HTTP/1.1" };
        let mut headers = headers_to_pairs(&req.headers);
        if h2
            && let Some(authority) = req.uri.authority()
            && !req.headers.contains_key(hyper::header::HOST)
        {
            headers.insert(0, ("host".to_string(), authority.to_string()));
        }
        let header_bytes = if h2 {
            estimate_header_pair_bytes(&headers)
        } else {
            estimate_header_bytes(&req.headers)
        };
        let summary = HttpRewriteSummary {
            matched_rule_name: plan.matched_rule_name.clone(),
            matched_rule_url: plan.matched_url_rule_pattern.clone(),
            request_changes,
            request_body_changes: body.records,
            request_body_skip_reason: body.skip_reason,
            ..Default::default()
        };
        let started = reporter.try_emit(TrafficEvent::HttpDirectAction {
            conn_id: *conn_id,
            action: HttpAction::RequestStarted {
                exchange_id: id,
                stream_id: None,
                method: req.method.to_string(),
                scheme: target.scheme.to_string(),
                host: target.host.to_string(),
                port: target.port,
                path: target.path,
                protocol: protocol.to_string(),
                headers,
                header_bytes,
                timestamp_ms: started_at_ms,
            },
            rewrite: (!summary.is_empty()).then(|| Box::new(summary)),
        });
        let recording = started.then(|| Recording {
            conn_id: *conn_id,
            id,
            reporter: reporter.clone(),
            protocol,
            started_at_ms,
            gap: Arc::new(AtomicBool::new(false)),
            cancel_error: "request aborted before upstream response",
        });
        (Self(recording), body.body)
    }

    pub(super) fn wrap_request(
        &self,
        body: ProxyBody,
        gate: Option<Arc<LiveAuthGate>>,
    ) -> ProxyBody {
        let Some(r) = &self.0 else { return body };
        TelemetryBody::request(
            body,
            r.conn_id,
            r.id,
            r.reporter.clone(),
            r.gap.clone(),
            gate,
        )
    }

    pub(super) fn response_started(
        &mut self,
        parts: &response::Parts,
        kind: HttpKind,
        plan: &HttpRequestPolicy,
        response_changes: Vec<HeaderRewriteRecord>,
        body: BodyRewriteResult,
        authorized: bool,
    ) -> ProxyBody {
        if !authorized {
            // Drop the outstanding request without sending any response metadata.
            *self = Self(None);
        }
        if let Some(r) = &mut self.0 {
            if parts.status == StatusCode::SWITCHING_PROTOCOLS {
                r.cancel_error = "WebSocket upgrade failed or cancelled";
            }
            let summary = HttpRewriteSummary {
                matched_rule_name: plan.matched_rule_name.clone(),
                matched_rule_url: plan.matched_url_rule_pattern.clone(),
                response_changes,
                response_body_changes: body.records,
                response_body_skip_reason: body.skip_reason,
                ..Default::default()
            };
            let protocol = if kind == HttpKind::WebSocket && r.protocol == "HTTP/1.1" {
                "WebSocket"
            } else {
                r.protocol
            };
            r.emit(
                HttpAction::ResponseStarted {
                    exchange_id: r.id,
                    status: parts.status.as_u16(),
                    status_text: parts.status.canonical_reason().unwrap_or("").to_string(),
                    protocol: protocol.to_string(),
                    headers: headers_to_pairs(&parts.headers),
                    header_bytes: estimate_header_bytes(&parts.headers),
                    kind,
                    timestamp_ms: now_unix_ms(),
                },
                (!summary.is_empty()).then(|| Box::new(summary)),
            );
        }
        body.body
    }

    pub(super) fn into_response(
        mut self,
        body: ProxyBody,
        kind: HttpKind,
        headers: &hyper::HeaderMap,
        gate: Option<Arc<LiveAuthGate>>,
    ) -> ProxyBody {
        let Some(r) = self.0.take() else { return body };
        TelemetryBody::response(
            body,
            r.conn_id,
            r.id,
            r.reporter,
            r.started_at_ms,
            kind,
            has_content_encoding(headers),
            r.gap,
            gate,
        )
    }

    // The bridge borrows the reporter and keeps the guard until the tunnel closes.
    pub(super) fn upgrade_telemetry(&self) -> Option<(u64, u64, &TrafficReporter)> {
        self.0.as_ref().map(|r| (r.conn_id, r.id, &r.reporter))
    }

    pub(super) fn finish_upgrade(mut self, aborted: bool, gap: bool) {
        if let Some(r) = self.0.take() {
            r.finish(
                aborted || gap,
                aborted.then(|| "upgraded tunnel closed abnormally".into()),
            );
        }
    }

    pub(super) fn bad_gateway(mut self, error: String) {
        if let Some(r) = self.0.take() {
            r.emit(
                HttpAction::ResponseStarted {
                    exchange_id: r.id,
                    status: StatusCode::BAD_GATEWAY.as_u16(),
                    status_text: "Bad Gateway".to_string(),
                    protocol: r.protocol.to_string(),
                    headers: Vec::new(),
                    header_bytes: 0,
                    kind: HttpKind::Http,
                    timestamp_ms: now_unix_ms(),
                },
                None,
            );
            r.finish(true, Some(error));
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if let Some(r) = self.0.take() {
            r.finish(true, Some(r.cancel_error.into()));
        }
    }
}
