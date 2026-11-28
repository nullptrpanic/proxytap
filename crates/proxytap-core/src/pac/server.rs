use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONNECTION, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use proxytap_logger::{LoggerEntry, debug, info, warn};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::PacError;

const PAC_CONTENT_TYPE: &str = "application/x-ns-proxy-autoconfig";
const PAC_CONN_TIMEOUT: Duration = Duration::from_secs(10);

pub struct PacServer {
    local_addr: SocketAddr,
    script: Arc<RwLock<String>>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl PacServer {
    pub async fn start(port: u16, initial_pac: String) -> Result<Self, PacError> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let local_addr = listener.local_addr()?;
        let script = Arc::new(RwLock::new(initial_pac));
        let script_ref = Arc::clone(&script);
        let cancel = CancellationToken::new();
        let child_cancel = cancel.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = child_cancel.cancelled() => break,
                    accept = listener.accept() => {
                        match accept {
                            Ok((stream, _peer)) => {
                                let script_clone = Arc::clone(&script_ref);
                                let conn_cancel = child_cancel.clone();
                                tokio::spawn(async move {
                                    let io = TokioIo::new(stream);
                                    let svc = service_fn(move |req: Request<Incoming>| {
                                        let script_clone = Arc::clone(&script_clone);
                                        async move { handle_request(req, &script_clone) }
                                    });
                                    // Disable HTTP/1.1 keep-alive and enforce a bounded timeout so
                                    // system PAC fetchers never leave idle sockets open in `proxytap-app`.
                                    let conn = http1::Builder::new()
                                        .keep_alive(false)
                                        .serve_connection(io, svc);
                                    tokio::select! {
                                        _ = conn_cancel.cancelled() => {}
                                        timed = tokio::time::timeout(PAC_CONN_TIMEOUT, conn) => {
                                            match timed {
                                                Ok(Ok(())) => {}
                                                Ok(Err(err)) => {
                                                    let entry = LoggerEntry::new().with_error(err);
                                                    debug!(entry = entry, "pac connection error");
                                                }
                                                Err(_) => {
                                                    debug!("pac connection timed out");
                                                }
                                            }
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                let entry = LoggerEntry::new().with_error(err);
                                warn!(entry = entry, "pac accept error");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
        });

        let entry = LoggerEntry::new().with_entry("addr", local_addr.to_string());
        info!(entry = entry, "pac server listening");

        Ok(Self {
            local_addr,
            script,
            cancel,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn update_pac(&self, pac: String) {
        if let Ok(mut guard) = self.script.write() {
            *guard = pac;
        }
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
        let entry = LoggerEntry::new().with_entry("addr", self.local_addr.to_string());
        info!(entry = entry, "pac server stopped");
    }
}

fn handle_request(
    req: Request<Incoming>,
    script: &Arc<RwLock<String>>,
) -> Result<Response<Full<Bytes>>, hyper::http::Error> {
    if req.method() == Method::GET && req.uri().path() == "/proxy.pac" {
        let body = script.read().map(|g| g.clone()).unwrap_or_default();
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, PAC_CONTENT_TYPE)
            .header("Cache-Control", "no-store")
            .header(CONNECTION, "close")
            .body(Full::new(Bytes::from(body)));
    }
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(CONNECTION, "close")
        .body(Full::new(Bytes::from_static(b"Not Found")))
}
