use super::{HttpConnFilter, HttpFilter, TcpFilter, TcpSelection, TimeSort};
use proxytap_traffic::{
    HttpExchangeSummary, HttpKind, TcpConnectionSnapshot, TcpGroupSnapshot, TcpProtocol,
};

pub(super) fn filtered_tcp_groups(
    groups: &[TcpGroupSnapshot],
    query: &str,
    filter: TcpFilter,
    conn: Option<u64>,
    sort: TimeSort,
) -> Vec<TcpGroupSnapshot> {
    let q = query.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for g in groups {
        let mut candidate = if conn.is_some() || filter == TcpFilter::Errors {
            let connections: Vec<_> = g
                .connections
                .iter()
                .filter(|c| {
                    conn.is_none_or(|id| id == c.conn_id)
                        && (filter != TcpFilter::Errors || c.error.is_some())
                })
                .cloned()
                .collect();
            if connections.is_empty() {
                continue;
            }
            TcpGroupSnapshot::from_connections(g.group_addr.clone(), g.dest_port, connections)
        } else {
            let matches_chip = match filter {
                TcpFilter::All | TcpFilter::Errors => true,
                TcpFilter::Active => g.active_count > 0,
                TcpFilter::Tls => g.connections.iter().any(|c| c.protocol == TcpProtocol::Tls),
                TcpFilter::WithHttp => g
                    .connections
                    .iter()
                    .any(|c| c.protocol == TcpProtocol::Http || c.http_count > 0),
                TcpFilter::OtherPorts => g
                    .connections
                    .iter()
                    .any(|c| !matches!(c.protocol, TcpProtocol::Tls | TcpProtocol::Http)),
            };
            if !matches_chip {
                continue;
            }
            g.clone()
        };

        if !q.is_empty() {
            let matches_query = candidate.group_key.to_ascii_lowercase().contains(&q)
                || candidate
                    .domains
                    .iter()
                    .any(|d| d.to_ascii_lowercase().contains(&q))
                || candidate.connections.iter().any(|c| {
                    c.dest_host.to_ascii_lowercase().contains(&q)
                        || c.protocol.label().to_ascii_lowercase().contains(&q)
                        || c.route.as_str().to_ascii_lowercase().contains(&q)
                        || c.error
                            .as_deref()
                            .is_some_and(|e| e.to_ascii_lowercase().contains(&q))
                        || c.process
                            .as_ref()
                            .is_some_and(|p| p.name.to_ascii_lowercase().contains(&q))
                });
            if !matches_query {
                continue;
            }
        }
        candidate
            .connections
            .sort_by_key(|c| (c.started_at_ms, c.conn_id));
        if sort == TimeSort::Desc {
            candidate.connections.reverse();
        }
        out.push(candidate);
    }
    out.sort_by(|a, b| {
        // Connections are already sorted within each group.
        let latest = |group: &TcpGroupSnapshot| {
            match sort {
                TimeSort::Asc => group.connections.last(),
                TimeSort::Desc => group.connections.first(),
            }
            .map_or(0, |c| c.started_at_ms)
        };
        let (a_ts, b_ts) = (latest(a), latest(b));
        match sort {
            TimeSort::Desc => b_ts.cmp(&a_ts).then_with(|| a.group_key.cmp(&b.group_key)),
            TimeSort::Asc => a_ts.cmp(&b_ts).then_with(|| a.group_key.cmp(&b.group_key)),
        }
    });
    out
}

pub(super) fn filtered_http_exchanges(
    exchanges: &[HttpExchangeSummary],
    query: &str,
    filter: HttpFilter,
    conn: Option<&HttpConnFilter>,
    sort: TimeSort,
) -> Vec<HttpExchangeSummary> {
    let q = query.trim().to_ascii_lowercase();
    let mut out: Vec<HttpExchangeSummary> = exchanges
        .iter()
        .filter(|ex| {
            if let Some(flt) = conn
                && !flt.matches(ex.conn_id)
            {
                return false;
            }
            match filter {
                HttpFilter::All => true,
                HttpFilter::Json => ex
                    .content_type
                    .as_deref()
                    .is_some_and(|ct| ct.to_ascii_lowercase().contains("json")),
                HttpFilter::Sse => ex.kind == HttpKind::Sse,
                HttpFilter::WebSocket => ex.kind == HttpKind::WebSocket,
                HttpFilter::NetworkErrors => ex.has_network_error(),
                HttpFilter::Errors => ex.has_error(),
            }
        })
        .filter(|ex| {
            if q.is_empty() {
                return true;
            }
            ex.full_url().to_ascii_lowercase().contains(&q)
                || ex.method.to_ascii_lowercase().contains(&q)
                || ex.protocol.to_ascii_lowercase().contains(&q)
                || ex.status.is_some_and(|s| s.to_string().contains(&q))
                || ex
                    .error
                    .as_deref()
                    .is_some_and(|e| e.to_ascii_lowercase().contains(&q))
                || ex
                    .process
                    .as_ref()
                    .is_some_and(|p| p.name.to_ascii_lowercase().contains(&q))
        })
        .cloned()
        .collect();
    out.sort_by_key(|ex| (ex.started_at_ms, ex.id));
    if sort == TimeSort::Desc {
        out.reverse();
    }
    out
}

pub(super) fn selected_http(
    exchanges: &[HttpExchangeSummary],
    id: Option<u64>,
) -> Option<&HttpExchangeSummary> {
    id.and_then(|id| exchanges.iter().find(|e| e.id == id))
        .or_else(|| exchanges.first())
}

pub(super) fn selected_tcp<'a>(
    groups: &'a [TcpGroupSnapshot],
    selection: Option<&TcpSelection>,
) -> Option<(&'a TcpGroupSnapshot, Option<&'a TcpConnectionSnapshot>)> {
    let found = match selection {
        Some(TcpSelection::Group(key)) => groups
            .iter()
            .find(|g| &g.group_key == key)
            .map(|g| (g, None)),
        Some(TcpSelection::Conn { group_key, conn_id }) => {
            // DNS can move a connection to a different group after selection.
            let find = |g: &'a TcpGroupSnapshot| {
                g.connections
                    .iter()
                    .find(|c| c.conn_id == *conn_id)
                    .map(|c| (g, Some(c)))
            };
            groups
                .iter()
                .find(|g| &g.group_key == group_key)
                .and_then(find)
                .or_else(|| groups.iter().find_map(find))
        }
        None => None,
    };
    found.or_else(|| groups.first().map(|g| (g, None)))
}
