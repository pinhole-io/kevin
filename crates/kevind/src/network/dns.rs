use super::target::{host_nameservers, validate_compressed_target};
use super::*;

/// Spawns bounded UDP and TCP DNS forwarders on `udp_socket` and `tcp_listener` (`100.64.0.1:5353`),
/// inspecting every `A` and `AAAA` record in responses and returning `REFUSED` if any resolved IP
/// matches [`is_blocked_destination`] (DNS-rebinding SSRF defense).
pub fn spawn_dns_forwarder(
    udp_socket: UdpSocket,
    tcp_listener: TcpListener,
    upstream_proxy: Option<Arc<UpstreamProxy>>,
    explicit_nameservers: Option<Vec<SocketAddr>>,
) -> ProxyForwarderHandle {
    let cancel = CancellationToken::new();
    spawn_dns_forwarder_with_cancel(
        udp_socket,
        tcp_listener,
        upstream_proxy,
        explicit_nameservers,
        cancel.clone(),
    );
    ProxyForwarderHandle { cancel }
}

pub(crate) fn spawn_dns_forwarder_with_cancel(
    udp_socket: UdpSocket,
    tcp_listener: TcpListener,
    upstream_proxy: Option<Arc<UpstreamProxy>>,
    explicit_nameservers: Option<Vec<SocketAddr>>,
    cancel: CancellationToken,
) {
    let sem = Arc::new(Semaphore::new(MAX_DNS_CONNS_PER_SESSION));
    let udp = Arc::new(udp_socket);
    let nameservers = Arc::new(explicit_nameservers.unwrap_or_else(host_nameservers));

    // UDP DNS forwarder loop.
    {
        let udp_recv = Arc::clone(&udp);
        let sem = Arc::clone(&sem);
        let proxy = upstream_proxy.clone();
        let nameservers = Arc::clone(&nameservers);
        let udp_cancel = cancel.clone();
        tokio::spawn(async move {
            let mut buf = vec![0_u8; MAX_DNS_PACKET_BYTES];
            loop {
                tokio::select! {
                    () = udp_cancel.cancelled() => break,
                    recv_res = udp_recv.recv_from(&mut buf) => {
                        let Ok((len, peer)) = recv_res else {
                            break;
                        };
                        if len < DNS_HEADER_LEN {
                            continue;
                        }
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            continue;
                        };
                        let query = buf[..len].to_vec();
                        let udp_send = Arc::clone(&udp_recv);
                        let proxy = proxy.clone();
                        let nameservers = Arc::clone(&nameservers);
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(reply) = forward_dns_query(&query, proxy.as_deref(), &nameservers, false).await {
                                let _ = udp_send.send_to(&reply, peer).await;
                            }
                        });
                    }
                }
            }
        });
    }

    // TCP DNS forwarder loop (RFC 1035 §4.2.2 2-byte length-prefixed messages).
    {
        let tcp_cancel = cancel;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = tcp_cancel.cancelled() => break,
                    accepted = tcp_listener.accept() => {
                        let Ok((mut stream, _peer)) = accepted else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            continue;
                        };
                        let proxy = upstream_proxy.clone();
                        let nameservers = Arc::clone(&nameservers);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = timeout(DNS_UPSTREAM_TIMEOUT * 2, async {
                                // Process up to 8 pipelined queries per TCP connection.
                                for _ in 0..8 {
                                    let mut len_hdr = [0_u8; 2];
                                    if stream.read_exact(&mut len_hdr).await.is_err() {
                                        break;
                                    }
                                    let qlen = usize::from(u16::from_be_bytes(len_hdr));
                                    if !(DNS_HEADER_LEN..=MAX_DNS_PACKET_BYTES).contains(&qlen) {
                                        break;
                                    }
                                    let mut query = vec![0_u8; qlen];
                                    if stream.read_exact(&mut query).await.is_err() {
                                        break;
                                    }
                                    let Some(reply) = forward_dns_query(&query, proxy.as_deref(), &nameservers, true).await else {
                                        break;
                                    };
                                    let Ok(rlen) = u16::try_from(reply.len()) else {
                                        break;
                                    };
                                    if stream.write_all(&rlen.to_be_bytes()).await.is_err() {
                                        break;
                                    }
                                    if stream.write_all(&reply).await.is_err() {
                                        break;
                                    }
                                }
                            })
                            .await;
                        });
                    }
                }
            }
        });
    }
}

pub(super) async fn forward_dns_query(
    query: &[u8],
    proxy: Option<&UpstreamProxy>,
    nameservers: &[SocketAddr],
    prefer_tcp: bool,
) -> Option<Vec<u8>> {
    // Reject truncated packets or packets with QR=1 (not a query).
    if query.len() < DNS_HEADER_LEN || (query[2] & 0x80) != 0 {
        return None;
    }

    if let Some(upstream) = proxy {
        for dns_ip in ["1.1.1.1", "8.8.8.8"] {
            if let Ok(Ok(mut tcp)) = timeout(DNS_UPSTREAM_TIMEOUT, upstream.dial(dns_ip, 53)).await
                && let Ok(Some(resp)) =
                    timeout(DNS_UPSTREAM_TIMEOUT, dns_roundtrip_tcp(&mut tcp, query)).await
            {
                return Some(sanitize_dns_response(query, &resp));
            }
        }
        return Some(build_dns_refused(query));
    }

    for &ns in nameservers {
        if !prefer_tcp
            && let Ok(Some(resp)) =
                timeout(DNS_UPSTREAM_TIMEOUT, dns_roundtrip_udp(ns, query)).await
        {
            // Retry over TCP when the UDP response has the TC (truncated) bit set.
            if resp.len() >= DNS_HEADER_LEN && (resp[2] & 0x02) != 0 {
                if let Ok(Ok(mut tcp)) = timeout(DNS_UPSTREAM_TIMEOUT, TcpStream::connect(ns)).await
                    && let Ok(Some(tcp_resp)) =
                        timeout(DNS_UPSTREAM_TIMEOUT, dns_roundtrip_tcp(&mut tcp, query)).await
                {
                    return Some(sanitize_dns_response(query, &tcp_resp));
                }
            } else {
                return Some(sanitize_dns_response(query, &resp));
            }
        }
        if let Ok(Ok(mut tcp)) = timeout(DNS_UPSTREAM_TIMEOUT, TcpStream::connect(ns)).await
            && let Ok(Some(resp)) =
                timeout(DNS_UPSTREAM_TIMEOUT, dns_roundtrip_tcp(&mut tcp, query)).await
        {
            return Some(sanitize_dns_response(query, &resp));
        }
    }
    Some(build_dns_refused(query))
}

pub(super) async fn dns_roundtrip_udp(ns: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let bind_addr: SocketAddr = if ns.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    sock.connect(ns).await.ok()?;
    sock.send(query).await.ok()?;
    let mut resp = vec![0_u8; MAX_DNS_PACKET_BYTES];
    let n = sock.recv(&mut resp).await.ok()?;
    resp.truncate(n);
    Some(resp)
}

pub(super) async fn dns_roundtrip_tcp(stream: &mut TcpStream, query: &[u8]) -> Option<Vec<u8>> {
    let qlen = u16::try_from(query.len()).ok()?;
    stream.write_all(&qlen.to_be_bytes()).await.ok()?;
    stream.write_all(query).await.ok()?;
    stream.flush().await.ok()?;

    let mut rhdr = [0_u8; 2];
    stream.read_exact(&mut rhdr).await.ok()?;
    let rlen = usize::from(u16::from_be_bytes(rhdr));
    if !(DNS_HEADER_LEN..=16 * 1024).contains(&rlen) {
        return None;
    }
    let mut resp = vec![0_u8; rlen];
    stream.read_exact(&mut resp).await.ok()?;
    Some(resp)
}

/// Inspects all `A` and `AAAA` resource records in a wire-format DNS response and returns
/// `Ok(true)` if any record resolves to [`is_blocked_destination`], or `Err` if the packet is malformed.
pub fn dns_response_has_blocked_ip(packet: &[u8]) -> Result<bool, NetworkError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(NetworkError::Proxy(
            "DNS packet shorter than header".to_owned(),
        ));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);

    let total_rrs = u32::from(ancount) + u32::from(nscount) + u32::from(arcount);
    if total_rrs > 1024 {
        return Err(NetworkError::Proxy("DNS RR count exceeds bound".to_owned()));
    }

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)
            .ok_or_else(|| NetworkError::Proxy("malformed DNS question name".to_owned()))?;
        pos = pos
            .checked_add(4)
            .filter(|&end| end <= packet.len())
            .ok_or_else(|| NetworkError::Proxy("truncated DNS question".to_owned()))?;
    }

    for _ in 0..total_rrs {
        pos = skip_dns_name(packet, pos)
            .ok_or_else(|| NetworkError::Proxy("malformed DNS RR name".to_owned()))?;
        let rr_hdr_end = pos
            .checked_add(10)
            .filter(|&end| end <= packet.len())
            .ok_or_else(|| NetworkError::Proxy("truncated DNS RR header".to_owned()))?;
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]));
        pos = rr_hdr_end;
        let rdata_end = pos
            .checked_add(rdlen)
            .filter(|&end| end <= packet.len())
            .ok_or_else(|| NetworkError::Proxy("truncated DNS RDATA".to_owned()))?;

        match rtype {
            DNS_TYPE_A => {
                if rdlen != 4 {
                    return Err(NetworkError::Proxy("invalid DNS A RDATA length".to_owned()));
                }
                let ip = IpAddr::V4(Ipv4Addr::new(
                    packet[pos],
                    packet[pos + 1],
                    packet[pos + 2],
                    packet[pos + 3],
                ));
                if is_blocked_destination(ip) {
                    return Ok(true);
                }
            }
            DNS_TYPE_AAAA => {
                if rdlen != 16 {
                    return Err(NetworkError::Proxy(
                        "invalid DNS AAAA RDATA length".to_owned(),
                    ));
                }
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(&packet[pos..pos + 16]);
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                if is_blocked_destination(ip) {
                    return Ok(true);
                }
            }
            _ => {}
        }
        pos = rdata_end;
    }

    Ok(false)
}

/// Validates a DNS response against `query` and [`dns_response_has_blocked_ip`], rewriting the
/// packet into a `REFUSED` (`RCODE = 5`) error response if malformed or if any `A`/`AAAA` IP is blocked.
#[must_use]
pub fn sanitize_dns_response(query: &[u8], response: &[u8]) -> Vec<u8> {
    if query.len() < DNS_HEADER_LEN
        || response.len() < DNS_HEADER_LEN
        || query[0..2] != response[0..2]
        || (response[2] & 0x80) == 0
    {
        return build_dns_refused(query);
    }
    match dns_response_has_blocked_ip(response) {
        Ok(false) => response.to_vec(),
        Ok(true) => {
            warn!("blocked DNS response resolving to forbidden internal/metadata IP");
            build_dns_refused(query)
        }
        Err(err) => {
            debug!("dropping malformed upstream DNS response: {err}");
            build_dns_refused(query)
        }
    }
}

pub(super) fn build_dns_refused(query: &[u8]) -> Vec<u8> {
    if query.len() < DNS_HEADER_LEN {
        return vec![0_u8; DNS_HEADER_LEN];
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    let mut question_end = DNS_HEADER_LEN;
    let mut valid_questions = true;
    for _ in 0..qdcount {
        match skip_dns_name(query, question_end)
            .and_then(|p| p.checked_add(4))
            .filter(|&end| end <= query.len())
        {
            Some(end) => question_end = end,
            None => {
                valid_questions = false;
                break;
            }
        }
    }

    let mut out = Vec::with_capacity(if valid_questions {
        question_end
    } else {
        DNS_HEADER_LEN
    });
    out.extend_from_slice(&query[0..2]); // ID
    out.push(0x80 | (query[2] & 0x79)); // QR=1, OPCODE, RD preserved
    out.push(0x80 | DNS_RCODE_REFUSED); // RA=1, RCODE=REFUSED (5)
    if valid_questions {
        out.extend_from_slice(&query[4..6]); // QDCOUNT
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN=0, NS=0, AR=0
        out.extend_from_slice(&query[DNS_HEADER_LEN..question_end]);
    } else {
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    }
    out
}

/// Skips one wire-format DNS name starting at `offset`, validating any compression pointer target
/// (including pointer cycles) so untrusted packets cannot loop infinitely.
pub(super) fn skip_dns_name(packet: &[u8], offset: usize) -> Option<usize> {
    let mut pos = offset;
    for _ in 0..128 {
        let len = *packet.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            let b1 = *packet.get(pos + 1)?;
            let ptr = ((usize::from(len & 0x3F)) << 8) | usize::from(b1);
            validate_compressed_target(packet, ptr)?;
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + usize::from(len))?;
        if pos > packet.len() {
            return None;
        }
    }
    None
}
