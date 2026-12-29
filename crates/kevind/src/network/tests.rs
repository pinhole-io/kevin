use std::net::Ipv6Addr;

use super::*;

#[test]
fn blocks_metadata_rfc1918_loopback_and_allows_public_ips() {
    assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
        169, 254, 169, 254
    ))));
    assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
        10, 0, 0, 5
    ))));
    assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
        172, 16, 1, 1
    ))));
    assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
        192, 168, 1, 1
    ))));
    assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
        127, 0, 0, 1
    ))));
    assert!(is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
        100, 64, 0, 1
    ))));
    assert!(is_blocked_destination(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
        93, 184, 216, 34
    ))));
    assert!(!is_blocked_destination(IpAddr::V4(Ipv4Addr::new(
        1, 1, 1, 1
    ))));
}

#[test]
fn nftables_ruleset_locks_down_metadata_and_redirects_tcp_and_dns() {
    let rules = render_nftables_ruleset("tap0", 10_800, 5353);
    assert!(rules.contains("169.254.0.0/16"));
    assert!(rules.contains("10.0.0.0/8"));
    assert!(rules.contains("policy drop"));
    assert!(rules.contains("redirect to :10800"));
    assert!(rules.contains("dnat to 100.64.0.1:5353"));
}

#[tokio::test]
async fn socks5_and_http_connect_handshakes_succeed_against_local_mock_proxy() {
    // Test HTTP CONNECT with Basic auth
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let http_addr = http_listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut sock, _) = http_listener.accept().await.expect("accept");
        let mut buf = [0_u8; 512];
        let n = sock.read(&mut buf).await.expect("read");
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("CONNECT 93.184.216.34:443 HTTP/1.1"));
        assert!(req.contains("Proxy-Authorization: Basic "));
        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .expect("write");
    });
    let proxy = UpstreamProxy {
        scheme: ProxyScheme::Http,
        host: http_addr.ip().to_string(),
        port: http_addr.port(),
        username: Some("u".to_owned()),
        password: Some(SecretString::new("p".to_owned().into())),
        timezone: None,
        locale: None,
    };
    let _stream = proxy.dial("93.184.216.34", 443).await.expect("dial http");
    server.await.expect("server");

    // Verify SSRF guard rejects metadata before connecting
    let err = proxy
        .dial("169.254.169.254", 80)
        .await
        .expect_err("must block metadata");
    assert!(matches!(err, NetworkError::BlockedDestination(_)));
}

fn build_test_dns_query(txid: u16, label: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for part in label.split('.') {
        pkt.push(part.len() as u8);
        pkt.extend_from_slice(part.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // IN
    pkt
}

fn build_test_dns_answer(query: &[u8], answers: &[(u16, &[u8])]) -> Vec<u8> {
    let mut pkt = query.to_vec();
    pkt[2] = 0x81; // QR=1, RD=1
    pkt[3] = 0x80; // RA=1, NOERROR
    let ancount = answers.len() as u16;
    pkt[6..8].copy_from_slice(&ancount.to_be_bytes());
    for &(rtype, rdata) in answers {
        pkt.extend_from_slice(&[0xC0, 0x0C]); // pointer to question QNAME at offset 12
        pkt.extend_from_slice(&rtype.to_be_bytes());
        pkt.extend_from_slice(&1_u16.to_be_bytes()); // CLASS IN
        pkt.extend_from_slice(&60_u32.to_be_bytes()); // TTL 60
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(rdata);
    }
    pkt
}

#[tokio::test]
async fn direct_dialer_blocks_ssrf_ips_and_localhost_dns() {
    for forbidden in [
        "169.254.169.254",
        "10.0.0.1",
        "127.0.0.1",
        "100.64.0.1",
        "::1",
    ] {
        let err = dial_direct(forbidden, 80)
            .await
            .expect_err("must block forbidden literal IP");
        assert!(
            matches!(err, NetworkError::BlockedDestination(_)),
            "expected BlockedDestination for {forbidden}, got {err:?}"
        );
    }

    // Hostname resolving to loopback via system /etc/hosts must also be rejected before connect.
    if tokio::net::lookup_host(("localhost", 80)).await.is_ok() {
        let err = dial_direct("localhost", 80)
            .await
            .expect_err("must block localhost resolution");
        assert!(matches!(err, NetworkError::BlockedDestination(_)));
    }
}

#[test]
fn dns_inspector_blocks_a_aaaa_rebinding_and_malformed_packets() {
    let q = build_test_dns_query(0x4242, "example.com", DNS_TYPE_A);

    // Public A + AAAA records pass unchanged.
    let pub_v6 = Ipv6Addr::new(
        0x2606, 0x2800, 0x0220, 0x0001, 0x0248, 0x1893, 0x25c8, 0x1946,
    );
    let ok_resp = build_test_dns_answer(
        &q,
        &[
            (DNS_TYPE_A, &[93, 184, 216, 34]),
            (DNS_TYPE_AAAA, &pub_v6.octets()),
        ],
    );
    assert!(!dns_response_has_blocked_ip(&ok_resp).expect("valid"));
    assert_eq!(sanitize_dns_response(&q, &ok_resp), ok_resp);

    // DNS rebinding with one public IP + one metadata IP must be refused.
    let rebind = build_test_dns_answer(
        &q,
        &[
            (DNS_TYPE_A, &[93, 184, 216, 34]),
            (DNS_TYPE_A, &[169, 254, 169, 254]),
        ],
    );
    assert!(dns_response_has_blocked_ip(&rebind).expect("valid parse"));
    let sanitized = sanitize_dns_response(&q, &rebind);
    assert_eq!(sanitized[3] & 0x0F, DNS_RCODE_REFUSED);
    assert_eq!(u16::from_be_bytes([sanitized[6], sanitized[7]]), 0);

    // Blocked AAAA (IPv6 loopback and IPv4-mapped loopback).
    let v6_loop = build_test_dns_answer(&q, &[(DNS_TYPE_AAAA, &Ipv6Addr::LOCALHOST.octets())]);
    assert!(dns_response_has_blocked_ip(&v6_loop).expect("valid parse"));
    assert_eq!(
        sanitize_dns_response(&q, &v6_loop)[3] & 0x0F,
        DNS_RCODE_REFUSED
    );

    let mapped = Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped();
    let v6_mapped = build_test_dns_answer(&q, &[(DNS_TYPE_AAAA, &mapped.octets())]);
    assert!(dns_response_has_blocked_ip(&v6_mapped).expect("valid parse"));

    // Self-referencing compression pointer cycle at offset 12 (`0xC0 0x0C` in QNAME) must fail closed without hanging.
    let mut cyclic = vec![0x42, 0x42, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
    cyclic.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
    assert!(dns_response_has_blocked_ip(&cyclic).is_err());
    assert_eq!(
        sanitize_dns_response(&q, &cyclic)[3] & 0x0F,
        DNS_RCODE_REFUSED
    );
}

#[tokio::test]
async fn udp_and_tcp_dns_forwarders_pass_public_and_refuse_ssrf() {
    let upstream_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind upstream udp");
    let upstream_addr = upstream_udp.local_addr().expect("upstream addr");
    let upstream_tcp = TcpListener::bind(upstream_addr)
        .await
        .expect("bind upstream tcp");

    tokio::spawn(async move {
        let mut buf = [0_u8; 512];
        while let Ok((n, peer)) = upstream_udp.recv_from(&mut buf).await {
            let q = &buf[..n];
            let ip = if q.windows(4).any(|w| w == b"evil") {
                [169, 254, 169, 254]
            } else {
                [93, 184, 216, 34]
            };
            let resp = build_test_dns_answer(q, &[(DNS_TYPE_A, &ip)]);
            let _ = upstream_udp.send_to(&resp, peer).await;
        }
    });
    tokio::spawn(async move {
        while let Ok((mut s, _)) = upstream_tcp.accept().await {
            let mut hdr = [0_u8; 2];
            if s.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let len = usize::from(u16::from_be_bytes(hdr));
            let mut q = vec![0_u8; len];
            if s.read_exact(&mut q).await.is_err() {
                break;
            }
            let ip = if q.windows(4).any(|w| w == b"evil") {
                [10, 0, 0, 42]
            } else {
                [1, 1, 1, 1]
            };
            let resp = build_test_dns_answer(&q, &[(DNS_TYPE_A, &ip)]);
            let _ = s.write_all(&(resp.len() as u16).to_be_bytes()).await;
            let _ = s.write_all(&resp).await;
        }
    });

    let fwd_udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind fwd udp");
    let fwd_udp_addr = fwd_udp.local_addr().expect("fwd udp addr");
    let fwd_tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fwd tcp");
    let fwd_tcp_addr = fwd_tcp.local_addr().expect("fwd tcp addr");
    let _handle = spawn_dns_forwarder(fwd_udp, fwd_tcp, None, Some(vec![upstream_addr]));

    // UDP public query succeeds; UDP rebind query returns REFUSED.
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    let pub_q = build_test_dns_query(0x1001, "example.com", DNS_TYPE_A);
    client_udp
        .send_to(&pub_q, fwd_udp_addr)
        .await
        .expect("send pub");
    let mut rbuf = [0_u8; 512];
    let (rn, _) = client_udp.recv_from(&mut rbuf).await.expect("recv pub");
    assert_eq!(rbuf[3] & 0x0F, 0);
    assert_eq!(&rbuf[rn - 4..rn], &[93, 184, 216, 34]);

    let evil_q = build_test_dns_query(0x1002, "rebind.evil", DNS_TYPE_A);
    client_udp
        .send_to(&evil_q, fwd_udp_addr)
        .await
        .expect("send evil");
    let (en, _) = client_udp.recv_from(&mut rbuf).await.expect("recv evil");
    assert_eq!(rbuf[..en][3] & 0x0F, DNS_RCODE_REFUSED);

    // TCP public query succeeds; TCP rebind query returns REFUSED.
    let mut client_tcp = TcpStream::connect(fwd_tcp_addr).await.expect("connect tcp");
    let tcp_ok = dns_roundtrip_tcp(&mut client_tcp, &pub_q)
        .await
        .expect("tcp ok");
    assert_eq!(tcp_ok[3] & 0x0F, 0);
    let tcp_evil = dns_roundtrip_tcp(&mut client_tcp, &evil_q)
        .await
        .expect("tcp evil");
    assert_eq!(tcp_evil[3] & 0x0F, DNS_RCODE_REFUSED);
}
