use give_af::{config::Config, minecraft, proxy, rules::Rules, source, udp_proxy};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn test_rules() -> Rules {
    serde_json::from_str(r#"{
        "name": "test",
        "protocol": "minecraft",
        "max_frame_bytes": 4096,
        "states": [
            {"name":"handshake","max_bytes":1024,"allowed_ids":[0]},
            {"name":"login","max_bytes":4096,"allowed_ids":[0,1,2,3]},
            {"name":"play","max_bytes":4096}
        ]
    }"#).unwrap()
}

fn source_rules() -> Rules {
    serde_json::from_str(r#"{
        "name": "src",
        "protocol": "source",
        "max_frame_bytes": 2048,
        "states": [
            {"name":"query","max_bytes":2048,"allowed_ids":[84]},
            {"name":"play","max_bytes":2048}
        ]
    }"#).unwrap()
}

fn build_frame(buf: &mut Vec<u8>, id: u8, payload: &[u8]) {
    let mut body = vec![id];
    body.extend_from_slice(payload);
    let mut vb = [0u8; 5];
    let n = minecraft::write_varint(&mut vb, body.len() as u32);
    buf.extend_from_slice(&vb[..n]);
    buf.extend_from_slice(&body);
}

fn build_handshake(buf: &mut Vec<u8>) {
    let mut body = vec![0u8]; // packet id 0
    let mut vb = [0u8; 5];
    let n = minecraft::write_varint(&mut vb, 767);
    body.extend_from_slice(&vb[..n]);
    let host = b"localhost";
    let n = minecraft::write_varint(&mut vb, host.len() as u32);
    body.extend_from_slice(&vb[..n]);
    body.extend_from_slice(host);
    body.extend_from_slice(&25565u16.to_be_bytes());
    let n = minecraft::write_varint(&mut vb, 2);
    body.extend_from_slice(&vb[..n]);
    let n = minecraft::write_varint(&mut vb, body.len() as u32);
    buf.extend_from_slice(&vb[..n]);
    buf.extend_from_slice(&body);
}

async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
}

#[tokio::test]
async fn tcp_proxy_forwards_valid_drops_invalid() {
    let up_port = free_port().await;
    let listen_port = free_port().await;

    // upstream server: read everything into a buffer
    let upstream_received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = upstream_received.clone();
        tokio::spawn(async move {
            let listener = TcpListener::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            loop {
                let (mut s, _) = match listener.accept().await {
                    Ok(x) => x,
                    Err(_) => break,
                };
                let got2 = got.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got2.lock().unwrap().extend_from_slice(&buf[..n]),
                        }
                    }
                });
            }
        });
    }

    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "minecraft".into(),
        transport: "tcp".into(),
        mode: "client".into(),
        ..Default::default()
    };
    let rules = Arc::new(vec![test_rules()]);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    // wait for listener
    let mut stream = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream = stream.expect("proxy did not start");

    // invalid packet (id 9 not allowed in handshake) -> connection closed
    let mut bad = Vec::new();
    build_frame(&mut bad, 9, &[0x41; 4]);
    stream.write_all(&bad).await.unwrap();
    let mut b = [0u8; 16];
    let n = stream.read(&mut b).await.unwrap();
    assert_eq!(n, 0, "expected EOF after invalid packet");

    // second connection: valid handshake + login packet -> forwarded
    let mut stream = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream = stream.unwrap();
    let mut good = Vec::new();
    build_handshake(&mut good);
    build_frame(&mut good, 0x00, &[0x42; 8]);
    stream.write_all(&good).await.unwrap();

    let expected = good.len();
    for _ in 0..500 {
        if upstream_received.lock().unwrap().len() >= expected {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let got = upstream_received.lock().unwrap().clone();
    assert_eq!(&got[..expected], &good[..]);
}

#[tokio::test]
async fn udp_proxy_forwards_valid_drops_invalid() {
    let up_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();

    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = received.clone();
        tokio::spawn(async move {
            let sock = UdpSocket::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            let mut buf = [0u8; 8192];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, _)) => got.lock().unwrap().extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        });
    }

    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "source".into(),
        transport: "udp".into(),
        mode: "server".into(),
        ..Default::default()
    };
    let rules = Arc::new(vec![source_rules()]);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = udp_proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let listen_addr: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // invalid datagram (bad header) -> dropped
    sock.send_to(&[0x42u8; 8], listen_addr).await.unwrap();

    // valid A2S_INFO datagram -> forwarded
    let mut good = Vec::new();
    good.extend_from_slice(&source::SINGLE_HEADER.to_le_bytes());
    good.push(source::A2S_INFO);
    good.extend_from_slice(b"Source Engine Query\0");
    let good_len = good.len();

    let mut got_len = 0;
    for _ in 0..200 {
        sock.send_to(&good, listen_addr).await.unwrap();
        for _ in 0..100 {
            got_len = received.lock().unwrap().len();
            if got_len >= good_len {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if got_len >= good_len {
            break;
        }
    }
    assert!(got_len >= good_len, "upstream never received the valid datagram");
    let got = received.lock().unwrap().clone();
    assert_eq!(&got[..good_len], &good[..]);
}

fn terraria_rules() -> Rules {
    serde_json::from_str(r#"{
        "name": "terraria",
        "protocol": "terraria",
        "max_frame_bytes": 4096,
        "states": [{"name":"play","max_bytes":4096}]
    }"#).unwrap()
}

fn quake3_rules() -> Rules {
    serde_json::from_str(r#"{
        "name": "quake3",
        "protocol": "quake3",
        "max_frame_bytes": 1400,
        "states": [
            {"name":"query","max_bytes":1400,"allowed_ids":[103,99,114,115]},
            {"name":"play","max_bytes":1400}
        ]
    }"#).unwrap()
}

fn terraria_frame(id: u16, payload: &[u8]) -> Vec<u8> {
    let mut d = ((payload.len() + 2) as u16).to_le_bytes().to_vec();
    d.extend_from_slice(&id.to_le_bytes());
    d.extend_from_slice(payload);
    d
}

#[tokio::test]
async fn terraria_tcp_proxy() {
    let up_port = free_port().await;
    let listen_port = free_port().await;
    let upstream_received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = upstream_received.clone();
        tokio::spawn(async move {
            let listener = TcpListener::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            loop {
                let (mut s, _) = match listener.accept().await { Ok(x) => x, Err(_) => break };
                let got2 = got.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got2.lock().unwrap().extend_from_slice(&buf[..n]),
                        }
                    }
                });
            }
        });
    }
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "terraria".into(),
        transport: "tcp".into(),
        mode: "client".into(),
        ..Default::default()
    };
    let rules = Arc::new(vec![terraria_rules()]);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let mut stream = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream = stream.unwrap();
    // valid chat packet (id 82) + heartbeat (id 4)
    let mut good = terraria_frame(82, b"hello world");
    good.extend_from_slice(&terraria_frame(4, &[]));
    stream.write_all(&good).await.unwrap();

    let expected = good.len();
    for _ in 0..500 {
        if upstream_received.lock().unwrap().len() >= expected { break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let got = upstream_received.lock().unwrap().clone();
    assert_eq!(&got[..expected], &good[..]);

    // oversized packet (len > max_frame_bytes) -> connection closed
    let mut stream2 = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream2 = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream2 = stream2.unwrap();
    let big = terraria_frame(82, &vec![0u8; 5000]);
    stream2.write_all(&big).await.unwrap();
    let mut b = [0u8; 16];
    let n = stream2.read(&mut b).await.unwrap();
    assert_eq!(n, 0, "expected EOF after oversized packet");
}

#[tokio::test]
async fn quake3_udp_proxy() {
    let up_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = received.clone();
        tokio::spawn(async move {
            let sock = UdpSocket::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            let mut buf = [0u8; 8192];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, _)) => got.lock().unwrap().extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        });
    }
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "quake3".into(),
        transport: "udp".into(),
        mode: "server".into(),
        ..Default::default()
    };
    let rules = Arc::new(vec![quake3_rules()]);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = udp_proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let listen_addr: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // disallowed OOB command ("p" = 0x70 ping, not in allowlist) -> dropped
    let mut bad = give_af::quake3::OOB_HEADER.to_le_bytes().to_vec();
    bad.extend_from_slice(b"ping\\0x");
    sock.send_to(&bad, listen_addr).await.unwrap();

    // allowed OOB getstatus ('g' = 0x67) -> forwarded
    let mut good = give_af::quake3::OOB_HEADER.to_le_bytes().to_vec();
    good.extend_from_slice(b"getstatus\\0");
    let good_len = good.len();
    let mut got_len = 0;
    for _ in 0..200 {
        sock.send_to(&good, listen_addr).await.unwrap();
        for _ in 0..100 {
            got_len = received.lock().unwrap().len();
            if got_len >= good_len { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if got_len >= good_len { break; }
    }
    assert!(got_len >= good_len, "upstream never received getstatus");
    let got = received.lock().unwrap().clone();
    assert_eq!(&got[..good_len], &good[..]);
}

#[tokio::test]
async fn goldsrc_udp_proxy() {
    // GoldSrc speaks the Source wire format; its OOB query set is T/I/E.
    let up_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = received.clone();
        tokio::spawn(async move {
            let sock = UdpSocket::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            let mut buf = [0u8; 8192];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, _)) => got.lock().unwrap().extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        });
    }
    let rules: Vec<Rules> = vec![serde_json::from_str(r#"{
        "name": "goldsrc",
        "protocol": "goldsrc",
        "max_frame_bytes": 1400,
        "states": [
            {"name":"query","max_bytes":1400,"allowed_ids":[84,73,69]},
            {"name":"play","max_bytes":1400}
        ]
    }"#).unwrap()];
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "goldsrc".into(),
        transport: "udp".into(),
        mode: "server".into(),
        ..Default::default()
    };
    let rules = Arc::new(rules);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = udp_proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let listen_addr: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // A2S_PLAYER ('I' = 0x49) is GoldSrc-specific and allowed here
    let mut good = source::SINGLE_HEADER.to_le_bytes().to_vec();
    good.push(0x49);
    good.extend_from_slice(b"\\0");
    let good_len = good.len();
    let mut got_len = 0;
    for _ in 0..200 {
        sock.send_to(&good, listen_addr).await.unwrap();
        for _ in 0..100 {
            got_len = received.lock().unwrap().len();
            if got_len >= good_len { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if got_len >= good_len { break; }
    }
    assert!(got_len >= good_len, "upstream never received A2S_PLAYER");
    let got = received.lock().unwrap().clone();
    assert_eq!(&got[..good_len], &good[..]);
}

#[tokio::test]
async fn source_udp_split_fragments_forwarded() {
    let up_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = received.clone();
        tokio::spawn(async move {
            let sock = UdpSocket::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            let mut buf = [0u8; 8192];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, _)) => got.lock().unwrap().extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        });
    }
    let rules = Arc::new(vec![source_rules()]);
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "source".into(),
        transport: "udp".into(),
        mode: "server".into(),
        ..Default::default()
    };
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = udp_proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let listen_addr: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let frag = |id: u8, split_id: u16, count: u16, idx: u16, body: &[u8]| {
        let mut d = source::SPLIT_HEADER.to_le_bytes().to_vec();
        d.push(id);
        d.extend_from_slice(&split_id.to_le_bytes());
        d.extend_from_slice(&count.to_le_bytes());
        d.extend_from_slice(&idx.to_le_bytes());
        d.extend_from_slice(body);
        d
    };
    // one split (id 0x2A, split 9, count 2) sent out of order: both fragments
    // must be forwarded immediately; an invalid fragment must be dropped
    let f1 = frag(0x2A, 9, 2, 1, b"world");
    let f0 = frag(0x2A, 9, 2, 0, b"hello ");
    let bad = frag(0x2A, 10, 2, 5, b"nope");

    let want = f0.len() + f1.len();
    let mut got_len = 0;
    for _ in 0..200 {
        sock.send_to(&f1, listen_addr).await.unwrap();
        sock.send_to(&f0, listen_addr).await.unwrap();
        sock.send_to(&bad, listen_addr).await.unwrap();
        for _ in 0..100 {
            got_len = received.lock().unwrap().len();
            if got_len >= want { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if got_len >= want { break; }
    }
    let got = received.lock().unwrap().clone();
    assert_eq!(got.len(), want, "expected exactly the two valid fragments forwarded");
    assert!(got.windows(f0.len()).any(|w| w == f0));
    assert!(got.windows(f1.len()).any(|w| w == f1));
}

#[tokio::test]
async fn stardew_tcp_proxy() {
    let up_port = free_port().await;
    let listen_port = free_port().await;
    let upstream_received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = upstream_received.clone();
        tokio::spawn(async move {
            let listener = TcpListener::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            loop {
                let (mut s, _) = match listener.accept().await { Ok(x) => x, Err(_) => break };
                let got2 = got.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got2.lock().unwrap().extend_from_slice(&buf[..n]),
                        }
                    }
                });
            }
        });
    }
    let rules: Vec<Rules> = vec![serde_json::from_str(r#"{
        "name": "stardew",
        "protocol": "stardew",
        "max_frame_bytes": 8192,
        "states": [{"name":"play","max_bytes":8192}]
    }"#).unwrap()];
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "stardew".into(),
        transport: "tcp".into(),
        mode: "client".into(),
        ..Default::default()
    };
    let rules = Arc::new(rules);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let mut stream = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream = stream.unwrap();

    fn sframe(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut d = ((payload.len() + 4) as u32).to_le_bytes().to_vec();
        d.extend_from_slice(&id.to_le_bytes());
        d.extend_from_slice(payload);
        d
    }
    let mut good = sframe(8, b"hello farm"); // chat
    good.extend_from_slice(&sframe(13, &[])); // heartbeat
    stream.write_all(&good).await.unwrap();

    let expected = good.len();
    for _ in 0..500 {
        if upstream_received.lock().unwrap().len() >= expected { break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let got = upstream_received.lock().unwrap().clone();
    assert_eq!(&got[..expected], &good[..]);

    // oversized packet -> connection closed
    let mut stream2 = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream2 = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream2 = stream2.unwrap();
    let big = sframe(8, &vec![0u8; 9000]);
    stream2.write_all(&big).await.unwrap();
    let mut b = [0u8; 16];
    let n = stream2.read(&mut b).await.unwrap();
    assert_eq!(n, 0, "expected EOF after oversized packet");
}

#[tokio::test]
async fn factorio_tcp_proxy() {
    let up_port = free_port().await;
    let listen_port = free_port().await;
    let upstream_received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = upstream_received.clone();
        tokio::spawn(async move {
            let listener = TcpListener::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            loop {
                let (mut s, _) = match listener.accept().await { Ok(x) => x, Err(_) => break };
                let got2 = got.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got2.lock().unwrap().extend_from_slice(&buf[..n]),
                        }
                    }
                });
            }
        });
    }
    let rules: Vec<Rules> = vec![serde_json::from_str(r#"{
        "name": "factorio",
        "protocol": "factorio",
        "max_frame_bytes": 8192,
        "states": [{"name":"play","max_bytes":8192}]
    }"#).unwrap()];
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "factorio".into(),
        transport: "tcp".into(),
        mode: "client".into(),
        ..Default::default()
    };
    let rules = Arc::new(rules);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let mut stream = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream = stream.unwrap();

    fn fframe(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut d = ((payload.len() + 1) as u32).to_le_bytes().to_vec();
        d.push(id);
        d.extend_from_slice(payload);
        d
    }
    let mut good = fframe(0x0B, b"hello factory"); // chat
    good.extend_from_slice(&fframe(0x0A, &[])); // heartbeat
    stream.write_all(&good).await.unwrap();

    let expected = good.len();
    for _ in 0..500 {
        if upstream_received.lock().unwrap().len() >= expected { break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let got = upstream_received.lock().unwrap().clone();
    assert_eq!(&got[..expected], &good[..]);

    // oversized packet -> connection closed
    let mut stream2 = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream2 = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream2 = stream2.unwrap();
    let big = fframe(0x0B, &vec![0u8; 9000]);
    stream2.write_all(&big).await.unwrap();
    let mut b = [0u8; 16];
    let n = stream2.read(&mut b).await.unwrap();
    assert_eq!(n, 0, "expected EOF after oversized packet");
}

#[tokio::test]
async fn raknet_udp_proxy() {
    let up_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = received.clone();
        tokio::spawn(async move {
            let sock = UdpSocket::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            let mut buf = [0u8; 8192];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, _)) => got.lock().unwrap().extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        });
    }
    let rules: Vec<Rules> = vec![serde_json::from_str(r#"{
        "name": "raknet",
        "protocol": "raknet",
        "max_frame_bytes": 1400,
        "states": [
            {"name":"query","max_bytes":1400,"allowed_ids":[0,1,5,6,7,8,21]},
            {"name":"play","max_bytes":1400}
        ]
    }"#).unwrap()];
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "raknet".into(),
        transport: "udp".into(),
        mode: "server".into(),
        ..Default::default()
    };
    let rules = Arc::new(rules);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = udp_proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let listen_addr: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // bad offline magic -> dropped
    let mut bad = vec![0x01u8];
    bad.extend_from_slice(&[0u8; 16]);
    bad.push(0xAA);
    sock.send_to(&bad, listen_addr).await.unwrap();

    // valid unconnected ping (id 0x01 + magic) -> forwarded
    let mut good = vec![0x01u8];
    good.extend_from_slice(&give_af::raknet::OFFLINE_MAGIC);
    good.extend_from_slice(&[1, 2, 3, 4]);
    let good_len = good.len();
    let mut got_len = 0;
    for _ in 0..200 {
        sock.send_to(&good, listen_addr).await.unwrap();
        for _ in 0..100 {
            got_len = received.lock().unwrap().len();
            if got_len >= good_len { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if got_len >= good_len { break; }
    }
    assert!(got_len >= good_len, "upstream never received the valid ping");
    let got = received.lock().unwrap().clone();
    assert_eq!(&got[..good_len], &good[..]);
}

#[tokio::test]
async fn raknet_udp_split_reassembly() {
    let up_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = received.clone();
        tokio::spawn(async move {
            let sock = UdpSocket::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            let mut buf = [0u8; 8192];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, _)) => got.lock().unwrap().extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        });
    }
    let rules: Vec<Rules> = vec![serde_json::from_str(r#"{
        "name": "raknet",
        "protocol": "raknet",
        "max_frame_bytes": 1400,
        "states": [
            {"name":"query","max_bytes":1400,"allowed_ids":[0,1,5,6,7,8,21]},
            {"name":"play","max_bytes":1400}
        ],
        "max_split_fragments": 8,
        "max_reassembled_bytes": 1024
    }"#).unwrap()];
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "raknet".into(),
        transport: "udp".into(),
        mode: "server".into(),
        ..Default::default()
    };
    let rules = Arc::new(rules);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = udp_proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let listen_addr: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // one fragmented frame (compound 5, size 2) split over two datagrams,
    // sent out of order; both datagrams must be forwarded
    let frag = |seq: u32, idx: u32, body: &[u8]| {
        let mut d = vec![0x80u8];
        d.extend_from_slice(&seq.to_le_bytes()[..3]);
        d.push(3u8 << 5 | 0x10); // reliable ordered + fragmented
        d.extend_from_slice(&((body.len() as u16) * 8).to_be_bytes());
        d.extend_from_slice(&[0, 0, 1]); // reliable index
        d.extend_from_slice(&[0, 0, 2]); // order index
        d.push(0); // order channel
        d.extend_from_slice(&2u32.to_be_bytes()); // compound size
        d.extend_from_slice(&5u16.to_be_bytes()); // compound id
        d.extend_from_slice(&idx.to_be_bytes()); // fragment index
        d.extend_from_slice(body);
        d
    };
    let d1 = frag(2, 1, b"world");
    let d0 = frag(1, 0, b"hello ");
    // invalid split: fragment index >= compound size -> datagram dropped
    let bad = frag(3, 2, b"nope");

    let want = d0.len() + d1.len();
    let mut got_len = 0;
    for _ in 0..200 {
        sock.send_to(&d1, listen_addr).await.unwrap();
        sock.send_to(&d0, listen_addr).await.unwrap();
        sock.send_to(&bad, listen_addr).await.unwrap();
        for _ in 0..100 {
            got_len = received.lock().unwrap().len();
            if got_len >= want { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if got_len >= want { break; }
    }
    let got = received.lock().unwrap().clone();
    assert_eq!(got.len(), want, "expected exactly the two valid fragments forwarded, got {got_len} bytes");
    assert!(got.windows(d0.len()).any(|w| w == d0));
    assert!(got.windows(d1.len()).any(|w| w == d1));
}

#[tokio::test]
async fn generic_tcp_fallback_for_udp_protocol() {
    // protocol "raknet" has no TCP codec -> generic raw relay must forward bytes
    // verbatim (no Minecraft framing applied)
    let up_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let _ = up_port;
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = received.clone();
        tokio::spawn(async move {
            let listener = TcpListener::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            loop {
                let (mut s, _) = match listener.accept().await { Ok(x) => x, Err(_) => break };
                let got2 = got.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got2.lock().unwrap().extend_from_slice(&buf[..n]),
                        }
                    }
                });
            }
        });
    }
    let rules: Vec<Rules> = vec![serde_json::from_str(r#"{
        "name": "raknet-tcp",
        "protocol": "raknet",
        "max_frame_bytes": 4096,
        "states": [{"name":"play","max_bytes":4096}]
    }"#).unwrap()];
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "raknet".into(),
        transport: "tcp".into(),
        mode: "server".into(),
        ..Default::default()
    };
    let rules = Arc::new(rules);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let mut stream = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream = stream.unwrap();
    // bytes that would be invalid Minecraft framing must pass through untouched
    let payload = [0xFFu8, 0xFF, 0xFF, 0x7F, 1, 2, 3, 4];
    stream.write_all(&payload).await.unwrap();
    let mut got = Vec::new();
    for _ in 0..200 {
        got = received.lock().unwrap().clone();
        if got.len() >= payload.len() { break; }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(got, payload, "generic relay must forward raw bytes verbatim");
}

#[tokio::test]
async fn ue4_udp_header() {
    let up_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = received.clone();
        tokio::spawn(async move {
            let sock = UdpSocket::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            let mut buf = [0u8; 8192];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, _)) => got.lock().unwrap().extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        });
    }
    let rules: Vec<Rules> = vec![serde_json::from_str(r#"{
        "name": "ue4",
        "protocol": "ue4",
        "max_frame_bytes": 1024,
        "states": [
            {"name":"query","max_bytes":1024},
            {"name":"play","max_bytes":1024}
        ]
    }"#).unwrap()];
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "ue4".into(),
        transport: "udp".into(),
        mode: "server".into(),
        ..Default::default()
    };
    let rules = Arc::new(rules);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = udp_proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let listen_addr: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // handshake packet (0x80 bit) and game packet (0x00) -> forwarded
    let hs = [0x80u8, 1, 2, 3, 4];
    let game = [0x00u8, 9, 9, 9];
    // oversized game packet (max_bytes 1024) -> dropped
    let big = vec![0x00u8; 2000];

    let want = hs.len() + game.len();
    let mut got_len = 0;
    for _ in 0..200 {
        sock.send_to(&hs, listen_addr).await.unwrap();
        sock.send_to(&game, listen_addr).await.unwrap();
        sock.send_to(&big, listen_addr).await.unwrap();
        for _ in 0..100 {
            got_len = received.lock().unwrap().len();
            if got_len >= want { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if got_len >= want { break; }
    }
    let got = received.lock().unwrap().clone();
    assert_eq!(got.len(), want, "expected handshake + game forwarded, oversized dropped");
    assert!(got.windows(hs.len()).any(|w| w == hs));
    assert!(got.windows(game.len()).any(|w| w == game));
}

#[tokio::test]
async fn frostbite_udp_caps_only() {
    let up_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen_port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = received.clone();
        tokio::spawn(async move {
            let sock = UdpSocket::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            let mut buf = [0u8; 8192];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, _)) => got.lock().unwrap().extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        });
    }
    let rules: Vec<Rules> = vec![serde_json::from_str(r#"{
        "name": "frostbite",
        "protocol": "frostbite",
        "max_frame_bytes": 1400,
        "states": [{"name":"play","max_bytes":1400}]
    }"#).unwrap()];
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "frostbite".into(),
        transport: "udp".into(),
        mode: "server".into(),
        ..Default::default()
    };
    let rules = Arc::new(rules);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = udp_proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let listen_addr: SocketAddr = format!("127.0.0.1:{listen_port}").parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // arbitrary payload passes (no header parsing by design)
    let good = vec![0x11u8, 0x7a, 0x1f, 0xd2, 1, 2, 3];
    let good_len = good.len();
    let mut got_len = 0;
    for _ in 0..200 {
        sock.send_to(&good, listen_addr).await.unwrap();
        for _ in 0..100 {
            got_len = received.lock().unwrap().len();
            if got_len >= good_len { break; }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if got_len >= good_len { break; }
    }
    assert!(got_len >= good_len);
    // oversized datagram (> 1400) is dropped
    let before = received.lock().unwrap().len();
    sock.send_to(&vec![0u8; 2000], listen_addr).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(received.lock().unwrap().len(), before, "oversized datagram should be dropped");
}

#[tokio::test]
async fn rsp_tcp_proxy() {
    let up_port = free_port().await;
    let listen_port = free_port().await;
    let upstream_received = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let got = upstream_received.clone();
        tokio::spawn(async move {
            let listener = TcpListener::bind(format!("127.0.0.1:{up_port}")).await.unwrap();
            loop {
                let (mut s, _) = match listener.accept().await { Ok(x) => x, Err(_) => break };
                let got2 = got.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got2.lock().unwrap().extend_from_slice(&buf[..n]),
                        }
                    }
                });
            }
        });
    }
    let rules: Vec<Rules> = vec![serde_json::from_str(r#"{
        "name": "rsp",
        "protocol": "rsp",
        "max_frame_bytes": 4096,
        "states": [{"name":"play","max_bytes":4096,"allowed_ids":[0,1,2]}]
    }"#).unwrap()];
    let cfg = Config {
        listen: format!("127.0.0.1:{listen_port}"),
        upstream: format!("127.0.0.1:{up_port}"),
        protocol: "rsp".into(),
        transport: "tcp".into(),
        mode: "client".into(),
        ..Default::default()
    };
    let rules = Arc::new(rules);
    let plugins = Arc::new(Vec::new());
    tokio::spawn(async move {
        let _ = proxy::run(&cfg, rules, plugins, give_af::netutil::Family::Any).await;
    });

    let mut stream = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream = stream.unwrap();

    fn rsp_frame(ty: u16, payload: &[u8]) -> Vec<u8> {
        let size = (12 + payload.len()) as u32;
        let mut d = size.to_le_bytes().to_vec();
        d.extend_from_slice(&1u32.to_le_bytes());
        d.extend_from_slice(&ty.to_le_bytes());
        d.extend_from_slice(&[0, 0]);
        d.extend_from_slice(payload);
        d
    }
    let mut good = rsp_frame(0, b"admin.words");
    good.extend_from_slice(&rsp_frame(2, b"event"));
    stream.write_all(&good).await.unwrap();

    let expected = good.len();
    for _ in 0..500 {
        if upstream_received.lock().unwrap().len() >= expected { break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let got = upstream_received.lock().unwrap().clone();
    assert_eq!(&got[..expected], &good[..]);

    // unknown packet type (9) -> dropped, connection closed
    let mut stream2 = None;
    for _ in 0..200 {
        match TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
            Ok(s) => { stream2 = Some(s); break; }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    let mut stream2 = stream2.unwrap();
    stream2.write_all(&rsp_frame(9, b"x")).await.unwrap();
    let mut b = [0u8; 16];
    let n = stream2.read(&mut b).await.unwrap();
    assert_eq!(n, 0, "expected EOF after disallowed type");
}
