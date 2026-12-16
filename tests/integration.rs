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
