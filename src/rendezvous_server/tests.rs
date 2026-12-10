use super::*;
use crate::common::get_expired_time;
use hbb_common::{
    futures_util::{SinkExt, StreamExt},
    protobuf::Message as _,
    try_into_v4, AddrMangle,
};
use std::path::PathBuf;

struct TempDb(PathBuf);

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn make_test_server() -> (TempDb, RendezvousServer, Receiver) {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "rustdesk-rendezvous-ice-{}-{}.sqlite3",
        std::process::id(),
        id
    ));
    let pm = PeerMap::new_with_db(path.to_str().unwrap()).await.unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let rs = RendezvousServer {
        tcp_punch: Arc::new(Mutex::new(HashMap::new())),
        pm,
        tx,
        relay_servers: Default::default(),
        relay_servers0: Default::default(),
        rendezvous_servers: Default::default(),
        inner: Arc::new(Inner {
            serial: 0,
            version: String::new(),
            software_url: String::new(),
            mask: None,
            local_ip: String::new(),
            sk: None,
        }),
        ws_map: Arc::new(Mutex::new(HashMap::new())),
        tcp_map: Arc::new(Mutex::new(HashMap::new())),
    };
    (TempDb(path), rs, rx)
}

async fn register_peer(rs: &RendezvousServer, id: &str, addr: SocketAddr, fresh: bool) {
    let peer = rs.pm.get_or(id).await;
    let mut guard = peer.write().await;
    guard.socket_addr = addr;
    guard.last_reg_time = if fresh {
        Instant::now()
    } else {
        get_expired_time()
    };
    guard.info.ip = addr.ip().to_string();
}

async fn open_ws_pair() -> (
    Sink,
    tokio_tungstenite::WebSocketStream<TcpStream>,
    SocketAddr,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move {
        let (stream, peer_addr) = listener.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        (ws.split().0, peer_addr)
    });
    let client_tcp = TcpStream::connect(listen_addr).await.unwrap();
    let (client_ws, _) = tokio_tungstenite::client_async("ws://127.0.0.1/", client_tcp)
        .await
        .unwrap();
    let (server_sink, client_addr) = accept.await.unwrap();
    (Sink::Ws(server_sink), client_ws, client_addr)
}

async fn open_tcp_pair() -> (Sink, Framed<TcpStream, BytesCodec>, SocketAddr) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move {
        let (stream, peer_addr) = listener.accept().await.unwrap();
        let framed = Framed::new(stream, BytesCodec::new());
        (framed.split().0, peer_addr)
    });
    let client_tcp = TcpStream::connect(listen_addr).await.unwrap();
    let (server_sink, client_addr) = accept.await.unwrap();
    (
        Sink::TcpStream(TcpSink {
            inner: server_sink,
            encrypt: None,
        }),
        Framed::new(client_tcp, BytesCodec::new()),
        client_addr,
    )
}

async fn recv_ws_msg(ws: &mut tokio_tungstenite::WebSocketStream<TcpStream>) -> RendezvousMessage {
    let frame = hbb_common::timeout(2_000, ws.next())
        .await
        .expect("timed out waiting for ws frame")
        .expect("ws closed unexpectedly")
        .expect("ws read error");
    let bytes = match frame {
        tungstenite::Message::Binary(b) => b,
        other => panic!("expected binary ws frame, got {:?}", other),
    };
    RendezvousMessage::parse_from_bytes(&bytes).unwrap()
}

async fn recv_tcp_msg(framed: &mut Framed<TcpStream, BytesCodec>) -> RendezvousMessage {
    let bytes = hbb_common::timeout(2_000, framed.next())
        .await
        .expect("timed out waiting for tcp frame")
        .expect("tcp closed unexpectedly")
        .expect("tcp read error");
    RendezvousMessage::parse_from_bytes(&bytes).unwrap()
}

fn encode_punch_hole_request(id: &str, offer: &str, force_relay: bool) -> Vec<u8> {
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_request(PunchHoleRequest {
        id: id.to_owned(),
        webrtc_sdp_offer: offer.to_owned(),
        force_relay,
        ..Default::default()
    });
    msg.write_to_bytes().unwrap()
}

fn encode_relay_response(socket_addr: &[u8], answer: &str) -> Vec<u8> {
    let mut msg = RendezvousMessage::new();
    msg.set_relay_response(RelayResponse {
        socket_addr: socket_addr.to_vec().into(),
        webrtc_sdp_answer: answer.to_owned(),
        ..Default::default()
    });
    msg.write_to_bytes().unwrap()
}

fn encode_punch_hole_sent(socket_addr: &[u8], answer: &str) -> Vec<u8> {
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_sent(PunchHoleSent {
        socket_addr: socket_addr.to_vec().into(),
        webrtc_sdp_answer: answer.to_owned(),
        ..Default::default()
    });
    msg.write_to_bytes().unwrap()
}

fn encode_ice_candidate(
    id: &str,
    socket_addr: &[u8],
    session_key: &str,
    candidate: &str,
) -> Vec<u8> {
    let mut msg = RendezvousMessage::new();
    msg.set_ice_candidate(IceCandidate {
        id: id.to_owned(),
        socket_addr: socket_addr.to_vec().into(),
        session_key: session_key.to_owned(),
        candidate: candidate.to_owned(),
        ..Default::default()
    });
    msg.write_to_bytes().unwrap()
}

#[hbb_common::tokio::test]
async fn udp_listener_uses_bind_address() {
    let bind_addr = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let socket = helper::create_udp_listener(Some(bind_addr), 0, 0)
        .await
        .unwrap();
    assert_eq!(socket.local_addr().unwrap().ip(), bind_addr);
}

#[hbb_common::tokio::test]
async fn ws_listener_forwards_trickle_ice_and_cleans_up_on_disconnect() {
    let (_db, rs, mut rx) = make_test_server().await;
    let peer_addr: SocketAddr = "203.0.113.10:21116".parse().unwrap();
    register_peer(&rs, "peer-b", peer_addr, true).await;

    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_listen_addr = ws_listener.local_addr().unwrap();
    let mut ws_rs = rs.clone();
    let ws_task = tokio::spawn(async move {
        let (stream, addr) = ws_listener.accept().await.unwrap();
        ws_rs.handle_listener_inner(stream, addr, "", true).await
    });

    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_listen_addr = tcp_listener.local_addr().unwrap();
    let mut tcp_rs = rs.clone();
    let tcp_task = tokio::spawn(async move {
        let (stream, addr) = tcp_listener.accept().await.unwrap();
        tcp_rs.handle_listener_inner(stream, addr, "", false).await
    });

    let caller_tcp = TcpStream::connect(ws_listen_addr).await.unwrap();
    let caller_addr = caller_tcp.local_addr().unwrap();
    let (mut caller_ws, _) = tokio_tungstenite::client_async("ws://127.0.0.1/", caller_tcp)
        .await
        .unwrap();
    let punch = encode_punch_hole_request("peer-b", "offer-sdp", true);
    caller_ws
        .send(tungstenite::Message::Binary(punch))
        .await
        .unwrap();

    let mangled_caller = match hbb_common::timeout(2_000, rx.recv())
        .await
        .expect("timed out waiting for PunchHole")
        .expect("UDP channel closed")
    {
        Data::Msg(msg, dst) => {
            assert_eq!(dst, peer_addr);
            let ph = msg.punch_hole();
            assert_eq!(ph.webrtc_sdp_offer, "offer-sdp");
            ph.socket_addr.to_vec()
        }
        other => panic!("unexpected UDP queue item: {:?}", other),
    };

    let answerer_tcp = TcpStream::connect(tcp_listen_addr).await.unwrap();
    let mut answerer = Framed::new(answerer_tcp, BytesCodec::new());

    // Pre-reply trickle ICE candidate from answerer arrives with routing fields stripped.
    let ice_before = encode_ice_candidate("ignored-id", &mangled_caller, "sess-1", "cand-before");
    answerer.send(Bytes::from(ice_before)).await.unwrap();
    let msg = recv_ws_msg(&mut caller_ws).await;
    let ice = msg.ice_candidate();
    assert_eq!(ice.session_key, "sess-1");
    assert_eq!(ice.candidate, "cand-before");
    assert!(ice.id.is_empty() && ice.socket_addr.is_empty());

    // WebRTC RelayResponse leaves both the answerer TCP stream and caller tcp_punch sink alive.
    let relay = encode_relay_response(&mangled_caller, "answer-sdp");
    answerer.send(Bytes::from(relay)).await.unwrap();
    assert_eq!(
        recv_ws_msg(&mut caller_ws)
            .await
            .relay_response()
            .webrtc_sdp_answer,
        "answer-sdp"
    );

    // Post-reply candidate on the same answerer stream still reaches the caller.
    let ice_after = encode_ice_candidate("", &mangled_caller, "sess-1", "cand-after");
    answerer.send(Bytes::from(ice_after)).await.unwrap();
    assert_eq!(
        recv_ws_msg(&mut caller_ws).await.ice_candidate().candidate,
        "cand-after"
    );

    // Caller-to-peer trickle ICE candidate routes by peer id to UDP with routing fields stripped.
    let ice_to_peer = encode_ice_candidate("peer-b", &[], "sess-1", "cand-caller");
    caller_ws
        .send(tungstenite::Message::Binary(ice_to_peer))
        .await
        .unwrap();
    match hbb_common::timeout(2_000, rx.recv())
        .await
        .expect("timed out waiting for caller IceCandidate")
        .expect("UDP channel closed")
    {
        Data::Msg(msg, dst) => {
            assert_eq!(dst, peer_addr);
            let ice = msg.ice_candidate();
            assert_eq!(ice.session_key, "sess-1");
            assert_eq!(ice.candidate, "cand-caller");
            assert!(ice.id.is_empty() && ice.socket_addr.is_empty());
        }
        other => panic!("unexpected UDP queue item: {:?}", other),
    }

    drop(caller_ws);
    hbb_common::timeout(2_000, ws_task)
        .await
        .expect("ws listener task did not exit")
        .unwrap()
        .unwrap();
    assert!(
        !rs.tcp_punch
            .lock()
            .await
            .contains_key(&try_into_v4(caller_addr)),
        "tcp_punch entry should be removed when caller disconnects"
    );

    // Late answerer candidate after caller disconnect drops cleanly without UDP emission.
    let ice_late = encode_ice_candidate("", &mangled_caller, "sess-1", "cand-late");
    answerer.send(Bytes::from(ice_late)).await.unwrap();
    drop(answerer);
    hbb_common::timeout(2_000, tcp_task)
        .await
        .expect("tcp listener task did not exit")
        .unwrap()
        .unwrap();
    assert!(rx.try_recv().is_err());
}

#[hbb_common::tokio::test]
async fn tcp_punch_preserves_order_after_punch_hole_sent_and_closes_non_webrtc_replies() {
    let (_db, mut rs, mut rx) = make_test_server().await;
    let peer_addr: SocketAddr = "203.0.113.20:21116".parse().unwrap();
    let peer_tcp_addr: SocketAddr = "203.0.113.20:50002".parse().unwrap();
    register_peer(&rs, "peer-tcp", peer_addr, true).await;

    let (tcp_sink, mut client_framed, client_addr) = open_tcp_pair().await;
    let mut opt_sink = Some(tcp_sink);
    let mut owned_punch = None;
    let mut punch_abort = None;
    let punch = encode_punch_hole_request("peer-tcp", "offer-tcp", false);
    assert!(
        rs.handle_tcp(
            &punch,
            &mut opt_sink,
            &mut owned_punch,
            &mut punch_abort,
            client_addr,
            "",
            false,
            None
        )
        .await
    );
    let mangled_client = match rx.try_recv().expect("expected PunchHole on UDP tx") {
        Data::Msg(msg, _) => msg.punch_hole().socket_addr.to_vec(),
        other => panic!("unexpected UDP queue item: {:?}", other),
    };

    let (ephemeral_sink_1, _ephemeral_peer_1, _) = open_tcp_pair().await;
    let phs = encode_punch_hole_sent(&mangled_client, "answer-tcp");
    assert!(
        rs.handle_tcp(
            &phs,
            &mut Some(ephemeral_sink_1),
            &mut None,
            &mut None,
            peer_tcp_addr,
            "",
            false,
            None
        )
        .await,
        "WebRTC PunchHoleSent must keep the sender socket open"
    );
    let ice_after = encode_ice_candidate("", &mangled_client, "sess-2", "cand-after-phs");
    assert!(
        rs.handle_tcp(
            &ice_after,
            &mut None,
            &mut None,
            &mut None,
            peer_tcp_addr,
            "",
            false,
            None
        )
        .await
    );

    assert_eq!(
        recv_tcp_msg(&mut client_framed)
            .await
            .punch_hole_response()
            .webrtc_sdp_answer,
        "answer-tcp"
    );
    let followup = recv_tcp_msg(&mut client_framed).await;
    assert_eq!(followup.ice_candidate().session_key, "sess-2");
    assert_eq!(followup.ice_candidate().candidate, "cand-after-phs");

    // One-shot non-WebRTC RelayResponse / PunchHoleSent must still close the sender socket.
    let (ephemeral_sink_2, _ephemeral_peer_2, _) = open_tcp_pair().await;
    let plain_relay = encode_relay_response(&mangled_client, "");
    assert!(
        !rs.handle_tcp(
            &plain_relay,
            &mut Some(ephemeral_sink_2),
            &mut None,
            &mut None,
            peer_tcp_addr,
            "",
            false,
            None
        )
        .await
    );
    let (ephemeral_sink_3, _ephemeral_peer_3, _) = open_tcp_pair().await;
    let plain_phs = encode_punch_hole_sent(&mangled_client, "");
    assert!(
        !rs.handle_tcp(
            &plain_phs,
            &mut Some(ephemeral_sink_3),
            &mut None,
            &mut None,
            peer_tcp_addr,
            "",
            false,
            None
        )
        .await
    );
    // Persistent registered peer sockets (sink already moved into ws_map/tcp_map) remain open.
    assert!(
        rs.handle_tcp(
            &plain_relay,
            &mut None,
            &mut None,
            &mut None,
            peer_tcp_addr,
            "",
            false,
            None
        )
        .await
    );
}

#[hbb_common::tokio::test]
async fn remove_tcp_punch_only_evicts_matching_arc_instance() {
    let (_db, rs, _rx) = make_test_server().await;
    let addr: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let (sink_old, _ws_old, _) = open_ws_pair().await;
    let (sink_new, _ws_new, _) = open_ws_pair().await;
    let mut opt_old = Some(sink_old);
    let mut opt_new = Some(sink_new);
    let mut owned_old = None;
    let mut owned_new = None;
    let mut abort_old = None;
    let mut abort_new = None;

    rs.register_tcp_punch(addr, &mut opt_old, &mut owned_old, &mut abort_old)
        .await;
    rs.register_tcp_punch(addr, &mut opt_new, &mut owned_new, &mut abort_new)
        .await;

    // Disconnecting a non-punch peer (`None`) or the superseded connection must keep `owned_new`.
    rs.remove_tcp_punch(addr, &None).await;
    rs.remove_tcp_punch(addr, &owned_old).await;
    assert!(rs.tcp_punch.lock().await.contains_key(&try_into_v4(addr)));

    rs.remove_tcp_punch(addr, &owned_new).await;
    assert!(!rs.tcp_punch.lock().await.contains_key(&try_into_v4(addr)));
}

#[hbb_common::tokio::test]
async fn stalled_punch_write_times_out_evicts_entry_and_signals_abort() {
    let (_db, rs, _rx) = make_test_server().await;
    let addr: SocketAddr = "127.0.0.1:45679".parse().unwrap();
    let (sink, _ws, _) = open_ws_pair().await;
    let mut opt_sink = Some(sink);
    let mut owned = None;
    let mut abort_rx = None;

    rs.register_tcp_punch(addr, &mut opt_sink, &mut owned, &mut abort_rx)
        .await;
    let punch = owned.clone().unwrap();
    let held = punch.sink.lock().await;

    let mut msg = RendezvousMessage::new();
    msg.set_ice_candidate(IceCandidate {
        session_key: "sess-timeout".to_owned(),
        candidate: "cand-timeout".to_owned(),
        ..Default::default()
    });
    hbb_common::timeout(
        500,
        rs.send_to_punch_sink_with_timeout(addr, msg.clone(), 50),
    )
    .await
    .expect("stalled tcp_punch lookup/eviction must not deadlock");
    drop(held);

    assert!(!rs.tcp_punch.lock().await.contains_key(&try_into_v4(addr)));
    hbb_common::timeout(500, abort_rx.as_mut().unwrap().changed())
        .await
        .expect("abort receiver should resolve immediately after timeout")
        .expect("abort sender should remain alive while owned handle exists");

    // Verify the production `send_to_punch_sink` entry point also drops the map
    // guard before evicting a poisoned/failed sink without deadlocking.
    let addr2: SocketAddr = "127.0.0.1:45680".parse().unwrap();
    let (sink2, _ws2, _) = open_ws_pair().await;
    let mut opt_sink2 = Some(sink2);
    let mut owned2 = None;
    let mut abort_rx2 = None;
    rs.register_tcp_punch(addr2, &mut opt_sink2, &mut owned2, &mut abort_rx2)
        .await;
    owned2.as_ref().unwrap().sink.lock().await.take();
    hbb_common::timeout(500, rs.send_to_punch_sink(addr2, msg))
        .await
        .expect("send_to_punch_sink failure cleanup must not deadlock");
    assert!(!rs.tcp_punch.lock().await.contains_key(&try_into_v4(addr2)));
    hbb_common::timeout(500, abort_rx2.as_mut().unwrap().changed())
        .await
        .expect("abort receiver should resolve after failed send")
        .expect("abort sender should remain alive while owned handle exists");
}

#[hbb_common::tokio::test]
async fn routes_id_candidates_to_ws_map_and_drops_invalid_or_stale_targets() {
    let (_db, mut rs, mut rx) = make_test_server().await;
    let src_addr: SocketAddr = "203.0.113.30:50003".parse().unwrap();

    let (peer_ws_sink, mut peer_ws, peer_ws_addr) = open_ws_pair().await;
    rs.ws_map.lock().await.insert(
        try_into_v4(peer_ws_addr),
        Arc::new(Mutex::new(peer_ws_sink)),
    );
    register_peer(&rs, "peer-ws", peer_ws_addr, true).await;

    register_peer(
        &rs,
        "peer-expired",
        "203.0.113.31:21116".parse().unwrap(),
        false,
    )
    .await;
    register_peer(&rs, "peer-zero", "0.0.0.0:0".parse().unwrap(), true).await;
    register_peer(
        &rs,
        "peer-fresh",
        "203.0.113.32:21116".parse().unwrap(),
        true,
    )
    .await;

    let to_ws = encode_ice_candidate("peer-ws", &[], "sess-3", "cand-ws");
    assert!(
        rs.handle_tcp(&to_ws, &mut None, &mut None, &mut None, src_addr, "", false, None)
            .await
    );
    assert_eq!(
        recv_ws_msg(&mut peer_ws).await.ice_candidate().candidate,
        "cand-ws"
    );

    let unknown_target = AddrMangle::encode("198.51.100.9:44444".parse().unwrap());
    for payload in [
        encode_ice_candidate("", &unknown_target, "sess-3", "cand-1"),
        encode_ice_candidate("peer-expired", &[], "sess-3", "cand-1"),
        encode_ice_candidate("peer-zero", &[], "sess-3", "cand-1"),
        encode_ice_candidate("peer-fresh", &[], "", "cand-1"),
        encode_ice_candidate("peer-fresh", &[], "sess-3", ""),
        encode_ice_candidate("", &[], "sess-3", "cand-1"),
    ] {
        assert!(
            rs.handle_tcp(&payload, &mut None, &mut None, &mut None, src_addr, "", false, None)
                .await
        );
    }

    assert!(rx.try_recv().is_err());
}
