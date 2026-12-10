use super::*;

use hbb_common::{
    bytes::Bytes, futures_util::sink::SinkExt, log, protobuf::Message as _, rendezvous_proto::*,
    try_into_v4, ResultType,
};
use std::net::SocketAddr;

impl RendezvousServer {
    /// Looks up a shared sink in the persistent registration maps (`ws_map`,
    /// `tcp_map`).
    #[inline]
    pub(crate) async fn lookup_registered_sink(
        &self,
        addr: SocketAddr,
    ) -> Option<Arc<Mutex<Sink>>> {
        let addr_v4 = try_into_v4(addr);
        let ws_sink = { self.ws_map.lock().await.get(&addr_v4).cloned() };
        if ws_sink.is_some() {
            return ws_sink;
        }
        self.tcp_map.lock().await.get(&addr_v4).cloned()
    }

    #[inline]
    pub(crate) async fn register_tcp_punch(
        &self,
        addr: SocketAddr,
        sink: &mut Option<Sink>,
        owned: &mut Option<PunchSink>,
        abort_rx: &mut Option<watch::Receiver<bool>>,
    ) {
        if let Some(s) = sink.take() {
            let (abort, rx) = watch::channel(false);
            let shared = Arc::new(PunchEntry {
                sink: Mutex::new(Some(s)),
                abort,
            });
            self.tcp_punch
                .lock()
                .await
                .insert(try_into_v4(addr), shared.clone());
            *owned = Some(shared);
            *abort_rx = Some(rx);
        }
    }

    #[inline]
    pub(crate) async fn remove_tcp_punch(&self, addr: SocketAddr, owned: &Option<PunchSink>) {
        let Some(owned) = owned else {
            return;
        };
        let addr_v4 = try_into_v4(addr);
        let mut map = self.tcp_punch.lock().await;
        if map.get(&addr_v4).is_some_and(|cur| Arc::ptr_eq(cur, owned)) {
            map.remove(&addr_v4);
        }
    }

    #[inline]
    pub(crate) async fn send_to_punch_sink(&self, addr: SocketAddr, msg: RendezvousMessage) {
        self.send_to_punch_sink_with_timeout(addr, msg, PUNCH_WRITE_TIMEOUT)
            .await;
    }

    pub(crate) async fn send_to_punch_sink_with_timeout(
        &self,
        addr: SocketAddr,
        msg: RendezvousMessage,
        timeout_ms: u64,
    ) {
        let addr_v4 = try_into_v4(addr);
        // Drop the map mutex guard before awaiting the per-entry lock/write so
        // failure eviction in `remove_tcp_punch` cannot self-deadlock under
        // Rust 2021 `if let` temporary lifetime rules.
        let punch = { self.tcp_punch.lock().await.get(&addr_v4).cloned() };
        let Some(punch) = punch else {
            return;
        };
        let outcome = hbb_common::timeout(timeout_ms, async {
            let mut guard = punch.sink.lock().await;
            // Take ownership across `.await` so cancelling on timeout drops the
            // sink instead of leaving a partial frame or desynced encrypted
            // `TcpSink` nonce counter reusable by subsequent waiters.
            let Some(mut sink) = guard.take() else {
                return false;
            };
            let ok = Self::send_to_sink(&mut sink, msg).await;
            if ok {
                *guard = Some(sink);
            }
            ok
        })
        .await;
        if !matches!(outcome, Ok(true)) {
            let _ = punch.abort.send(true);
            self.remove_tcp_punch(addr, &Some(punch)).await;
        }
    }

    #[inline]
    pub(crate) async fn send_to_tcp(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        // Send inline with bounded tcp_punch timeout and without removing the
        // entry on success so follow-up WebRTC trickle ICE frames stay ordered.
        let _ = self.send_to_tcp_sync(msg, addr).await;
    }

    #[inline]
    pub(crate) async fn send_to_sink(sink: &mut Sink, msg: RendezvousMessage) -> bool {
        let Ok(bytes) = msg.write_to_bytes() else {
            return true;
        };
        let res = match sink {
            Sink::TcpStream(s) => {
                let data = if let Some(enc) = s.encrypt.as_mut() {
                    Bytes::from(enc.enc(&bytes))
                } else {
                    Bytes::from(bytes)
                };
                s.inner.send(data).await.map_err(|err| err.to_string())
            }
            Sink::Ws(ws) => ws
                .send(tungstenite::Message::Binary(bytes))
                .await
                .map_err(|err| err.to_string()),
        };
        if let Err(err) = res {
            log::debug!("{err}");
            return false;
        }
        true
    }

    #[inline]
    pub(crate) async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        if let Some(sink_arc) = self.lookup_registered_sink(addr).await {
            let mut sink = sink_arc.lock().await;
            Self::send_to_sink(&mut *sink, msg).await;
            return Ok(());
        }
        self.send_to_punch_sink(addr, msg).await;
        Ok(())
    }
}
