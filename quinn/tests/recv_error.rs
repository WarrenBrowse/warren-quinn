//! A receive error other than `WouldBlock` must reach the endpoint driver,
//! which decides whether it is fatal. Swallowing it and polling again leaves
//! tokio's readiness set, so the poll can spin without ever yielding (seen
//! as a pegged core after the bound interface went away).

// On Linux the poll below never returned within 5 s (a Debian 13 x86_64 host)
// while a plain `recv` on the same kind of socket returned ECONNREFUSED: the
// pending error does not reach tokio as read readiness there. The spin this
// guards against was seen on Apple platforms, where the test runs and passes.
#![cfg(all(
    feature = "runtime-tokio",
    not(any(target_os = "linux", target_os = "android"))
))]

use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::UdpSocket;
use std::sync::mpsc;
use std::time::Duration;

use quinn::udp::RecvMeta;
use quinn::{Runtime, TokioRuntime};

#[test]
fn a_receive_error_is_returned_rather_than_swallowed() {
    let (tx, rx) = mpsc::channel();
    // On its own thread: a poll that never returns cannot be timed out from
    // inside the runtime it blocks.
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let outcome: io::Result<usize> = runtime.block_on(async {
            let closed = UdpSocket::bind("127.0.0.1:0").expect("bind probe");
            let closed_addr = closed.local_addr().expect("probe addr");
            drop(closed);
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
            socket.connect(closed_addr).expect("connect");
            // The port is closed: the ICMP port unreachable leaves a pending
            // connection-refused error on the connected socket.
            socket.send(b"probe").expect("send");
            std::thread::sleep(Duration::from_millis(100));
            let socket = TokioRuntime.wrap_udp_socket(socket).expect("wrap");
            let mut buf = [0u8; 2048];
            let mut meta = [RecvMeta::default()];
            poll_fn(|cx| {
                let mut bufs = [IoSliceMut::new(&mut buf)];
                socket.poll_recv(cx, &mut bufs, &mut meta)
            })
            .await
        });
        let _ = tx.send(outcome.map_err(|e| e.kind()));
    });

    let outcome = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("poll_recv never returned: the receive error was swallowed");

    assert_eq!(outcome, Err(io::ErrorKind::ConnectionRefused));
}
