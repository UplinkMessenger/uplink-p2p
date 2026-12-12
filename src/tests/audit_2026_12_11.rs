//! The audit of 2026-12-11: tests of what it looked at, and of what it fixed.

use super::*;

/// M1: a channel open to all has 128 places for strangers' links, and nothing says how many one stranger may have. One
/// endpoint, one key, one address takes them all (a stream on each keeps it from being let go as idle), and the next
/// stranger is told the node is busy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_one_stranger_takes_every_strangers_place() {
    let mut host = hosting(201, None, vec![]).await;
    let hint = host.here().await;
    let greedy = by_hand(202).await;
    let mut held = Vec::new();
    for n in 0..128 {
        let conn = soon("a stranger's link", greedy.connect(at(host.id, &hint), ALPN)).await.unwrap_or_else(|e| panic!("link {n}: {e:#}"));
        let (mut send, mut recv) = soon("a stream", conn.open_bi()).await.expect("a stream");
        send.write_all(&[1]).await.expect("the channel");
        let mut answer = [0u8; 1];
        soon("the answer", recv.read_exact(&mut answer)).await.unwrap_or_else(|e| panic!("stream {n}: {e:#}"));
        assert_eq!(answer[0], 1, "stream {n} was not taken");
        held.push((conn, send, recv));
    }
    // Another stranger, who has done nothing: no place.
    let mut other = Dev::new(203);
    other.up().await;
    let (why, message) = other.open(1, host.id, 1, &hint).await.expect_err("a 129th stranger's link was taken");
    assert_eq!(why, OpenError::Unreachable);
    assert_eq!(message, "It has all the links it takes.");
    // And every one of the 128 is the same node's, as the host itself heard it.
    let mut from_greedy = 0;
    for event in host.drain().await {
        if let Event::Incoming { node, .. } = event {
            assert_eq!(node, *greedy.id().as_bytes());
            from_greedy += 1;
        }
    }
    assert_eq!(from_greedy, 128);
    drop(held);
    greedy.close().await;
}

/// L1 (fixed): callers that cannot be answered at the address they give (as a packet that only says it comes from a
/// friend's address cannot) took all four places that address may have, and the friend there was not answered. A few
/// packets a second keep it so. Asked to show the address is theirs from the third on, they take two, and the friend
/// gets in. Shown both ways: without the fix's limit, then with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_callers_that_cannot_be_answered_leave_room_at_their_address() {
    for fixed in [false, true] {
        let n = if fixed { 211 } else { 209 };
        // Ten seconds to say who they are, rather than three, stands for a stream of such packets.
        let usual = Limits { identity: Duration::from_secs(10), ..Limits::USUAL };
        let limits = if fixed { usual } else { Limits { retry_from_source: usize::MAX, ..usual } };
        let mut host = up_with(n, limits, None, vec![]).await;
        let hint = host.here().await;
        let mut friend = Dev::new(n + 1);
        friend.up().await;
        host.node.allow(friend.id, only(&[0]));
        let port = hint.addresses[0].parse::<SocketAddr>().unwrap().port();
        let _stalled = stall(host.id, port, 8).await;
        handshaking(&host, if fixed { 2 } else { 4 }).await;
        let opened = friend.open_within(1, host.id, 0, &hint, Duration::from_secs(4)).await;
        assert_eq!(opened.is_ok(), fixed, "fixed {fixed}: {opened:?}");
    }
}

/// A small, fixed stream of numbers (xorshift): the same inputs every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Commands read from a million random and changed buffers: never a panic, never a list or a text past its most.
#[test]
fn audit_commands_from_random_bytes_never_panic() {
    use crate::wire::{Command, FRAME_AT, MAX_ADDRESSES, MAX_HELPERS, MAX_LISTED, cmd};
    let mut rng = Rng(0x2026_1211);
    let mut start = vec![cmd::START, 1];
    start.extend_from_slice(&[7; 32]);
    start.extend_from_slice(&[1, 0, 20]);
    start.extend_from_slice(b"https://link.example");
    let mut open = vec![cmd::OPEN, 0, 0, 0, 9];
    open.extend_from_slice(&[3; 32]);
    open.extend_from_slice(&[1, 0, 0, 19, 136, 0, 0, 1, 14]);
    open.extend_from_slice(b"127.0.0.1:4433");
    let mut taken = vec![cmd::TAKEN, 0, 2];
    taken.extend_from_slice(&[1; 32]);
    let seeds = [start, open, taken, vec![cmd::DONE, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1], vec![cmd::ALLOW; 40], vec![cmd::SEND; 12]];
    let mut read = 0;
    for _ in 0..1_000_000 {
        let mut bytes = if rng.below(4) == 0 {
            let n = rng.below(200);
            (0..n).map(|_| rng.next() as u8).collect::<Vec<u8>>()
        } else {
            seeds[rng.below(seeds.len())].clone()
        };
        for _ in 0..rng.below(4) {
            match rng.below(3) {
                0 if !bytes.is_empty() => {
                    let at = rng.below(bytes.len());
                    bytes[at] = rng.next() as u8;
                }
                1 => bytes.truncate(rng.below(bytes.len() + 1)),
                _ => bytes.push(rng.next() as u8),
            }
        }
        match Command::decode(&bytes) {
            Ok(Command::Start(c)) => assert!(c.helpers.len() <= MAX_HELPERS),
            Ok(Command::Open { hint, .. }) => assert!(hint.addresses.len() <= MAX_ADDRESSES),
            Ok(Command::Taken { list }) => assert!(list.len() <= MAX_LISTED),
            Ok(Command::Done { list }) => assert!(list.len() <= MAX_LISTED),
            Ok(Command::Send { len, .. }) => assert_eq!(len, bytes.len() - FRAME_AT),
            Ok(_) => {}
            Err(_) => continue,
        }
        read += 1;
    }
    assert!(read > 10_000, "the run read {read} commands: it shows little");
}

/// Tor's SOCKS handshake given random and changed bytes: it ends (with a request or a refusal), and never panics.
#[tokio::test]
async fn audit_socks_handshakes_from_random_bytes_end() {
    use crate::tor::handshake;
    use tokio::io::AsyncWriteExt;
    let mut rng = Rng(0x50c5);
    let seed = b"\x05\x02\x00\x02\x01\x04host\x01x\x05\x01\x00\x03\x0bexample.com\x01\xbb";
    let mut asked = 0;
    for _ in 0..20_000 {
        let mut bytes = seed.to_vec();
        for _ in 0..rng.below(3) {
            let at = rng.below(bytes.len());
            bytes[at] = rng.next() as u8;
        }
        let (mut client, mut proxy) = tokio::io::duplex(2048);
        client.write_all(&bytes).await.unwrap();
        client.shutdown().await.unwrap();
        if timeout(Duration::from_secs(2), handshake(&mut proxy)).await.expect("the handshake never ended").is_ok() {
            asked += 1;
        }
    }
    assert!(asked > 1_000, "{asked} handshakes were taken: it shows little");
}
