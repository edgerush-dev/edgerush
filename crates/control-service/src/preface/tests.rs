use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

/// Long enough for anything a test waits on to happen on a loaded machine.
const WAIT: Duration = Duration::from_secs(10);

/// What follows a caller's preface: its SETTINGS frame, empty.
const SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

/// A connection's two ends: the caller's, and the one read here.
fn connection() -> (DuplexStream, DuplexStream) {
    duplex(1024)
}

/// Everything `prefaced` gives, until its caller's end closes.
async fn given(mut prefaced: Prefaced<DuplexStream>) -> Vec<u8> {
    let mut all = Vec::new();
    tokio::time::timeout(WAIT, prefaced.read_to_end(&mut all))
        .await
        .unwrap()
        .unwrap();
    all
}

/// The preface read from `ours`, its caller having sent it.
async fn prefaced(ours: DuplexStream) -> Prefaced<DuplexStream> {
    tokio::time::timeout(WAIT, read(ours))
        .await
        .expect("waited on a preface sent whole")
        .unwrap()
}

/// The preface read is given first, then what came after it, once and in order: nothing
/// past it was taken from the connection.
#[tokio::test]
async fn the_preface_is_given_first_and_what_follows_from_the_connection() {
    let (mut caller, ours) = connection();
    caller
        .write_all(&[&PREFACE[..], SETTINGS].concat())
        .await
        .unwrap();
    let prefaced = prefaced(ours).await;
    drop(caller);
    assert_eq!(given(prefaced).await, [&PREFACE[..], SETTINGS].concat());
}

/// A preface that comes a byte at a time is waited for to its last.
#[tokio::test]
async fn a_preface_sent_a_byte_at_a_time_is_waited_for_to_its_end() {
    let (mut caller, ours) = connection();
    let mut reading = tokio::spawn(read(ours));
    for byte in &PREFACE[..PREFACE.len() - 1] {
        caller.write_all(&[*byte]).await.unwrap();
        tokio::task::yield_now().await;
    }
    let early = tokio::time::timeout(Duration::from_millis(100), &mut reading).await;
    assert!(early.is_err(), "done a byte short of the preface");
    caller
        .write_all(&PREFACE[PREFACE.len() - 1..])
        .await
        .unwrap();
    let prefaced = tokio::time::timeout(WAIT, reading)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(caller);
    assert_eq!(given(prefaced).await, PREFACE);
}

/// Bytes that are not the preface go on as soon as one differs, as they came, for the
/// server to refuse as it would have itself: nothing more is waited for.
#[tokio::test]
async fn bytes_that_are_not_the_preface_go_on_at_once() {
    let (mut caller, ours) = connection();
    let request = b"GET / HTTP/1.1\r\n";
    assert!(request.len() < PREFACE.len());
    caller.write_all(request).await.unwrap();
    let prefaced = tokio::time::timeout(WAIT, read(ours))
        .await
        .expect("waited for more than showed it was not the preface")
        .unwrap();
    drop(caller);
    assert_eq!(given(prefaced).await, request);
}

/// A connection that ends part way through the preface is an error, as one that ends
/// before it.
#[tokio::test]
async fn a_connection_that_ends_before_its_preface_is_an_error() {
    for sent in [0, 10] {
        let (mut caller, ours) = connection();
        caller.write_all(&PREFACE[..sent]).await.unwrap();
        drop(caller);
        let read = tokio::time::timeout(WAIT, read(ours)).await.unwrap();
        assert_eq!(
            read.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof,
            "{sent}"
        );
    }
}

/// A reader with less room than the preface is given it in pieces, then the rest.
#[tokio::test]
async fn a_reader_with_little_room_is_given_the_preface_in_pieces() {
    let (mut caller, ours) = connection();
    caller
        .write_all(&[&PREFACE[..], SETTINGS].concat())
        .await
        .unwrap();
    let mut prefaced = prefaced(ours).await;
    drop(caller);
    let mut all = Vec::new();
    let mut piece = [0; 5];
    loop {
        let n = tokio::time::timeout(WAIT, prefaced.read(&mut piece))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        assert!(n <= piece.len());
        all.extend_from_slice(&piece[..n]);
    }
    assert_eq!(all, [&PREFACE[..], SETTINGS].concat());
}

/// What is written goes to the connection, as written.
#[tokio::test]
async fn writes_go_to_the_connection() {
    let (mut caller, ours) = connection();
    caller.write_all(PREFACE).await.unwrap();
    let mut prefaced = prefaced(ours).await;
    prefaced.write_all(SETTINGS).await.unwrap();
    prefaced.flush().await.unwrap();
    let mut heard = [0; SETTINGS.len()];
    tokio::time::timeout(WAIT, caller.read_exact(&mut heard))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(heard, SETTINGS);
}
