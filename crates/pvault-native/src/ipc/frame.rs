//! Frame codec: `u32` big-endian length + CBOR payload (see the [module docs](super)).

use std::io;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

/// Largest payload: 4 MiB. Big enough for an import plan of thousands of entries; small enough that
/// a misbehaving peer can't make the other side allocate much.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// A framing or encoding failure. Never quotes payload bytes.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// Socket error.
    #[error("ipc i/o: {0}")]
    Io(#[from] io::Error),
    /// The length prefix is over [`MAX_FRAME_BYTES`].
    #[error("ipc frame too large ({0} bytes)")]
    TooLarge(usize),
    /// A zero-length frame.
    #[error("empty ipc frame")]
    Empty,
    /// The connection ended inside a frame.
    #[error("ipc connection closed mid-frame")]
    Truncated,
    /// The payload isn't a valid message.
    #[error("undecodable ipc frame")]
    Decode,
    /// The message couldn't be encoded (a bug).
    #[error("ipc encode failed")]
    Encode,
}

/// A `Vec` writer that wipes its old buffer whenever it grows, so encoding a secret leaves no stray
/// copies in freed memory.
struct WipingWriter(Zeroizing<Vec<u8>>);

impl io::Write for WipingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let need = self.0.len() + buf.len();
        if need > MAX_FRAME_BYTES + 4 {
            return Err(io::Error::other("frame too large"));
        }
        if need > self.0.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity(need.max(self.0.capacity() * 2)));
            bigger.extend_from_slice(&self.0);
            self.0 = bigger;
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encodes `msg` as a whole frame (length prefix included), in a wiped buffer.
pub fn encode<T: Serialize>(msg: &T) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut w = WipingWriter(Zeroizing::new(Vec::with_capacity(256)));
    w.0.extend_from_slice(&[0; 4]);
    ciborium::into_writer(msg, &mut w).map_err(|e| match e {
        ciborium::ser::Error::Io(_) => FrameError::TooLarge(w.0.len()),
        ciborium::ser::Error::Value(_) => FrameError::Encode,
    })?;
    let len = w.0.len() - 4;
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(len));
    }
    let prefix = u32::try_from(len).map_err(|_| FrameError::TooLarge(len))?;
    w.0[..4].copy_from_slice(&prefix.to_be_bytes());
    Ok(w.0)
}

/// Decodes one payload (without the length prefix). Trailing bytes are an error. Every string and
/// byte string is read through one wiped scratch buffer as long as the payload.
pub fn decode<T: DeserializeOwned>(payload: &[u8]) -> Result<T, FrameError> {
    let mut scratch = Zeroizing::new(vec![0u8; payload.len().max(64)]);
    let mut rest = payload;
    let v = ciborium::de::from_reader_with_buffer(&mut rest, &mut scratch)
        .map_err(|_| FrameError::Decode)?;
    if !rest.is_empty() {
        return Err(FrameError::Decode);
    }
    Ok(v)
}

/// Writes a whole frame from [`encode`] and flushes.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8]) -> Result<(), FrameError> {
    w.write_all(frame).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame's payload. `Ok(None)` = the peer closed cleanly between frames.
///
/// Not cancel-safe: run it in a task of its own, not as one arm of a `select!` loop.
pub async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        let n = r.read(&mut len[got..]).await?;
        if n == 0 {
            return if got == 0 {
                Ok(None)
            } else {
                Err(FrameError::Truncated)
            };
        }
        got += n;
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(len));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    match r.read_exact(&mut buf).await {
        Ok(_) => Ok(Some(buf)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(FrameError::Truncated),
        Err(e) => Err(e.into()),
    }
}

/// Looks for `{"<variant>": {"id": <n>, …}}` in a payload that didn't decode as a known message, so
/// the other side can still answer (or fail) that one id.
fn peek_id(payload: &[u8], variant: &str) -> Option<u64> {
    let mut scratch = Zeroizing::new(vec![0u8; payload.len().max(64)]);
    let mut value: ciborium::Value =
        ciborium::de::from_reader_with_buffer(payload, &mut scratch).ok()?;
    let id = (|| {
        let (k, inner) = value.as_map()?.first()?;
        if k.as_text()? != variant {
            return None;
        }
        inner
            .as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("id"))
            .and_then(|(_, v)| v.as_integer())
            .and_then(|i| u64::try_from(i).ok())
    })();
    wipe_value(&mut value);
    id
}

/// Wipes the strings and byte strings of a decoded `Value` (it may hold a secret field of a
/// request this build doesn't know).
fn wipe_value(v: &mut ciborium::Value) {
    match v {
        ciborium::Value::Bytes(b) => b.zeroize(),
        ciborium::Value::Text(t) => t.zeroize(),
        ciborium::Value::Array(a) => a.iter_mut().for_each(wipe_value),
        ciborium::Value::Map(m) => m.iter_mut().for_each(|(k, v)| {
            wipe_value(k);
            wipe_value(v);
        }),
        ciborium::Value::Tag(_, inner) => wipe_value(inner),
        _ => {}
    }
}

/// The id of a `Request` frame from a newer client (see `peek_id`).
pub fn peek_request_id(payload: &[u8]) -> Option<u64> {
    peek_id(payload, "Request")
}

/// The id of a `Response` frame from a newer daemon.
pub fn peek_response_id(payload: &[u8]) -> Option<u64> {
    peek_id(payload, "Response")
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;

    async fn roundtrip<T: Serialize + DeserializeOwned>(msg: &T) -> T {
        let frame = encode(msg).unwrap();
        let mut r: &[u8] = &frame;
        let payload = read_frame(&mut r).await.unwrap().unwrap();
        assert!(r.is_empty());
        decode(&payload).unwrap()
    }

    /// D117: the new import formats and fields between peers of different versions.
    #[tokio::test]
    async fn import_formats_and_older_peers() {
        #[derive(Debug, PartialEq, Serialize, serde::Deserialize)]
        enum OldFormat {
            EdgeCsv,
            AppleCsv,
            #[serde(other)]
            Unknown,
        }
        #[derive(Serialize, serde::Deserialize)]
        struct OldRow {
            row: u32,
            reason: String,
            had_otp: bool,
        }
        #[derive(Serialize, serde::Deserialize)]
        struct OldPlan {
            plan_id: u64,
            entries: Vec<OldEntry>,
            not_imported: Vec<OldRow>,
        }
        #[derive(Serialize, serde::Deserialize)]
        struct OldEntry {
            index: u32,
            title: String,
            username: Option<String>,
            url: Option<String>,
            action: String,
            warnings: Vec<String>,
        }
        fn recode<A: Serialize, B: DeserializeOwned>(a: &A) -> B {
            let frame = encode(a).unwrap();
            decode(&frame[4..]).unwrap()
        }

        for f in [
            ImportFormat::Auto,
            ImportFormat::BitwardenCsv,
            ImportFormat::OnePasswordCsv,
            ImportFormat::KeePassXcCsv,
            ImportFormat::KeePass2Csv,
            ImportFormat::FirefoxCsv,
        ] {
            assert_eq!(roundtrip(&f).await, f);
            assert_eq!(recode::<_, OldFormat>(&f), OldFormat::Unknown);
        }
        assert_eq!(
            recode::<_, OldFormat>(&ImportFormat::EdgeCsv),
            OldFormat::EdgeCsv
        );
        assert_eq!(
            recode::<_, ImportFormat>(&OldFormat::AppleCsv),
            ImportFormat::AppleCsv
        );

        // A new daemon's plan at an older client, and the other way round.
        let new = ImportPlanView {
            plan_id: 3,
            entries: vec![ImportEntryView {
                title: "Mail".into(),
                has_fields: true,
                archived: true,
                ..ImportEntryView::default()
            }],
            not_imported: vec![ImportSkippedRowView {
                row: 4,
                had_fields: true,
                ..ImportSkippedRowView::default()
            }],
            format: ImportFormat::FirefoxCsv,
            ..ImportPlanView::default()
        };
        let old: OldPlan = recode(&new);
        assert_eq!((old.plan_id, old.not_imported[0].row), (3, 4));
        let back: ImportPlanView = recode(&old);
        assert_eq!(back.format, ImportFormat::Unknown);
        assert_eq!(back.format.name(), None);
        assert!(!back.entries[0].has_fields && !back.entries[0].archived);
        assert!(!back.not_imported[0].had_fields);
    }

    #[tokio::test]
    async fn request_roundtrip_keeps_secret_and_hides_it() {
        let msg = ClientMsg::Request(RequestFrame {
            id: 7,
            request: Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("synthetic-mp-ż"),
            },
        });
        assert!(!format!("{msg:?}").contains("synthetic"));
        match roundtrip(&msg).await {
            ClientMsg::Request(RequestFrame {
                id: 7,
                request: Request::UnlockWithPassword { master_password },
            }) => assert_eq!(master_password.expose_str(), Some("synthetic-mp-ż")),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn server_messages_roundtrip() {
        let status = SessionStatus {
            state: SessionState::Locked,
            username: Some("u".into()),
            quick_unlock_available: true,
            idle_lock_in_seconds: None,
            mp_required_in_seconds: Some(3),
            restore_pending: false,
            ..Default::default()
        };
        let m = roundtrip(&ServerMsg::Event(Event::StateChanged(status.clone()))).await;
        assert!(matches!(m, ServerMsg::Event(Event::StateChanged(s)) if s == status));
        let m = roundtrip(&ServerMsg::Response(ResponseFrame {
            id: 1,
            result: Err(IpcError::new(ErrorCode::Locked, "locked")),
        }))
        .await;
        assert!(matches!(
            m,
            ServerMsg::Response(ResponseFrame {
                id: 1,
                result: Err(IpcError {
                    code: ErrorCode::Locked,
                    ..
                })
            })
        ));
    }

    #[tokio::test]
    async fn clean_eof_truncation_and_limits() {
        let mut empty: &[u8] = &[];
        assert!(read_frame(&mut empty).await.unwrap().is_none());
        let mut partial_header: &[u8] = &[0, 0];
        assert!(matches!(
            read_frame(&mut partial_header).await,
            Err(FrameError::Truncated)
        ));
        let mut short: &[u8] = &[0, 0, 0, 5, 1, 2];
        assert!(matches!(
            read_frame(&mut short).await,
            Err(FrameError::Truncated)
        ));
        let mut zero: &[u8] = &[0, 0, 0, 0];
        assert!(matches!(
            read_frame(&mut zero).await,
            Err(FrameError::Empty)
        ));
        let big = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
        let mut r: &[u8] = &big;
        assert!(matches!(
            read_frame(&mut r).await,
            Err(FrameError::TooLarge(_))
        ));
    }

    #[test]
    fn oversize_message_refused_on_encode() {
        let msg = ClientMsg::Request(RequestFrame {
            id: 1,
            request: Request::RevealField {
                item: "x".repeat(MAX_FRAME_BYTES),
                field: "f".into(),
            },
        });
        assert!(matches!(encode(&msg), Err(FrameError::TooLarge(_))));
    }

    #[test]
    fn garbage_and_trailing_bytes() {
        assert!(matches!(
            decode::<ClientMsg>(&[0xff, 0x00, 0x13]),
            Err(FrameError::Decode)
        ));
        let frame = encode(&ClientMsg::Hello(Hello {
            protocol: 1,
            client: ClientKind::Cli,
            client_version: "0".into(),
        }))
        .unwrap();
        let mut payload = frame[4..].to_vec();
        decode::<ClientMsg>(&payload).unwrap();
        payload.push(0);
        assert!(matches!(
            decode::<ClientMsg>(&payload),
            Err(FrameError::Decode)
        ));
    }

    #[derive(Serialize)]
    enum FutureClientMsg {
        Request { id: u64, request: FutureRequest },
    }
    #[derive(Serialize)]
    enum FutureRequest {
        TeleportItem { item: String },
    }

    #[test]
    fn unknown_request_still_yields_its_id() {
        let frame = encode(&FutureClientMsg::Request {
            id: 42,
            request: FutureRequest::TeleportItem { item: "i".into() },
        })
        .unwrap();
        assert!(decode::<ClientMsg>(&frame[4..]).is_err());
        assert_eq!(peek_request_id(&frame[4..]), Some(42));
        assert_eq!(peek_response_id(&frame[4..]), None);
        assert_eq!(peek_request_id(&[0xff]), None);
    }

    /// What a daemon from before `GetAutostart` / `SetAutostart` sees: it can't decode them, but
    /// it reads the id and answers `Unsupported` (server.rs); a current one round-trips them.
    #[test]
    fn autostart_requests_old_and_new() {
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        enum OldClientMsg {
            Request(OldFrame),
        }
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct OldFrame {
            id: u64,
            request: OldRequest,
        }
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        enum OldRequest {
            Status,
            Lock,
        }
        for (id, request) in [
            (5, Request::GetAutostart),
            (6, Request::SetAutostart { on: true }),
        ] {
            let name = request.name();
            let frame = encode(&ClientMsg::Request(RequestFrame { id, request })).unwrap();
            assert!(decode::<OldClientMsg>(&frame[4..]).is_err(), "{name}");
            assert_eq!(peek_request_id(&frame[4..]), Some(id), "{name}");
            match decode::<ClientMsg>(&frame[4..]).unwrap() {
                ClientMsg::Request(RequestFrame { id: got, request }) => {
                    assert_eq!(got, id);
                    assert_eq!(request.name(), name);
                    assert!(!request.needs_unlock());
                }
                other => panic!("{other:?}"),
            }
        }
        let reply = encode(&ServerMsg::Response(ResponseFrame {
            id: 6,
            result: Ok(Reply::Autostart {
                supported: true,
                on: true,
            }),
        }))
        .unwrap();
        match decode::<ServerMsg>(&reply[4..]).unwrap() {
            ServerMsg::Response(ResponseFrame {
                id: 6,
                result:
                    Ok(Reply::Autostart {
                        supported: true,
                        on: true,
                    }),
            }) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unknown_enum_values_fall_back() {
        #[derive(Serialize)]
        enum NewState {
            Hibernating,
        }
        let frame = encode(&NewState::Hibernating).unwrap();
        assert_eq!(
            decode::<SessionState>(&frame[4..]).unwrap(),
            SessionState::Unknown
        );
    }
}
