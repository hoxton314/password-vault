//! Chrome native-messaging framing: a 32-bit length in **native byte order** (little-endian on
//! x86-64 and aarch64), then that many bytes of UTF-8 JSON. Same both ways.
//!
//! Limits: the browser refuses a host → browser message over 1 MiB (1024 × 1024 bytes) and kills
//! the host; browser → host may be up to 4 GiB, but nothing the extension sends us is more than a
//! few KiB, so we refuse anything over [`MAX_IN`] and end the connection (the length prefix is all
//! we have read; there is no way to resync after a bad length).

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest message the host sends (the browser's limit).
pub const MAX_OUT: usize = 1024 * 1024;
/// Largest message the host accepts.
pub const MAX_IN: usize = 64 * 1024;

/// Framing errors. Every one ends the connection.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// A length over the limit (or zero).
    #[error("message length {0} out of range")]
    BadLength(usize),
    /// Too large to send.
    #[error("outgoing message of {0} bytes is over the browser's 1 MiB limit")]
    TooLargeToSend(usize),
    /// The stream ended inside a message.
    #[error("truncated message")]
    Truncated,
    /// I/O.
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Reads one message. `Ok(None)` at a clean end of input (the browser closed the port).
pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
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
    let len = u32::from_ne_bytes(len) as usize;
    if len == 0 || len > MAX_IN {
        return Err(FrameError::BadLength(len));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            FrameError::Truncated
        } else {
            FrameError::Io(e)
        }
    })?;
    Ok(Some(buf))
}

/// Writes one message and flushes.
pub async fn write_message<W: AsyncWrite + Unpin>(w: &mut W, msg: &[u8]) -> Result<(), FrameError> {
    if msg.len() > MAX_OUT {
        return Err(FrameError::TooLargeToSend(msg.len()));
    }
    let len = u32::try_from(msg.len()).map_err(|_| FrameError::TooLargeToSend(msg.len()))?;
    w.write_all(&len.to_ne_bytes()).await?;
    w.write_all(msg).await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trip_native_order() {
        let mut out = Vec::new();
        write_message(&mut out, br#"{"type":"status"}"#)
            .await
            .unwrap();
        assert_eq!(&out[..4], &17u32.to_ne_bytes());
        let mut r = out.as_slice();
        assert_eq!(
            read_message(&mut r).await.unwrap().unwrap(),
            br#"{"type":"status"}"#
        );
        assert!(read_message(&mut r).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn limits_and_truncation() {
        // Zero and oversized lengths.
        for len in [0u32, (MAX_IN as u32) + 1, u32::MAX] {
            let b = len.to_ne_bytes();
            let mut r = &b[..];
            assert!(matches!(
                read_message(&mut r).await,
                Err(FrameError::BadLength(_))
            ));
        }
        // Exactly the limit is fine.
        let mut m = (MAX_IN as u32).to_ne_bytes().to_vec();
        m.extend(std::iter::repeat_n(b'x', MAX_IN));
        let mut r = m.as_slice();
        assert_eq!(read_message(&mut r).await.unwrap().unwrap().len(), MAX_IN);
        // Short length prefix, short body.
        let mut r = &[1u8, 0][..];
        assert!(matches!(
            read_message(&mut r).await,
            Err(FrameError::Truncated)
        ));
        let mut m = 10u32.to_ne_bytes().to_vec();
        m.extend_from_slice(b"abc");
        let mut r = m.as_slice();
        assert!(matches!(
            read_message(&mut r).await,
            Err(FrameError::Truncated)
        ));
        // Outgoing cap.
        let big = vec![b'x'; MAX_OUT + 1];
        let mut out = Vec::new();
        assert!(matches!(
            write_message(&mut out, &big).await,
            Err(FrameError::TooLargeToSend(_))
        ));
        assert!(out.is_empty());
        write_message(&mut out, &big[..MAX_OUT]).await.unwrap();
    }
}
