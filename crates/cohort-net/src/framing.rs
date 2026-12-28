//! Varint length-prefixed frames (spec §11.2) and the encrypted record layer.

use cohort_proto::session::{RecordCipher, MAX_RECORD};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::io;

/// Largest frame on the wire: a full record plus its AEAD tag.
pub const MAX_FRAME: usize = MAX_RECORD + 16;

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
    }
    let mut len = data.len() as u64;
    let mut hdr = Vec::with_capacity(5);
    loop {
        let b = (len & 0x7f) as u8;
        len >>= 7;
        if len == 0 {
            hdr.push(b);
            break;
        }
        hdr.push(b | 0x80);
    }
    w.write_all(&hdr).await?;
    w.write_all(data).await?;
    w.flush().await
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len: u64 = 0;
    for i in 0..5 {
        let mut b = [0u8; 1];
        r.read_exact(&mut b).await?;
        len |= u64::from(b[0] & 0x7f) << (7 * i);
        if b[0] & 0x80 == 0 {
            if i > 0 && b[0] == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "non-minimal varint"));
            }
            if len as usize > MAX_FRAME {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
            }
            let mut buf = vec![0u8; len as usize];
            r.read_exact(&mut buf).await?;
            return Ok(buf);
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "varint too long"))
}

fn bad(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

pub async fn send_record<W: AsyncWrite + Unpin>(w: &mut W, c: &mut RecordCipher, pt: &[u8]) -> io::Result<()> {
    let ct = c.seal(pt).map_err(bad)?;
    write_frame(w, &ct).await
}

pub async fn recv_record<R: AsyncRead + Unpin>(r: &mut R, c: &mut RecordCipher) -> io::Result<Vec<u8>> {
    let ct = read_frame(r).await?;
    c.open(&ct).map_err(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        futures::executor::block_on(async {
            for n in [0usize, 1, 127, 128, 300, 70_000] {
                let data = vec![7u8; n];
                let mut buf = Vec::new();
                write_frame(&mut buf, &data).await.unwrap();
                let mut r = &buf[..];
                assert_eq!(read_frame(&mut r).await.unwrap(), data);
            }
            let mut r = &[0x80u8, 0x00][..];
            assert!(read_frame(&mut r).await.is_err(), "non-minimal");
        });
    }
}
