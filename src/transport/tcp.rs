//! DNS over TCP framing, shared by downstream and upstream connections.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = stream.read_u16().await?;
    read_frame_body(stream, length).await
}

pub(crate) async fn read_frame_body(
    stream: &mut (impl AsyncRead + Unpin),
    length: u16,
) -> io::Result<Vec<u8>> {
    let length = usize::from(length);
    if length < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS frame shorter than header",
        ));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    let length = u16::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DNS frame exceeds 65535 bytes"))?;
    let total = 2 + bytes.len();
    if total <= 2048 {
        let mut frame = [0u8; 2048];
        frame[0..2].copy_from_slice(&length.to_be_bytes());
        frame[2..total].copy_from_slice(bytes);
        stream.write_all(&frame[..total]).await
    } else {
        let mut frame = Vec::with_capacity(total);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(bytes);
        stream.write_all(&frame).await
    }
}
