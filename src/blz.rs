//! Backwards LZ77 ("BLZ") decompression used for the ExeFS `.code` file.
//!
//! The compressed stream ends with an 8-byte footer: a 24-bit size of the compressed part,
//! an 8-bit footer length, and a 32-bit count of extra bytes after decompression. Decoding
//! runs from the end of the buffer towards the start, in place.

/// Decompresses `data`. A footer with no extra size means the data is stored as is.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let n = data.len();
    if n < 8 {
        return Err("BLZ: data shorter than its footer".into());
    }
    let word = u32::from_le_bytes([data[n - 8], data[n - 7], data[n - 6], data[n - 5]]);
    let inc = u32::from_le_bytes([data[n - 4], data[n - 3], data[n - 2], data[n - 1]]) as usize;
    if inc == 0 {
        return Ok(data.to_vec());
    }
    let hdr_len = (word >> 24) as usize;
    let enc_len = (word & 0x00FF_FFFF) as usize;
    if hdr_len < 8 || hdr_len > n || enc_len > n || enc_len < hdr_len {
        return Err("BLZ: corrupt footer".into());
    }
    let dec_len = n + inc;
    let mut buf = vec![0u8; dec_len];
    buf[..n].copy_from_slice(data);
    let stop = n - enc_len;
    let mut pak = n - hdr_len;
    let mut raw = dec_len;
    'outer: while pak > stop {
        pak -= 1;
        let mut flags = buf[pak];
        for _ in 0..8 {
            if pak <= stop {
                break 'outer;
            }
            if flags & 0x80 == 0 {
                pak -= 1;
                if raw == 0 {
                    return Err("BLZ: output underflow".into());
                }
                raw -= 1;
                buf[raw] = buf[pak];
            } else {
                if pak < stop + 2 {
                    return Err("BLZ: truncated back-reference".into());
                }
                pak -= 1;
                let hi = buf[pak] as usize;
                pak -= 1;
                let lo = buf[pak] as usize;
                let dist = (((hi & 0xF) << 8) | lo) + 3;
                let len = (hi >> 4) + 3;
                for _ in 0..len {
                    if raw == 0 || raw + dist >= dec_len + 1 {
                        return Err("BLZ: bad back-reference".into());
                    }
                    raw -= 1;
                    buf[raw] = buf[raw + dist];
                }
            }
            flags <<= 1;
        }
    }
    if raw != stop {
        return Err(format!("BLZ: stream ended at 0x{:X}, expected 0x{:X}", raw, stop));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_data_is_returned_unchanged() {
        let mut d = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        d.extend_from_slice(&[0; 8]);
        assert_eq!(decompress(&d).unwrap(), d);
    }

    #[test]
    fn literals_and_back_references_expand() {
        // Uncompressed prefix "AB", then a stream read from its end: flags 0x18 (three
        // literals, two back-references), literals z y x, then two (len 18, dist 3) copies.
        let mut d = vec![b'A', b'B'];
        d.extend_from_slice(&[0x00, 0xF0, 0x00, 0xF0, b'x', b'y', b'z', 0x18]);
        let enc_len = 8 + 8;
        d.extend_from_slice(&((8u32 << 24) | enc_len).to_le_bytes());
        let out_len = 2 + 3 + 36;
        let inc = (out_len - (d.len() + 4)) as u32;
        d.extend_from_slice(&inc.to_le_bytes());
        let out = decompress(&d).unwrap();
        let mut want = b"AB".to_vec();
        for _ in 0..13 {
            want.extend_from_slice(b"xyz");
        }
        assert_eq!(out, want);
    }

    #[test]
    fn lying_footer_is_rejected() {
        let mut d = vec![0u8; 16];
        let l = d.len();
        d[l - 8..l - 4].copy_from_slice(&((8u32 << 24) | 500).to_le_bytes());
        d[l - 4..].copy_from_slice(&100u32.to_le_bytes());
        assert!(decompress(&d).is_err());
    }
}
