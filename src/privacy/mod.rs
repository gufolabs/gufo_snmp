// ------------------------------------------------------------------------
// Gufo SNMP: SNMP v3 privacy primitives
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

mod aes;
mod des;

use crate::ber::BerEncoder;
use crate::buf::{Arena, Buffer};
use crate::error::{SnmpError, SnmpResult};
use crate::snmp::msg::v3::{ScopedPdu, UsmParameters};
use rand::Rng;

const AES_BLOCK: usize = 16;
const DES_BLOCK: usize = 8;

// USM privacy algorithm wire codes
pub const PRIV_NOPRIV: u8 = 0;
pub const PRIV_DES: u8 = 1;
pub const PRIV_AES128: u8 = 2;
pub const PRIV_AES192: u8 = 3;
pub const PRIV_AES256: u8 = 4;

// Privacy key
#[derive(Default)]
pub enum PrivKey {
    // No privacy
    #[default]
    NoPriv,
    // DES-CBC (RFC 3414): 8-byte key + 8-byte pre-IV
    Des {
        key: [u8; 16],
        salt: u32,
        iv: [u8; 8],
    },
    // AES-CFB (RFC 3826): 128, 192 or 256 bits
    Aes {
        key: [u8; 32],
        key_len: usize,
        salt: u64,
        iv: [u8; 16],
    },
}

impl PrivKey {
    // Create an empty key for the given privacy algorithm
    pub fn new(alg: u8) -> SnmpResult<Self> {
        Ok(match alg {
            PRIV_NOPRIV => PrivKey::NoPriv,
            PRIV_DES => PrivKey::Des {
                key: [0; 16],
                salt: 0,
                iv: [0; 8],
            },
            PRIV_AES128 => PrivKey::Aes {
                key: [0; 32],
                key_len: 16,
                salt: 0,
                iv: [0; 16],
            },
            PRIV_AES192 => PrivKey::Aes {
                key: [0; 32],
                key_len: 24,
                salt: 0,
                iv: [0; 16],
            },
            PRIV_AES256 => PrivKey::Aes {
                key: [0; 32],
                key_len: 32,
                salt: 0,
                iv: [0; 16],
            },
            _ => return Err(SnmpError::InvalidVersion(alg)),
        })
    }
    // Privacy is enabled
    pub fn has_priv(&self) -> bool {
        !matches!(self, PrivKey::NoPriv)
    }
    // Set the localized key and initialize a random salt
    pub fn as_localized(&mut self, key: &[u8]) -> SnmpResult<()> {
        match self {
            PrivKey::NoPriv => Err(SnmpError::NotImplemented),
            PrivKey::Des { key: k, salt, .. } => {
                if key.len() < 16 {
                    return Err(SnmpError::InvalidKey);
                }
                k.copy_from_slice(&key[..16]);
                *salt = rand::rng().random();
                Ok(())
            }
            PrivKey::Aes {
                key: k,
                key_len,
                salt,
                ..
            } => {
                if key.len() < *key_len {
                    return Err(SnmpError::InvalidKey);
                }
                k[..*key_len].copy_from_slice(&key[..*key_len]);
                *salt = rand::rng().random();
                Ok(())
            }
        }
    }
    // Encrypt the scoped PDU into the buffer.
    // Returns (ciphertext, privacy parameters)
    pub fn encrypt<'a, 'b>(
        &'a mut self,
        pdu: &ScopedPdu<'_>,
        boots: u32,
        time: u32,
        buf: &'b mut Buffer,
    ) -> SnmpResult<(&'b [u8], &'a [u8])> {
        match self {
            PrivKey::NoPriv => Err(SnmpError::NotImplemented),
            PrivKey::Des { key, salt, iv } => {
                // IV: boots | salt
                iv[..4].copy_from_slice(&boots.to_be_bytes());
                iv[4..].copy_from_slice(&salt.to_be_bytes());
                *salt = salt.wrapping_add(1);
                // DES IV: salt XOR pre-IV
                let mut ivx = [0u8; 8];
                for i in 0..8 {
                    ivx[i] = iv[i] ^ key[8 + i];
                }
                let padded_len = prepare_data(pdu, buf, DES_BLOCK)?;
                let b = buf.data_mut();
                des::encrypt_cbc(&key[..8], &ivx, &mut b[..padded_len])?;
                Ok((&b[..padded_len], iv))
            }
            PrivKey::Aes {
                key,
                key_len,
                salt,
                iv,
            } => {
                // IV: boots | time | salt
                iv[..4].copy_from_slice(&boots.to_be_bytes());
                iv[4..8].copy_from_slice(&time.to_be_bytes());
                iv[8..].copy_from_slice(&salt.to_be_bytes());
                *salt = salt.wrapping_add(1);
                let padded_len = prepare_data(pdu, buf, AES_BLOCK)?;
                let b = buf.data_mut();
                aes::encrypt_cfb(*key_len, &key[..*key_len], iv, &mut b[..padded_len])?;
                // Wire privacy parameters: the 8-byte salt (RFC 3826)
                Ok((&b[..padded_len], &iv[8..]))
            }
        }
    }
    // Decrypt the scoped PDU into the scratch
    // buffer, allocating parsed varbinds in the
    // given arena. The result must not outlive
    // the arena.
    pub fn decrypt<'b>(
        &self,
        data: &[u8],
        usm: &UsmParameters<'_>,
        buf: &'b mut Buffer,
        arena: &'b Arena,
    ) -> SnmpResult<ScopedPdu<'b>> {
        match self {
            PrivKey::NoPriv => Err(SnmpError::NotImplemented),
            PrivKey::Des { key, .. } => {
                // DES IV: salt XOR pre-IV
                if usm.privacy_params.len() < 8 {
                    return Err(SnmpError::InvalidKey);
                }
                let mut iv = [0u8; 8];
                for i in 0..8 {
                    iv[i] = usm.privacy_params[i] ^ key[8 + i];
                }
                buf.reset();
                buf.skip(data.len());
                let b = buf.data_mut();
                des::decrypt_cbc(&key[..8], &iv, data, b)?;
                ScopedPdu::try_from_in(buf.data(), arena)
            }
            PrivKey::Aes { key, key_len, .. } => {
                // IV: boots | time | salt
                if usm.privacy_params.len() < 8 {
                    return Err(SnmpError::InvalidKey);
                }
                let mut iv = [0u8; 16];
                iv[..4].copy_from_slice(&(usm.engine_boots as u32).to_be_bytes());
                iv[4..8].copy_from_slice(&(usm.engine_time as u32).to_be_bytes());
                iv[8..].copy_from_slice(&usm.privacy_params[..8]);
                buf.reset();
                buf.skip(data.len());
                let b = buf.data_mut();
                aes::decrypt_cfb(*key_len, &key[..*key_len], &iv, data, b)?;
                ScopedPdu::try_from_in(buf.data(), arena)
            }
        }
    }
}

// Padded length for the block size
#[inline]
fn get_padded_len(buf_len: usize, block_size: usize) -> usize {
    let rem = buf_len % block_size;
    if rem == 0 {
        buf_len
    } else {
        buf_len - rem + block_size
    }
}

// Serialize the scoped PDU into the buffer with the
// RFC padding. Returns the padded length.
fn prepare_data(pdu: &ScopedPdu<'_>, buf: &mut Buffer, block: usize) -> SnmpResult<usize> {
    buf.reset();
    buf.skip(block);
    pdu.push_ber(buf)?;
    let scoped_len = buf.len() - block;
    let padded_len = get_padded_len(scoped_len, block);
    let pad_len = padded_len - scoped_len;
    if pad_len > 0 {
        buf.fill_u8(scoped_len, pad_len as u8, pad_len)?;
    }
    Ok(padded_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ber::SnmpOid;
    use crate::snmp::pdu::SnmpPdu;
    use crate::snmp::pdu::get::SnmpGet;

    const BOOTS: u32 = 42;
    const TIME: u32 = 1337;

    // Test scoped PDU
    fn test_pdu<'a>(arena: &'a Arena) -> ScopedPdu<'a> {
        let mut vars = Vec::with_capacity_in(1, arena);
        vars.push(SnmpOid::try_from("1.3.6.1.2.1.1.30").unwrap());
        ScopedPdu {
            engine_id: b"\x80\x00\x1f".as_ref(),
            pdu: SnmpPdu::GetRequest(SnmpGet {
                request_id: 99,
                vars,
            }),
        }
    }
    // Build a key of the given algorithm from the raw key
    fn make_key(alg: u8, key: &[u8]) -> SnmpResult<PrivKey> {
        let mut pk = PrivKey::new(alg)?;
        pk.as_localized(key)?;
        Ok(pk)
    }
    // Encrypt with one session key and decrypt with another
    // (the same key, as on the responder side), check the PDU
    fn roundtrip(alg: u8, key: &[u8]) -> SnmpResult<()> {
        let mut enc_key = make_key(alg, key)?;
        let dec_key = make_key(alg, key)?;
        let mut enc = Buffer::default();
        let arena = Arena::default();
        let (data, params) = enc_key.encrypt(&test_pdu(&arena), BOOTS, TIME, &mut enc)?;
        let usm = UsmParameters {
            engine_id: &[],
            engine_boots: BOOTS as i64,
            engine_time: TIME as i64,
            user_name: b"user",
            auth_params: &[],
            privacy_params: params,
        };
        let mut dec = Buffer::default();
        let arena = Arena::default();
        let scoped = dec_key.decrypt(data, &usm, &mut dec, &arena)?;
        match scoped.pdu {
            SnmpPdu::GetRequest(pdu) => {
                assert_eq!(pdu.request_id, 99);
                assert_eq!(pdu.vars.len(), 1);
            }
            _ => return Err(SnmpError::InvalidPdu),
        }
        Ok(())
    }

    #[test]
    fn test_priv_key_new() -> SnmpResult<()> {
        for (alg, expected) in [
            (PRIV_NOPRIV, false),
            (PRIV_DES, true),
            (PRIV_AES128, true),
            (PRIV_AES192, true),
            (PRIV_AES256, true),
        ] {
            assert_eq!(PrivKey::new(alg)?.has_priv(), expected);
        }
        assert!(PrivKey::new(5).is_err());
        Ok(())
    }

    #[test]
    fn test_priv_key_as_localized() -> SnmpResult<()> {
        // NoPriv rejects the key
        assert!(PrivKey::NoPriv.as_localized(&[0; 16]).is_err());
        // Short key is rejected
        let mut pk = PrivKey::new(PRIV_AES128)?;
        assert!(pk.as_localized(b"short").is_err());
        // A valid key is accepted
        pk.as_localized(&[0xab; 16])?;
        Ok(())
    }

    #[test]
    fn test_des_roundtrip() -> SnmpResult<()> {
        roundtrip(PRIV_DES, &[0x01; 16])
    }

    #[test]
    fn test_aes128_roundtrip() -> SnmpResult<()> {
        roundtrip(PRIV_AES128, &[0x02; 16])
    }

    #[test]
    fn test_aes192_roundtrip() -> SnmpResult<()> {
        roundtrip(PRIV_AES192, &[0x03; 24])
    }

    #[test]
    fn test_aes256_roundtrip() -> SnmpResult<()> {
        roundtrip(PRIV_AES256, &[0x04; 32])
    }
}
