// ------------------------------------------------------------------------
// Gufo SNMP: DES-CBC privacy (RFC 3414)
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::error::{SnmpError, SnmpResult};
use cbc::{Decryptor, Encryptor};
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use des::Des;

const IV_SIZE: usize = 8;

type DesCbcEncryptor = Encryptor<Des>;
type DesCbcDecryptor = Decryptor<Des>;

// DES-CBC encryption in place
#[inline]
pub(crate) fn encrypt_cbc(key: &[u8], iv: &[u8; IV_SIZE], data: &mut [u8]) -> SnmpResult<()> {
    let encryptor = DesCbcEncryptor::new_from_slices(key, iv).map_err(|_| SnmpError::InvalidKey)?;
    encryptor
        .encrypt_padded_mut::<NoPadding>(data, data.len())
        .map_err(|_| SnmpError::InvalidKey)?;
    Ok(())
}

// DES-CBC decryption into the output
#[inline]
pub(crate) fn decrypt_cbc(
    key: &[u8],
    iv: &[u8; IV_SIZE],
    data: &[u8],
    out: &mut [u8],
) -> SnmpResult<()> {
    let decryptor = DesCbcDecryptor::new_from_slices(key, iv).map_err(|_| SnmpError::InvalidKey)?;
    decryptor
        .decrypt_padded_b2b_mut::<NoPadding>(data, out)
        .map_err(|_| SnmpError::InvalidKey)?;
    Ok(())
}
