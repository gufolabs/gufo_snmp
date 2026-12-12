// ------------------------------------------------------------------------
// Gufo SNMP: AES-CFB8 privacy (RFC 3826)
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::error::{SnmpError, SnmpResult};
use aes::{Aes128, Aes192, Aes256};
use cfb_mode::{Decryptor, Encryptor};
use cipher::{
    AsyncStreamCipher, BlockCipher, BlockEncryptMut, KeyInit, KeyIvInit, block_padding::NoPadding,
};

const IV_SIZE: usize = 16;

// AES-CFB8 encryption in place
pub(crate) fn encrypt_cfb(
    key_len: usize,
    key: &[u8],
    iv: &[u8; IV_SIZE],
    data: &mut [u8],
) -> SnmpResult<()> {
    match key_len {
        16 => encrypt_cfb8_inner::<Aes128>(&key[..16], iv, data),
        24 => encrypt_cfb8_inner::<Aes192>(&key[..24], iv, data),
        32 => encrypt_cfb8_inner::<Aes256>(&key[..32], iv, data),
        _ => Err(SnmpError::InvalidKey),
    }
}

// AES-CFB8 decryption into the output
pub(crate) fn decrypt_cfb(
    key_len: usize,
    key: &[u8],
    iv: &[u8; IV_SIZE],
    data: &[u8],
    out: &mut [u8],
) -> SnmpResult<()> {
    match key_len {
        16 => decrypt_cfb8_inner::<Aes128>(&key[..16], iv, data, out),
        24 => decrypt_cfb8_inner::<Aes192>(&key[..24], iv, data, out),
        32 => decrypt_cfb8_inner::<Aes256>(&key[..32], iv, data, out),
        _ => Err(SnmpError::InvalidKey),
    }
}

// Inner encryptor for a fixed key size
#[inline]
fn encrypt_cfb8_inner<C>(key: &[u8], iv: &[u8; IV_SIZE], data: &mut [u8]) -> SnmpResult<()>
where
    C: BlockEncryptMut + BlockCipher + KeyInit,
{
    let encryptor = Encryptor::<C>::new_from_slices(key, iv).map_err(|_| SnmpError::InvalidKey)?;
    encryptor
        .encrypt_padded_mut::<NoPadding>(data, data.len())
        .map_err(|_| SnmpError::InvalidKey)?;
    Ok(())
}

// Inner decryptor for a fixed key size
#[inline]
fn decrypt_cfb8_inner<C>(
    key: &[u8],
    iv: &[u8; IV_SIZE],
    data: &[u8],
    out: &mut [u8],
) -> SnmpResult<()>
where
    C: BlockEncryptMut + BlockCipher + KeyInit,
{
    let decryptor = Decryptor::<C>::new_from_slices(key, iv).map_err(|_| SnmpError::InvalidKey)?;
    decryptor
        .decrypt_b2b(data, out)
        .map_err(|_| SnmpError::InvalidKey)?;
    Ok(())
}
