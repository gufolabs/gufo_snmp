// ------------------------------------------------------------------------
// Gufo SNMP: Hashing core: password, localize, HMAC
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::AuthAlgo;
use crate::error::{SnmpError, SnmpResult};
use digest::{Digest, common::BlockSizeUser};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};

const IPAD_VALUE: u8 = 0x36;
const OPAD_VALUE: u8 = 0x5c;
const MEGABYTE: usize = 1_048_576;
pub(super) const MAX_BLOCK: usize = 128;

// Build the precomputed HMAC pads (RFC 2104) for `key`:
// the key bytes are XORed with 0x36/0x5c, the rest of the
// block stays the constant. The localized key is fixed for
// the session, so the pads are built once in `AuthKey::new`
// and reused on every sign.
pub(super) fn make_pads(key: &[u8]) -> ([u8; MAX_BLOCK], [u8; MAX_BLOCK]) {
    let mut ipad = [IPAD_VALUE; MAX_BLOCK];
    let mut opad = [OPAD_VALUE; MAX_BLOCK];
    for (p, k) in ipad.iter_mut().zip(key) {
        *p ^= *k;
    }
    for (p, k) in opad.iter_mut().zip(key) {
        *p ^= *k;
    }
    (ipad, opad)
}

// Generic hash: data -> out, returns the digest length
fn hash<D: Digest>(data: &[u8], out: &mut [u8]) -> usize {
    let d = D::digest(data);
    let n = d.len().min(out.len());
    out[..n].copy_from_slice(&d[..n]);
    n
}

// Generic password to master key conversion
fn password_to_master<D: Digest>(password: &[u8], out: &mut [u8]) {
    let pass_len = password.len();
    let n = MEGABYTE / pass_len;
    let rem = MEGABYTE % pass_len;
    let mut hasher = D::new();
    for _ in 0..n {
        hasher.update(password);
    }
    if rem > 0 {
        hasher.update(&password[..rem]);
    }
    let digest = hasher.finalize();
    out.clone_from_slice(&digest[..out.len()]);
}

// Generic master key localization
fn localize<D: Digest>(key: &[u8], locality: &[u8], out: &mut [u8]) {
    let mut hasher = D::new();
    hasher.update(key);
    hasher.update(locality);
    hasher.update(key);
    let digest = hasher.finalize();
    out.clone_from_slice(&digest[..out.len()]);
}

// Generic HMAC per RFC 2104, truncated to ss bytes and written at offset.
// Takes the precomputed pads built by `make_pads`; valid for keys
// no longer than the block size, which holds for all the
// algorithms used here.
fn hmac<D>(
    ipad: &[u8; MAX_BLOCK],
    opad: &[u8; MAX_BLOCK],
    ss: usize,
    data: &mut [u8],
    offset: usize,
) where
    D: Digest + BlockSizeUser,
{
    let block = D::block_size();
    let mut ctx = D::new();
    ctx.update(&ipad[..block]);
    ctx.update(&data[..]);
    let d1 = ctx.finalize();
    let mut ctx = D::new();
    ctx.update(&opad[..block]);
    ctx.update(&d1);
    let d2 = ctx.finalize();
    data[offset..offset + ss].copy_from_slice(&d2[..ss]);
}

impl AuthAlgo {
    // Sign data, writing the truncated MAC at offset
    pub fn sign(
        &self,
        ipad: &[u8; MAX_BLOCK],
        opad: &[u8; MAX_BLOCK],
        data: &mut [u8],
        offset: usize,
    ) -> SnmpResult<()> {
        let ss = self.sig_size();
        let end = offset.checked_add(ss).ok_or(SnmpError::OutOfBuffer)?;
        if data.len() < end {
            return Err(SnmpError::OutOfBuffer);
        }
        match self {
            AuthAlgo::Md5 => hmac::<Md5>(ipad, opad, ss, data, offset),
            AuthAlgo::Sha1 => hmac::<Sha1>(ipad, opad, ss, data, offset),
            AuthAlgo::Sha224 => hmac::<Sha224>(ipad, opad, ss, data, offset),
            AuthAlgo::Sha256 => hmac::<Sha256>(ipad, opad, ss, data, offset),
            AuthAlgo::Sha384 => hmac::<Sha384>(ipad, opad, ss, data, offset),
            AuthAlgo::Sha512 => hmac::<Sha512>(ipad, opad, ss, data, offset),
        }
        Ok(())
    }
    // Convert password to master key
    pub fn password_to_master(&self, password: &[u8], out: &mut [u8]) {
        match self {
            AuthAlgo::Md5 => password_to_master::<Md5>(password, out),
            AuthAlgo::Sha1 => password_to_master::<Sha1>(password, out),
            AuthAlgo::Sha224 => password_to_master::<Sha224>(password, out),
            AuthAlgo::Sha256 => password_to_master::<Sha256>(password, out),
            AuthAlgo::Sha384 => password_to_master::<Sha384>(password, out),
            AuthAlgo::Sha512 => password_to_master::<Sha512>(password, out),
        }
    }
    // Convert master key to localized key
    pub fn localize(&self, key: &[u8], locality: &[u8], out: &mut [u8]) {
        match self {
            AuthAlgo::Md5 => localize::<Md5>(key, locality, out),
            AuthAlgo::Sha1 => localize::<Sha1>(key, locality, out),
            AuthAlgo::Sha224 => localize::<Sha224>(key, locality, out),
            AuthAlgo::Sha256 => localize::<Sha256>(key, locality, out),
            AuthAlgo::Sha384 => localize::<Sha384>(key, locality, out),
            AuthAlgo::Sha512 => localize::<Sha512>(key, locality, out),
        }
    }
    // Hash data with the algorithm, writing to out.
    // Returns the digest length.
    pub(super) fn hash_bytes(&self, data: &[u8], out: &mut [u8]) -> usize {
        match self {
            AuthAlgo::Md5 => hash::<Md5>(data, out),
            AuthAlgo::Sha1 => hash::<Sha1>(data, out),
            AuthAlgo::Sha224 => hash::<Sha224>(data, out),
            AuthAlgo::Sha256 => hash::<Sha256>(data, out),
            AuthAlgo::Sha384 => hash::<Sha384>(data, out),
            AuthAlgo::Sha512 => hash::<Sha512>(data, out),
        }
    }
}
