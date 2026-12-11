// ------------------------------------------------------------------------
// Gufo SNMP: Privacy key expansion, Blumenthal and Cisco/Reeder
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::AuthAlgo;

// Blumenthal AES-192/256 key expansion.
// Extends the localized authentication key (shorter than 32 bytes)
// to a 32-byte privacy key by iterative hashing.
pub fn expand_blumenthal(algo: AuthAlgo, key: &[u8], out: &mut [u8; 32]) {
    let mut current = [0u8; 32];
    let ks = key.len();
    current[..ks].copy_from_slice(key);
    let mut current_len = ks;
    out[..ks].copy_from_slice(key);
    let mut offset = ks;
    while offset < 32 {
        let mut digest = [0u8; 64];
        let digest_len = algo.hash_bytes(&current[..current_len], &mut digest);
        let n = 32 - offset;
        out[offset..offset + n].copy_from_slice(&digest[..n]);
        offset += n;
        if current_len + digest_len <= 32 {
            current[current_len..current_len + digest_len].copy_from_slice(&digest[..digest_len]);
            current_len += digest_len;
        }
    }
}

// Cisco/Reeder AES-192/256 key expansion.
// Extends the localized authentication key (shorter than 32 bytes)
// to a 32-byte privacy key: the key, followed by the localization
// of its master-key derivation.
pub fn expand_cisco(algo: AuthAlgo, key: &[u8], locality: &[u8], out: &mut [u8; 32]) {
    let key_len = key.len();
    out[..key_len].copy_from_slice(key);
    if key_len >= 32 {
        return;
    }
    let ks = algo.key_size();
    let mut master = [0u8; 64];
    algo.password_to_master(key, &mut master[..ks]);
    let mut expanded = [0u8; 64];
    algo.localize(&master[..ks], locality, &mut expanded[..ks]);
    let n = 32 - key_len;
    out[key_len..].copy_from_slice(&expanded[..n]);
}
