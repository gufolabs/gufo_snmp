// ------------------------------------------------------------------------
// Gufo SNMP: SNMP v3 Auth primitives
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

mod digest;
mod expand;

pub use crate::error::{SnmpError, SnmpResult};
use digest::MAX_BLOCK;
pub use expand::{expand_blumenthal, expand_cisco};

// Authentication algorithm
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthAlgo {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl AuthAlgo {
    // Localized key size
    pub const fn key_size(self) -> usize {
        match self {
            AuthAlgo::Md5 => 16,
            AuthAlgo::Sha1 => 20,
            AuthAlgo::Sha224 => 28,
            AuthAlgo::Sha256 => 32,
            AuthAlgo::Sha384 => 48,
            AuthAlgo::Sha512 => 64,
        }
    }
    // Truncated signature size
    pub const fn sig_size(self) -> usize {
        match self {
            AuthAlgo::Md5 => 12,
            AuthAlgo::Sha1 => 12,
            AuthAlgo::Sha224 => 16,
            AuthAlgo::Sha256 => 24,
            AuthAlgo::Sha384 => 32,
            AuthAlgo::Sha512 => 48,
        }
    }
}

impl TryFrom<u8> for AuthAlgo {
    type Error = SnmpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        // Wire values, stable with the Python contract (user.py AUTH_ALG)
        Ok(match value {
            1 => AuthAlgo::Md5,
            4 => AuthAlgo::Sha1,
            7 => AuthAlgo::Sha224,
            10 => AuthAlgo::Sha256,
            11 => AuthAlgo::Sha384,
            12 => AuthAlgo::Sha512,
            _ => return Err(SnmpError::InvalidVersion(value)),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Password,
    Master,
    Localized,
}

impl TryFrom<u8> for KeyType {
    type Error = SnmpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Ok(match value {
            0 => KeyType::Password,
            1 => KeyType::Master,
            2 => KeyType::Localized,
            _ => return Err(SnmpError::InvalidKey),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExpansion {
    None,
    Blumenthal,
    Cisco,
}

impl TryFrom<u8> for KeyExpansion {
    type Error = SnmpError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Ok(match value {
            0 => KeyExpansion::None,
            1 => KeyExpansion::Blumenthal,
            2 => KeyExpansion::Cisco,
            _ => return Err(SnmpError::InvalidKey),
        })
    }
}

const ZEROES: [u8; 48] = [0; 48];

pub struct AuthKey {
    algo: AuthAlgo,
    key: [u8; 64],
    key_len: usize,
    // Precomputed RFC 2104 HMAC pads; the localized key is
    // fixed for the session, so the pads are built once
    ipad: [u8; MAX_BLOCK],
    opad: [u8; MAX_BLOCK],
}

impl AuthKey {
    // Compute the localized key from the raw material
    pub fn new(
        algo: AuthAlgo,
        key_type: KeyType,
        key: &[u8],
        engine_id: &[u8],
    ) -> SnmpResult<Self> {
        let ks = algo.key_size();
        let mut loc = [0u8; 64];
        match key_type {
            KeyType::Password => {
                let mut master = [0u8; 64];
                algo.password_to_master(key, &mut master[..ks]);
                algo.localize(&master[..ks], engine_id, &mut loc[..ks]);
            }
            KeyType::Master => algo.localize(key, engine_id, &mut loc[..ks]),
            KeyType::Localized => {
                if key.len() < ks {
                    return Err(SnmpError::InvalidKey);
                }
                loc[..ks].copy_from_slice(&key[..ks]);
            }
        }
        let (ipad, opad) = digest::make_pads(&loc[..ks]);
        Ok(Self {
            algo,
            key: loc,
            key_len: ks,
            ipad,
            opad,
        })
    }
    // Authentication algorithm
    pub fn algo(&self) -> AuthAlgo {
        self.algo
    }
    // Localized key
    pub fn key(&self) -> &[u8] {
        &self.key[..self.key_len]
    }
    // Returns zero-filled placeholder for auth parameters
    pub fn placeholder(&self) -> &'static [u8] {
        match self.algo.sig_size() {
            12 => &ZEROES[..12],
            16 => &ZEROES[..16],
            24 => &ZEROES[..24],
            32 => &ZEROES[..32],
            _ => &ZEROES,
        }
    }
    // Sign data in buffer
    pub fn sign(&self, data: &mut [u8], offset: usize) -> SnmpResult<()> {
        self.algo.sign(&self.ipad, &self.opad, data, offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"maplesyrup";
    const ENGINE: [u8; 13] = [128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 104];

    // Vectors generated independently with Python's hashlib/hmac
    const MASTERS: [(AuthAlgo, &[u8]); 6] = [
        (
            AuthAlgo::Md5,
            &[
                159, 175, 50, 131, 136, 78, 146, 131, 78, 188, 152, 71, 216, 237, 217, 99,
            ],
        ),
        (
            AuthAlgo::Sha1,
            &[
                159, 181, 204, 3, 129, 73, 123, 55, 147, 82, 137, 57, 255, 120, 141, 93, 121, 20,
                82, 17,
            ],
        ),
        (
            AuthAlgo::Sha224,
            &[
                40, 42, 88, 103, 238, 154, 172, 99, 154, 213, 157, 249, 87, 44, 125, 58, 192, 251,
                193, 58, 144, 91, 109, 240, 125, 187, 240, 11,
            ],
        ),
        (
            AuthAlgo::Sha256,
            &[
                171, 81, 1, 77, 30, 7, 127, 96, 23, 223, 43, 18, 190, 229, 245, 170, 114, 153, 49,
                119, 233, 187, 86, 156, 77, 255, 90, 76, 160, 180, 175, 172,
            ],
        ),
        (
            AuthAlgo::Sha384,
            &[
                224, 110, 204, 223, 44, 104, 160, 110, 208, 52, 114, 60, 156, 38, 224, 219, 59,
                102, 158, 30, 46, 254, 212, 145, 80, 181, 83, 119, 162, 233, 143, 56, 60, 134, 251,
                131, 104, 87, 68, 70, 84, 178, 135, 201, 63, 81, 255, 100,
            ],
        ),
        (
            AuthAlgo::Sha512,
            &[
                126, 67, 150, 222, 90, 173, 199, 123, 232, 83, 129, 155, 152, 201, 64, 98, 101,
                179, 169, 195, 124, 195, 23, 101, 105, 132, 122, 78, 79, 111, 186, 99, 221, 58,
                115, 208, 73, 36, 211, 26, 99, 249, 90, 96, 31, 147, 133, 175, 107, 228, 237, 27,
                55, 248, 125, 4, 15, 124, 110, 214, 248, 211, 138, 145,
            ],
        ),
    ];
    const LOCALIZED: [(AuthAlgo, &[u8]); 6] = [
        (
            AuthAlgo::Md5,
            &[
                169, 167, 14, 64, 159, 136, 195, 22, 229, 5, 175, 148, 248, 41, 153, 0,
            ],
        ),
        (
            AuthAlgo::Sha1,
            &[
                184, 1, 9, 255, 240, 107, 186, 13, 64, 113, 45, 52, 133, 121, 181, 145, 145, 13,
                111, 52,
            ],
        ),
        (
            AuthAlgo::Sha224,
            &[
                129, 250, 216, 20, 77, 186, 135, 206, 244, 148, 54, 115, 71, 88, 177, 246, 104,
                145, 83, 219, 34, 2, 173, 171, 212, 149, 91, 202,
            ],
        ),
        (
            AuthAlgo::Sha256,
            &[
                25, 87, 113, 122, 27, 60, 168, 97, 35, 3, 160, 139, 177, 219, 214, 204, 158, 92,
                17, 121, 190, 178, 141, 161, 15, 131, 151, 233, 199, 52, 78, 83,
            ],
        ),
        (
            AuthAlgo::Sha384,
            &[
                247, 18, 60, 67, 153, 199, 178, 129, 114, 214, 15, 53, 110, 90, 179, 215, 25, 35,
                60, 32, 79, 126, 76, 41, 140, 232, 188, 19, 188, 47, 141, 23, 229, 35, 211, 232,
                42, 107, 214, 166, 38, 36, 27, 236, 89, 250, 34, 182,
            ],
        ),
        (
            AuthAlgo::Sha512,
            &[
                23, 170, 32, 222, 147, 236, 249, 152, 214, 243, 53, 90, 155, 109, 202, 166, 2, 62,
                225, 92, 216, 58, 29, 73, 59, 10, 194, 54, 228, 241, 137, 96, 109, 56, 136, 246,
                161, 88, 107, 250, 216, 26, 199, 129, 8, 202, 50, 87, 189, 158, 201, 191, 37, 111,
                211, 44, 248, 47, 55, 221, 133, 125, 57, 92,
            ],
        ),
    ];
    const SIGS: [(AuthAlgo, &[u8]); 6] = [
        (
            AuthAlgo::Md5,
            &[242, 157, 155, 103, 251, 239, 51, 171, 158, 208, 238, 80],
        ),
        (
            AuthAlgo::Sha1,
            &[157, 254, 123, 194, 145, 157, 244, 140, 241, 73, 248, 107],
        ),
        (
            AuthAlgo::Sha224,
            &[
                41, 236, 204, 244, 237, 222, 31, 144, 76, 15, 173, 202, 182, 170, 155, 87,
            ],
        ),
        (
            AuthAlgo::Sha256,
            &[
                60, 22, 205, 222, 117, 107, 58, 199, 249, 167, 129, 217, 201, 93, 45, 129, 213,
                160, 195, 237, 131, 113, 8, 248,
            ],
        ),
        (
            AuthAlgo::Sha384,
            &[
                36, 221, 244, 9, 26, 204, 175, 97, 218, 157, 217, 240, 163, 132, 215, 2, 122, 140,
                166, 57, 62, 200, 65, 166, 226, 229, 227, 128, 162, 224, 57, 55,
            ],
        ),
        (
            AuthAlgo::Sha512,
            &[
                146, 232, 9, 112, 17, 12, 228, 234, 251, 146, 80, 248, 18, 189, 119, 58, 109, 89,
                71, 229, 17, 44, 26, 137, 109, 221, 79, 93, 140, 62, 141, 161, 11, 166, 49, 125,
                201, 33, 99, 209, 25, 41, 197, 187, 18, 61, 180, 237,
            ],
        ),
    ];

    #[test]
    fn test_algo_try_from() {
        assert_eq!(AuthAlgo::try_from(1).unwrap(), AuthAlgo::Md5);
        assert_eq!(AuthAlgo::try_from(4).unwrap(), AuthAlgo::Sha1);
        assert_eq!(AuthAlgo::try_from(7).unwrap(), AuthAlgo::Sha224);
        assert_eq!(AuthAlgo::try_from(10).unwrap(), AuthAlgo::Sha256);
        assert_eq!(AuthAlgo::try_from(11).unwrap(), AuthAlgo::Sha384);
        assert_eq!(AuthAlgo::try_from(12).unwrap(), AuthAlgo::Sha512);
        for value in [0, 2, 3, 5, 6, 8, 9, 13, 255] {
            assert!(AuthAlgo::try_from(value).is_err());
        }
    }

    #[test]
    fn test_key_type_try_from() {
        assert_eq!(KeyType::try_from(0).unwrap(), KeyType::Password);
        assert_eq!(KeyType::try_from(1).unwrap(), KeyType::Master);
        assert_eq!(KeyType::try_from(2).unwrap(), KeyType::Localized);
        assert!(KeyType::try_from(3).is_err());
    }

    #[test]
    fn test_key_expansion_try_from() {
        assert_eq!(KeyExpansion::try_from(0).unwrap(), KeyExpansion::None);
        assert_eq!(KeyExpansion::try_from(1).unwrap(), KeyExpansion::Blumenthal);
        assert_eq!(KeyExpansion::try_from(2).unwrap(), KeyExpansion::Cisco);
        assert!(KeyExpansion::try_from(3).is_err());
    }

    #[test]
    fn test_password_to_master() {
        for (algo, expected) in MASTERS {
            let ks = expected.len();
            let mut out = [0u8; 64];
            algo.password_to_master(PASSWORD, &mut out[..ks]);
            assert_eq!(&out[..ks], expected, "{algo:?}");
        }
    }

    #[test]
    fn test_localize() {
        for i in 0..6 {
            let (_, master) = MASTERS[i];
            let (algo, expected) = LOCALIZED[i];
            let ks = expected.len();
            let mut out = [0u8; 64];
            algo.localize(master, &ENGINE, &mut out[..ks]);
            assert_eq!(&out[..ks], expected, "{algo:?}");
        }
    }

    #[test]
    fn test_sign() {
        for i in 0..6 {
            let (algo, key) = LOCALIZED[i];
            let (_, expected) = SIGS[i];
            let ss = expected.len();
            let mut data = [0u8; 200];
            for (i, b) in data.iter_mut().enumerate() {
                *b = (i % 251) as u8;
            }
            let offset = 58;
            let (ipad, opad) = digest::make_pads(key);
            algo.sign(&ipad, &opad, &mut data, offset).unwrap();
            assert_eq!(&data[offset..offset + ss], expected, "{algo:?}");
        }
    }

    #[test]
    fn test_auth_key_new() {
        let (algo, master) = MASTERS[0];
        let (_, loc) = LOCALIZED[0];
        // From password
        let key = AuthKey::new(algo, KeyType::Password, PASSWORD, &ENGINE).unwrap();
        assert_eq!(key.key(), loc);
        // From master
        let key = AuthKey::new(algo, KeyType::Master, master, &ENGINE).unwrap();
        assert_eq!(key.key(), loc);
        // From localized
        let key = AuthKey::new(algo, KeyType::Localized, loc, &ENGINE).unwrap();
        assert_eq!(key.key(), loc);
        // Localized too short
        assert!(AuthKey::new(algo, KeyType::Localized, b"short", &ENGINE).is_err());
    }

    #[test]
    fn test_auth_key_placeholder() {
        let expected = [12, 12, 16, 24, 32, 48];
        for i in 0..6 {
            let (algo, loc) = LOCALIZED[i];
            let key = AuthKey::new(algo, KeyType::Localized, loc, &ENGINE).unwrap();
            assert_eq!(key.placeholder().len(), expected[i]);
            assert!(key.placeholder().iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn test_expand_blumenthal() {
        let (algo, key) = LOCALIZED[0];
        let expected = [
            169, 167, 14, 64, 159, 136, 195, 22, 229, 5, 175, 148, 248, 41, 153, 0, 52, 20, 123,
            62, 37, 14, 228, 245, 164, 216, 42, 82, 39, 203, 41, 89,
        ];
        let mut out = [0u8; 32];
        expand_blumenthal(algo, key, &mut out);
        assert_eq!(out, expected);
        // SHA-1
        let (algo, key) = LOCALIZED[1];
        let expected = [
            184, 1, 9, 255, 240, 107, 186, 13, 64, 113, 45, 52, 133, 121, 181, 145, 145, 13, 111,
            52, 42, 182, 79, 135, 5, 77, 169, 240, 9, 162, 234, 80,
        ];
        expand_blumenthal(algo, key, &mut out);
        assert_eq!(out, expected);
        // SHA-224
        let (algo, key) = LOCALIZED[2];
        let expected = [
            129, 250, 216, 20, 77, 186, 135, 206, 244, 148, 54, 115, 71, 88, 177, 246, 104, 145,
            83, 219, 34, 2, 173, 171, 212, 149, 91, 202, 38, 215, 239, 8,
        ];
        expand_blumenthal(algo, key, &mut out);
        assert_eq!(out, expected);
    }

    #[test]
    fn test_expand_cisco() {
        let (algo, key) = LOCALIZED[0];
        let expected = [
            169, 167, 14, 64, 159, 136, 195, 22, 229, 5, 175, 148, 248, 41, 153, 0, 67, 55, 163,
            156, 78, 31, 19, 50, 80, 66, 83, 82, 197, 105, 145, 41,
        ];
        let mut out = [0u8; 32];
        expand_cisco(algo, key, &ENGINE, &mut out);
        assert_eq!(out, expected);
        // SHA-1
        let (algo, key) = LOCALIZED[1];
        let expected = [
            184, 1, 9, 255, 240, 107, 186, 13, 64, 113, 45, 52, 133, 121, 181, 145, 145, 13, 111,
            52, 194, 120, 192, 33, 98, 113, 46, 209, 98, 82, 78, 90,
        ];
        expand_cisco(algo, key, &ENGINE, &mut out);
        assert_eq!(out, expected);
        // SHA-224
        let (algo, key) = LOCALIZED[2];
        let expected = [
            129, 250, 216, 20, 77, 186, 135, 206, 244, 148, 54, 115, 71, 88, 177, 246, 104, 145,
            83, 219, 34, 2, 173, 171, 212, 149, 91, 202, 190, 197, 49, 128,
        ];
        expand_cisco(algo, key, &ENGINE, &mut out);
        assert_eq!(out, expected);
    }

    #[test]
    fn test_md5_sign() -> SnmpResult<()> {
        let mut whole_msg = [
            48, 119, 2, 1, 3, 48, 16, 2, 4, 31, 120, 150, 153, 2, 2, 5, 220, 4, 1, 1, 2, 1, 3, 4,
            47, 48, 45, 4, 13, 128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 100, 2, 1, 0, 2,
            1, 0, 4, 6, 117, 115, 101, 114, 49, 48, 4, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
            0, 48, 47, 4, 13, 128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 100, 4, 0, 160, 28,
            2, 4, 80, 85, 225, 64, 2, 1, 0, 2, 1, 0, 48, 14, 48, 12, 6, 8, 43, 6, 1, 2, 1, 1, 4, 0,
            5, 0,
        ];
        let offset = 58;
        let expected = [
            48u8, 119, 2, 1, 3, 48, 16, 2, 4, 31, 120, 150, 153, 2, 2, 5, 220, 4, 1, 1, 2, 1, 3, 4,
            47, 48, 45, 4, 13, 128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 100, 2, 1, 0, 2,
            1, 0, 4, 6, 117, 115, 101, 114, 49, 48, 4, 12, 18, 138, 173, 156, 223, 188, 26, 178,
            137, 113, 25, 22, 4, 0, 48, 47, 4, 13, 128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54,
            116, 100, 4, 0, 160, 28, 2, 4, 80, 85, 225, 64, 2, 1, 0, 2, 1, 0, 48, 14, 48, 12, 6, 8,
            43, 6, 1, 2, 1, 1, 4, 0, 5, 0,
        ];
        let master_key = [117u8, 115, 101, 114, 49, 48, 107, 101, 121]; // user10key
        let engine_id = [128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 100];
        let auth = AuthKey::new(AuthAlgo::Md5, KeyType::Master, &master_key, &engine_id)?;
        auth.sign(&mut whole_msg, offset)?;
        assert_eq!(whole_msg, expected);
        Ok(())
    }

    #[test]
    fn test_sha1_sign() -> SnmpResult<()> {
        let mut whole_msg = [
            48, 119, 2, 1, 3, 48, 16, 2, 4, 31, 120, 150, 153, 2, 2, 5, 220, 4, 1, 1, 2, 1, 3, 4,
            47, 48, 45, 4, 13, 128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 100, 2, 1, 0, 2,
            1, 0, 4, 6, 117, 115, 101, 114, 50, 48, 4, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
            0, 48, 47, 4, 13, 128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 100, 4, 0, 160, 28,
            2, 4, 80, 85, 225, 64, 2, 1, 0, 2, 1, 0, 48, 14, 48, 12, 6, 8, 43, 6, 1, 2, 1, 1, 4, 0,
            5, 0,
        ];
        let offset = 58;
        let expected = [
            48, 119, 2, 1, 3, 48, 16, 2, 4, 31, 120, 150, 153, 2, 2, 5, 220, 4, 1, 1, 2, 1, 3, 4,
            47, 48, 45, 4, 13, 128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 100, 2, 1, 0, 2,
            1, 0, 4, 6, 117, 115, 101, 114, 50, 48, 4, 12, 8, 126, 173, 253, 67, 91, 150, 217, 19,
            212, 52, 193, 4, 0, 48, 47, 4, 13, 128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116,
            100, 4, 0, 160, 28, 2, 4, 80, 85, 225, 64, 2, 1, 0, 2, 1, 0, 48, 14, 48, 12, 6, 8, 43,
            6, 1, 2, 1, 1, 4, 0, 5, 0,
        ];
        let master_key = [117u8, 115, 101, 114, 50, 48, 107, 101, 121]; // user20key
        let engine_id = [128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 100];
        let auth = AuthKey::new(AuthAlgo::Sha1, KeyType::Master, &master_key, &engine_id)?;
        auth.sign(&mut whole_msg, offset)?;
        assert_eq!(whole_msg, expected);
        Ok(())
    }
}
