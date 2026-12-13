// ------------------------------------------------------------------------
// Gufo SNMP: Iterator wrapper
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::ber::SnmpOid;
use pyo3::{exceptions::PyValueError, prelude::*};
use std::borrow::Cow;

// Inline OID storage. Typical SNMP OIDs are 10-20 BER bytes;
// the inline buffer covers them without any heap allocation.
// Long OIDs (pathological MIBs) overflow to a `Vec`.
pub(crate) const MAX_INLINE_OID: usize = 48;

#[derive(Debug, Clone)]
pub(crate) struct OidInline {
    data: [u8; MAX_INLINE_OID],
    len: usize,
    // Present when the OID does not fit inline
    overflow: Option<Vec<u8>>,
}

impl OidInline {
    pub(crate) fn from_oid(oid: &SnmpOid<'_>) -> Self {
        if oid.0.len() <= MAX_INLINE_OID {
            let mut data = [0u8; MAX_INLINE_OID];
            data[..oid.0.len()].copy_from_slice(&oid.0);
            Self {
                data,
                len: oid.0.len(),
                overflow: None,
            }
        } else {
            Self {
                data: [0u8; MAX_INLINE_OID],
                len: 0,
                overflow: Some(oid.0.to_vec()),
            }
        }
    }

    pub(crate) fn store(&mut self, oid: &SnmpOid<'_>) {
        *self = Self::from_oid(oid);
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.overflow.as_deref().unwrap_or(&self.data[..self.len])
    }
}

// Owned snapshot of the OID bytes for the next request.
// `Inline` covers the common case without allocation;
// `Long` is the overflow for oversized OIDs.
#[derive(Debug, Clone)]
pub(crate) enum OidData {
    Inline([u8; MAX_INLINE_OID], usize),
    Long(Vec<u8>),
}

impl OidData {
    pub(crate) fn from_inline(oid: &OidInline) -> Self {
        match &oid.overflow {
            None => Self::Inline(oid.data, oid.len),
            Some(long) => Self::Long(long.clone()),
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Inline(data, len) => &data[..*len],
            Self::Long(vec) => vec,
        }
    }
}

// A snapshot of the iterator state needed to build the
// next request: the next OID (owned copy, no borrow of the
// iterator) and the max-repetitions value. Small enough to
// move across the detach boundary without any allocation.
#[derive(Debug, Clone)]
pub(crate) struct NextReq {
    oid: OidData,
    max_repetitions: i64,
}

impl NextReq {
    pub(crate) fn oid(&self) -> &[u8] {
        self.oid.as_bytes()
    }
    pub(crate) fn max_repetitions(&self) -> i64 {
        self.max_repetitions
    }
}

#[pyclass]
pub struct GetIter {
    start_oid: OidInline,
    next_oid: OidInline,
    max_repetitions: i64,
}

#[pymethods]
impl GetIter {
    /// Python constructor
    #[new]
    #[pyo3(signature = (oid, max_repetitions = None))]
    fn new(oid: &str, max_repetitions: Option<i64>) -> PyResult<Self> {
        let b_oid = SnmpOid::try_from(oid).map_err(|_| PyValueError::new_err("invalid oid"))?;
        Ok(Self::create(&b_oid, max_repetitions.unwrap_or_default()))
    }
}

impl GetIter {
    // Pure-Rust constructor (no pyo3): tests must not pull the
    // Python machinery into the native test binary
    fn create(start_oid: &SnmpOid, max_repetitions: i64) -> Self {
        let inline = OidInline::from_oid(start_oid);
        GetIter {
            start_oid: inline.clone(),
            next_oid: inline,
            max_repetitions,
        }
    }
    // Snapshot the next-request state (owned, allocation-free
    // for typical OID sizes).
    pub(crate) fn next_req(&self) -> NextReq {
        NextReq {
            oid: OidData::from_inline(&self.next_oid),
            max_repetitions: self.max_repetitions,
        }
    }
    // Save oid for next request.
    // Return true if next request may be send or return false otherwise
    pub fn set_next_oid(&mut self, oid: &SnmpOid) -> bool {
        if SnmpOid(Cow::Borrowed(self.start_oid.as_bytes())).starts_with(oid) {
            self.next_oid.store(oid);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SnmpResult;

    // Build a long OID: head `1.3` (1 BER byte) followed by
    // `n` sub-identifiers of 255 (2 BER bytes each), so the
    // BER form is `n * 2 + 1` bytes.
    fn long_oid(n: usize) -> SnmpOid<'static> {
        let tail: String = std::iter::repeat_n("255", n).collect::<Vec<_>>().join(".");
        SnmpOid::try_from(format!("1.3.{tail}").as_str()).unwrap()
    }

    #[test]
    fn test_inline_roundtrip_short() -> SnmpResult<()> {
        let oid = SnmpOid::try_from("1.3.6.1.2.1.1.5.0")?;
        let inline = OidInline::from_oid(&oid);
        assert_eq!(inline.as_bytes(), oid.0.as_ref());
        // Typical OIDs fit inline: no overflow allocation
        assert!(inline.overflow.is_none());
        Ok(())
    }

    #[test]
    fn test_inline_roundtrip_long() -> SnmpResult<()> {
        // 30 sub-ids = 1 + 30*2 = 61 BER bytes > 48
        let oid = long_oid(30);
        assert!(oid.0.len() > MAX_INLINE_OID);
        let mut inline = OidInline::from_oid(&oid);
        assert_eq!(inline.as_bytes(), oid.0.as_ref());
        assert!(inline.overflow.is_some());
        // Storing a short OID again drops the overflow
        let short = SnmpOid::try_from("1.3.6.1")?;
        inline.store(&short);
        assert_eq!(inline.as_bytes(), short.0.as_ref());
        assert!(inline.overflow.is_none());
        Ok(())
    }

    #[test]
    fn test_next_req_snapshot() -> SnmpResult<()> {
        let mut iter = GetIter::create(&SnmpOid::try_from("1.3.6.1.2.1")?, 10);
        let req = iter.next_req();
        assert_eq!(req.oid(), &[43, 6, 1, 2, 1]);
        assert_eq!(req.max_repetitions(), 10);
        // set_next_oid copies the OID into the inline storage
        let next = SnmpOid::try_from("1.3.6.1.2.1.42")?;
        assert!(iter.set_next_oid(&next));
        let req = iter.next_req();
        assert_eq!(req.oid(), next.0.as_ref());
        Ok(())
    }

    #[test]
    fn test_next_req_long_oid() -> SnmpResult<()> {
        // An OID that does not fit inline is carried by the
        // `Long` variant (a clone is the only allocation)
        let mut iter = GetIter::create(&SnmpOid::try_from("1.3")?, 0);
        let long = long_oid(30);
        assert!(iter.set_next_oid(&long));
        let req = iter.next_req();
        assert_eq!(req.oid(), long.0.as_ref());
        Ok(())
    }

    #[test]
    fn test_walk_boundary() -> SnmpResult<()> {
        // An OID outside the start prefix stops the walk
        let mut iter = GetIter::create(&SnmpOid::try_from("1.3.6.1.2.1")?, 0);
        let outside = SnmpOid::try_from("1.3.6.1.3")?;
        assert!(!iter.set_next_oid(&outside));
        Ok(())
    }
}
