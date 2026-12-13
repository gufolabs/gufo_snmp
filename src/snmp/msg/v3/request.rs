// ------------------------------------------------------------------------
// Gufo SNMP: SNMP v3 request encoding and reply validation
// ------------------------------------------------------------------------
// Copyright (C) 2026, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::data::MsgData;
use super::msg::SnmpV3Message;
use super::scoped::ScopedPdu;
use super::usm::UsmParameters;
use crate::auth::AuthKey;
use crate::ber::BerEncoder;
use crate::buf::Buffer;
use crate::error::SnmpResult;
use crate::privacy::PrivKey;
use crate::reqid::RequestId;
use crate::snmp::pdu::SnmpPdu;

const EMPTY: [u8; 0] = [];

/// Build, encode and sign a request message (send path).
///
/// The PDU is wrapped into a scoped PDU, optionally
/// encrypted, assembled with the USM parameters and
/// serialized into the session buffer, which the caller
/// then sends. `enc` is a scratch buffer for the
/// encryption output; the session buffer must stay free
/// for the message serialization.
// The parameters are the flat projection of the socket
// state needed to build one message; a wrapper struct
// would add indirection without hiding anything.
#[allow(clippy::too_many_arguments)]
pub fn encode_request(
    pdu: SnmpPdu<'_>,
    msg_id: i64,
    engine_id: &[u8],
    engine_boots: i64,
    engine_time: i64,
    user_name: &[u8],
    auth: &Option<AuthKey>,
    priv_key: &mut PrivKey,
    enc: &mut Buffer,
    buf: &mut Buffer,
) -> SnmpResult<()> {
    let flag_priv = priv_key.has_priv();
    let scoped_pdu = ScopedPdu { engine_id, pdu };
    let (privacy_params, data) = if flag_priv {
        // Encrypted
        let (enc_data, privacy_params) =
            priv_key.encrypt(&scoped_pdu, engine_boots as u32, engine_time as u32, enc)?;
        (privacy_params, MsgData::Encrypted(enc_data))
    } else {
        (EMPTY.as_ref(), MsgData::Plaintext(scoped_pdu))
    };
    // Prepare message
    let msg = SnmpV3Message {
        msg_id,
        flag_auth: auth.is_some(),
        flag_priv,
        flag_report: true, // Some crazy boxes answer incorrectly if not set
        usm: UsmParameters {
            engine_id,
            engine_boots,
            engine_time,
            user_name,
            auth_params: auth
                .as_ref()
                .map(|k| k.placeholder())
                .unwrap_or(EMPTY.as_ref()),
            privacy_params,
        },
        data,
    };
    // Serialize BER to buffer
    msg.push_ber(buf)?;
    // Apply auth
    let offset = buf.get_bookmark();
    if let Some(k) = auth {
        k.sign(buf.data_mut(), offset)?;
    }
    Ok(())
}

/// Check the USM security parameters and the SNMP message
/// id of a received message against the session identity
/// (recv path). The PDU request id is checked separately by
/// the caller via `SnmpPdu::check`.
pub fn check_security(
    usm: &UsmParameters<'_>,
    msg_id: i64,
    user_name: &[u8],
    engine_id: &[u8],
    req_id: &RequestId,
) -> bool {
    user_name == usm.user_name
        && (engine_id.is_empty() || usm.engine_id == engine_id)
        && req_id.check(msg_id)
}
