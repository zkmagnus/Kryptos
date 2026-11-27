//! Storage-only split of a canonical body into its non-proof bytes and proof
//! envelopes. The compact form is not a network or consensus encoding.

use protocol::{
    action::ACTION_BODY_LEN,
    bytes::{Reader, Writer},
    consensus::proof_len,
    transaction::{Transaction, ACTION_PROOF_MAGIC, TRANSACTION_HEADER_LEN},
};

use crate::Result;

/// Removes each transaction's proof envelope from a canonical block body.
///
/// The returned pair is `(compact_body, proof_envelopes)`. Callers must first
/// validate the block and retain the returned proof bytes until their local
/// pruning policy permits deleting them.
///
/// # Errors
/// Rejects malformed transaction counts, headers, envelopes, and byte lengths.
pub fn split_proofs(body: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if body.len() > protocol::body_tree::max_body_len()? {
        return Err(protocol::Error::InvalidBlock("body too large").into());
    }
    let mut reader = Reader::new(body);
    let count = usize::try_from(u32::from_le_bytes(reader.take_array()?))
        .map_err(|_| protocol::Error::Malformed("body transaction count"))?;
    let min_transaction_len = Transaction::encoded_len_for_actions(2)?;
    let possible_transactions =
        reader
            .remaining()
            .checked_div(min_transaction_len)
            .ok_or(protocol::Error::Malformed(
                "invalid minimum transaction length",
            ))?;
    if count > possible_transactions {
        return Err(protocol::Error::InvalidBlock("too many transactions").into());
    }

    let mut compact = Writer::with_capacity(body.len());
    let mut proofs = Writer::default();
    compact.put(
        &u32::try_from(count)
            .map_err(|_| protocol::Error::Malformed("body transaction count"))?
            .to_le_bytes(),
    );

    for _ in 0..count {
        let header = reader.take(TRANSACTION_HEADER_LEN)?;
        let transaction_len = Transaction::precheck_header(header)?;
        let action_count = usize::from(
            header
                .get(TRANSACTION_HEADER_LEN.saturating_sub(1))
                .copied()
                .ok_or(protocol::Error::Malformed("truncated transaction header"))?,
        );
        let action_section_len = action_count
            .checked_mul(ACTION_BODY_LEN)
            .and_then(|len| {
                action_count
                    .checked_mul(crypto::signature::SIGNATURE_LEN)
                    .and_then(|signatures| len.checked_add(signatures))
            })
            .ok_or(protocol::Error::Malformed("transaction size overflow"))?;
        let expected_len = Transaction::encoded_len_for_actions(action_count)?;
        if transaction_len != expected_len {
            return Err(protocol::Error::Malformed("transaction size mismatch").into());
        }

        compact.put(header).put(reader.take(action_section_len)?);
        let proof_envelope_len = ACTION_PROOF_MAGIC
            .len()
            .checked_add(proof_len(action_count)?)
            .ok_or(protocol::Error::Malformed("proof envelope length overflow"))?;
        let envelope = reader.take(proof_envelope_len)?;
        if envelope.get(..ACTION_PROOF_MAGIC.len()) != Some(ACTION_PROOF_MAGIC.as_slice()) {
            return Err(protocol::Error::Malformed("invalid action proof marker").into());
        }
        proofs.put(envelope);
        compact.put(reader.take(crypto::signature::SIGNATURE_LEN)?);
    }
    reader.finish()?;

    Ok((compact.into_bytes(), proofs.into_bytes()))
}

/// Reconstructs the canonical body from its compact bytes and proof envelopes.
///
/// # Errors
/// Rejects malformed compact bytes, proof envelopes, and trailing data.
pub fn restore_proofs(compact_body: &[u8], proof_envelopes: &[u8]) -> Result<Vec<u8>> {
    let restored_len = compact_body
        .len()
        .checked_add(proof_envelopes.len())
        .ok_or(protocol::Error::Malformed("body size overflow"))?;
    if restored_len > protocol::body_tree::max_body_len()? {
        return Err(protocol::Error::InvalidBlock("body too large").into());
    }
    let mut compact = Reader::new(compact_body);
    let mut proofs = Reader::new(proof_envelopes);
    let count = usize::try_from(u32::from_le_bytes(compact.take_array()?))
        .map_err(|_| protocol::Error::Malformed("body transaction count"))?;
    let min_compact_transaction_len = TRANSACTION_HEADER_LEN
        .checked_add(2 * (ACTION_BODY_LEN + crypto::signature::SIGNATURE_LEN))
        .and_then(|len| len.checked_add(crypto::signature::SIGNATURE_LEN))
        .ok_or(protocol::Error::Malformed("transaction size overflow"))?;
    let possible_transactions = compact
        .remaining()
        .checked_div(min_compact_transaction_len)
        .ok_or(protocol::Error::Malformed(
            "invalid minimum transaction length",
        ))?;
    if count > possible_transactions {
        return Err(protocol::Error::InvalidBlock("too many transactions").into());
    }

    let mut body = Writer::default();
    body.put(
        &u32::try_from(count)
            .map_err(|_| protocol::Error::Malformed("body transaction count"))?
            .to_le_bytes(),
    );

    for _ in 0..count {
        let header = compact.take(TRANSACTION_HEADER_LEN)?;
        let transaction_len = Transaction::precheck_header(header)?;
        let action_count = usize::from(
            header
                .get(TRANSACTION_HEADER_LEN.saturating_sub(1))
                .copied()
                .ok_or(protocol::Error::Malformed("truncated transaction header"))?,
        );
        let proof_envelope_len = ACTION_PROOF_MAGIC
            .len()
            .checked_add(proof_len(action_count)?)
            .ok_or(protocol::Error::Malformed("proof envelope length overflow"))?;
        let action_section_len = action_count
            .checked_mul(ACTION_BODY_LEN)
            .and_then(|len| {
                action_count
                    .checked_mul(crypto::signature::SIGNATURE_LEN)
                    .and_then(|signatures| len.checked_add(signatures))
            })
            .ok_or(protocol::Error::Malformed("transaction size overflow"))?;
        let expected_len = Transaction::encoded_len_for_actions(action_count)?;
        if transaction_len != expected_len {
            return Err(protocol::Error::Malformed("transaction size mismatch").into());
        }

        body.put(header).put(compact.take(action_section_len)?);
        let envelope = proofs.take(proof_envelope_len)?;
        if envelope.get(..ACTION_PROOF_MAGIC.len()) != Some(ACTION_PROOF_MAGIC.as_slice()) {
            return Err(protocol::Error::Malformed("invalid action proof marker").into());
        }
        body.put(envelope);
        body.put(compact.take(crypto::signature::SIGNATURE_LEN)?);
    }

    compact.finish()?;
    proofs.finish()?;
    Ok(body.into_bytes())
}

#[cfg(test)]
mod tests {
    use protocol::{
        action::ACTION_BODY_LEN,
        consensus::{proof_len, COINBASE_KIND, TRANSFER_KIND, TX_VERSION},
        transaction::{Transaction, ACTION_PROOF_MAGIC, TRANSACTION_HEADER_LEN},
    };

    use super::{restore_proofs, split_proofs};

    fn encoded_body(action_classes: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&u32::try_from(action_classes.len()).unwrap().to_le_bytes());
        for (index, &actions) in action_classes.iter().enumerate() {
            let mut header = [0; TRANSACTION_HEADER_LEN];
            header[0] = TX_VERSION;
            header[1] = if index == 0 {
                COINBASE_KIND
            } else {
                TRANSFER_KIND
            };
            header[TRANSACTION_HEADER_LEN - 1] = actions;
            assert!(Transaction::precheck_header(&header).is_ok());
            body.extend_from_slice(&header);
            body.extend(std::iter::repeat_n(
                0x11,
                usize::from(actions) * ACTION_BODY_LEN,
            ));
            body.extend(std::iter::repeat_n(
                0x22,
                usize::from(actions) * crypto::signature::SIGNATURE_LEN,
            ));
            body.extend_from_slice(ACTION_PROOF_MAGIC);
            body.extend(std::iter::repeat_n(
                0x33,
                proof_len(usize::from(actions)).unwrap(),
            ));
            body.extend(std::iter::repeat_n(0x44, crypto::signature::SIGNATURE_LEN));
        }
        body
    }

    #[test]
    fn split_and_restore_round_trip_mixed_action_classes() {
        let body = encoded_body(&[2, 16]);
        let (compact, proofs) = split_proofs(&body).unwrap();
        assert_eq!(compact.len() + proofs.len(), body.len());
        assert_eq!(
            proofs.len(),
            [2usize, 16]
                .into_iter()
                .map(|actions| ACTION_PROOF_MAGIC.len() + proof_len(actions).unwrap())
                .sum::<usize>()
        );
        assert_eq!(restore_proofs(&compact, &proofs).unwrap(), body);
    }

    #[test]
    fn split_rejects_bad_marker_and_trailing_bytes() {
        let mut body = encoded_body(&[2]);
        let marker_offset =
            4 + TRANSACTION_HEADER_LEN + 2 * ACTION_BODY_LEN + 2 * crypto::signature::SIGNATURE_LEN;
        body[marker_offset] ^= 1;
        assert!(split_proofs(&body).is_err());

        let mut body = encoded_body(&[2]);
        body.push(0);
        assert!(split_proofs(&body).is_err());
    }

    #[test]
    fn restore_rejects_truncated_and_trailing_proof_data() {
        let body = encoded_body(&[2]);
        let (compact, proofs) = split_proofs(&body).unwrap();
        assert!(restore_proofs(&compact, &proofs[..proofs.len() - 1]).is_err());

        let mut trailing = proofs;
        trailing.push(0);
        assert!(restore_proofs(&compact, &trailing).is_err());
    }
}
