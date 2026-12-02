//! Shared difficulty targets and cumulative work.
//!
//! Re-exported from `chain-types` for callers using the original chain API.

pub use chain_types::{ChainWork, Target, U256};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use protocol::block::BlockHash;

    #[test]
    fn shared_types_keep_the_chain_error_boundary() {
        let invalid = Target::from_compact(0).unwrap_err();
        assert!(matches!(Error::from(invalid), Error::InvalidTarget));
        let overflow = ChainWork::MAX
            .checked_add(Target::MAX.work().unwrap())
            .unwrap_err();
        assert!(matches!(Error::from(overflow), Error::ChainWorkOverflow));
    }

    #[test]
    fn shared_target_accepts_a_protocol_block_hash() {
        let target = Target::from_u256(U256::one());
        assert!(target.is_met_by(&BlockHash::ZERO));
        assert!(!target.is_met_by(&BlockHash::from_bytes([0xff; 32])));
    }
}
