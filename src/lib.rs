pub mod frost;
pub mod shard;

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::CompressedEdwardsY,
    Scalar,
};
use panoptic_abi::{
    scrub_bytes, EntropySource, KeyShare, PanopticError, Pubkey32, Signature64, ThresholdSigner,
};
use sha2::{Digest, Sha512};

use crate::frost::{PublicCommitment, SignatureShare};
use crate::shard::Shard;

const CHALLENGE_DOMAIN: &[u8] = b"PANOPTIC_SHADOW_QUORUM_V1";

/// Derive la cle publique de groupe `A = s * G` au format `Pubkey32`.
#[must_use]
pub fn derive_group_pubkey(secret: &Scalar) -> Pubkey32 {
    let point = secret * ED25519_BASEPOINT_POINT;
    Pubkey32(point.compress().to_bytes())
}

/// Convertir un `Shard` Shamir en `KeyShare` compatible `panoptic_abi`.
#[must_use]
pub fn shard_to_key_share(shard: &Shard, threshold: u8, total: u8) -> KeyShare {
    KeyShare {
        participant_id: u16::from(shard.index),
        threshold,
        total,
        reserved: [0u8; 4],
        scalar: shard.value.to_bytes()
    }
}

fn compute_challenge(group_pubkey: &Pubkey32, message: &[u8], quorum_indices: &[u8]) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(CHALLENGE_DOMAIN);
    hasher.update(group_pubkey.0);
    hasher.update(message);
    hasher.update(quorum_indices);

    let digest = hasher.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    let challenge = Scalar::from_bytes_mod_order_wide(&wide);
    scrub_bytes(&mut wide);
    challenge
}

/// Coordinateur de signature a seuil raccorde a`panoptic_abi::ThresholdSigner`'
pub struct ShadowQuorum {
    threshold: u8,
    group_pubkey: Pubkey32,
    quorum_indices: Vec<u8>,
}

impl ShadowQuorum {
    /// Cree une session de quorum validee (`threshold >= 1`, indices uniques non nuls, cle valide).
    pub fn new(
        threshold: u8,
        group_pubkey: Pubkey32,
        quorum_indices: Vec<u8>,
    ) -> Result<Self, PanopticError> {
        if threshold == 0 || quorum_indices.len() < usize::from(threshold) {
            return Err(PanopticError::QuorumThresholdNotMet);
        }
        if CompressedEdwardsY(group_pubkey.0).decompress().is_none() {
            return Err(PanopticError::InvalidSignature);
        }
        for (idx, &id) in quorum_indices.iter().enumerate() {
            if id == 0 || quorum_indices[idx + 1..].contains(&id) {
                return Err(PanopticError::InvalidSignature);
            }
        }
        Ok(Self {
            threshold,
            group_pubkey,
            quorum_indices,
        })
    }
}

impl ThresholdSigner for ShadowQuorum {
    fn sign_partial<E: EntropySource>(
        &mut self,
        entropy: &mut E,
        share: &KeyShare,
        message: &[u8],
        out_partial: &mut [u8; 64],
    ) -> Result<(), PanopticError> {
        let participant_id = 
            u8::try_from(share.participant_id).map_err(|_| PanopticError::InvalidSignature)?;
        if share.threshold != self.threshold || !self.quorum_indices.contains(&participant_id) {
            return Err(PanopticError::InvalidSignature);
        }

        let shard_scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(share.scalar))
            .ok_or(PanopticError::InvalidSignature)?;

        let mut rand_bytes = [0u8; 64];
        entropy.fill_bytes(&mut rand_bytes)?;
        let ephemeral_secret = Scalar::from_bytes_mod_order_wide(&rand_bytes);
        scrub_bytes(&mut rand_bytes);

        let r_point = ephemeral_secret * ED25519_BASEPOINT_POINT;
        let challenge = compute_challenge(&self.group_pubkey, message, &self.quorum_indices);
        let lambda_i = frost::lagrange_coefficient(participant_id, &self.quorum_indices);
        let z_share = ephemeral_secret + (challenge * lambda_i * shard_scalar);

        out_partial[..32].copy_from_slice(&r_point.compress().to_bytes());
        out_partial[32..].copy_from_slice(&z_share.to_bytes());
        Ok(())
    }

    fn aggregate(
        &self,
        partials: &[[u8; 64]],
        group_pubkey: &Pubkey32,
        message: &[u8],
    ) -> Result<Signature64, PanopticError> {
        if partials.len() < usize::from(self.threshold) {
            return Err(PanopticError::QuorumThresholdNotMet);
        }
        if partials.len() != self.quorum_indices.len() {
            return Err(PanopticError::InvalidSignature);
        }

        let group_point = CompressedEdwardsY(group_pubkey.0)
            .decompress()
            .ok_or(PanopticError::InvalidSignature)?;

        let mut commitments = Vec::with_capacity(partials.len());
        let mut shares = Vec::with_capacity(partials.len());

        for (slot, partial) in partials.iter().enumerate() {
            let mut r_bytes = [0u8; 32];
            r_bytes.copy_from_slice(&partial[..32]);
            let r_point = CompressedEdwardsY(r_bytes)
                .decompress()
                .ok_or(PanopticError::InvalidSignature)?;

            let mut z_bytes = [0u8;32];
            z_bytes.copy_from_slice(&partial[32..]);
            let z_share =  Option::<Scalar>::from(Scalar::from_canonical_bytes(z_bytes))
                .ok_or(PanopticError::InvalidSignature)?;

            let index = self.quorum_indices[slot];
            commitments.push(PublicCommitment { index, r_point });
            shares.push(SignatureShare { index, z_share });
        }

        let signature = frost::aggregate_signature(&commitments, &shares);
        let sig_bytes = signature.to_bytes();

        let mut r_sum_bytes = [0u8; 32];
        r_sum_bytes.copy_from_slice(&sig_bytes[..32]);
        let r_sum = CompressedEdwardsY(r_sum_bytes)
            .decompress()
            .ok_or(PanopticError::InvalidSignature)?;

        let mut z_sum_bytes = [0u8; 32];
        z_sum_bytes.copy_from_slice(&sig_bytes[32..]);
        let z_sum = Option::<Scalar>::from(Scalar::from_canonical_bytes(z_sum_bytes))
            .ok_or(PanopticError::InvalidSignature)?;

        let challenge = compute_challenge(group_pubkey, message, &self.quorum_indices);
        let lhs = z_sum * ED25519_BASEPOINT_POINT;
        let rhs = r_sum + (challenge * group_point);

        if lhs != rhs {
            return Err(PanopticError::InvalidSignature);
        }

        Ok(Signature64(sig_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panoptic_abi::Scrub;
    use rand_core::OsRng;

    struct MockEntropy(u64);

    impl EntropySource for MockEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PanopticError> {
            for byte in dest.iter_mut() {
                self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                *byte = u8::try_from(self.0 >> 56).unwrap_or(0);
            }
            Ok(())
        }
    }

    #[test]
    fn abi_threshold_signer_2_of_3_and_rejection() {
        let mut rng = OsRng;
        let master_secret = Scalar::from(421_337_u64);
        let group_pubkey = derive_group_pubkey(&master_secret);
        let shards = shard::split_secret(&master_secret, 2, 3, &mut rng);

        let mut share_1 = shard_to_key_share(&shards[0], 2, 3);
        let mut share_3 = shard_to_key_share(&shards[2], 2, 3);

        let mut quorum = ShadowQuorum::new(2, group_pubkey, vec![1, 3]).expect("quorum ok");
        let mut entropy = MockEntropy(0xCAFE_BABE);
        let msg = b"PANOPTIC_NULL_STRATE_2";

        let mut p1 = [0u8; 64];
        let mut p3 = [0u8; 64];
        quorum.sign_partial(&mut entropy, &share_1, msg, &mut p1).expect("p1 ok");
        quorum.sign_partial(&mut entropy, &share_3, msg, &mut p3).expect("p3 ok");

        // Agregation valide (ordre libre des partiels)
        let sig = quorum.aggregate(&[p3, p1], &group_pubkey, msg).expect("aggregate ok");
        assert_ne!(sig.0, [0u8; 64]);

        // Seil non atteint (1 seul partiel sur 2 requis)
        assert!(matches!(
                quorum.aggregate(&[p1], &group_pubkey, msg),
                Err(PanopticError::QuorumThresholdNotMet)
        ));

        // Message altere _. signature invalide
        assert!(matches!(
                quorum.aggregate(&[p1, p3], &group_pubkey, b"MESSAGE_FALSIFIE"),
                Err(PanopticError::InvalidSignature)
        ));

        // Purge RAM des parts scretes
        share_1.scrub();
        share_3.scrub();
        assert_eq!(share_1.scalar, [0u8; 32]);
        assert_eq!(share_3.scalar, [0u8; 32]);
    }
}
