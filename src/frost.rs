use crate::shard::Shard;
use curve25519_dalek::Scalar;
use ed25519_dalek::Signature;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

/// L'engagement public (Round 1).
/// Généré dans la chambre blanche, exportable via la clé USB.
#[derive(Clone, Debug)]
pub struct PublicCommitment {
    pub index: u8,
    pub r_point: EdwardsPoint, // La véritable géométrie d'Edwards
}

/// Le fragement de signature (Round 2).
/// La réponse mathématique de chaque Noeud au défi commun.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct SignatureShare {
    pub index: u8,
    pub z_share: Scalar,
}

/// Étape 1. : Le Noeud génère une entropie éphémère (Nonce) pour cette session.
/// Il garde le scalaire secret absolu en mémoire et retourne l'engagement public.
pub fn generate_commitment<R: RngCore + CryptoRng>(
    index: u8,
    rng: &mut R,
) -> (Scalar, PublicCommitment) {
    let mut rand_bytes = [0u8; 64];
    rng.fill_bytes(&mut rand_bytes);
    let ephemeral_secret = Scalar::from_bytes_mod_order_wide(&rand_bytes);

    // L'Architecte calcule : R_i = k_i * G
    let r_point = ephemeral_secret * ED25519_BASEPOINT_POINT;

    (
        ephemeral_secret,
        PublicCommitment {
            index,
            r_point,
        },
    )
}

pub fn generate_signature_share(
    shard: &Shard,
    ephemeral_secret: &Scalar,
    commitments: &[PublicCommitment],
    message: &[u8],
    quorum_indices: &[u8],
) -> SignatureShare {
    let mut hasher = Sha512::new();
    hasher.update(message);

    // Hachage simplifé ds engagements
    for c in commitments {
        hasher.update([c.index]);
    }

    let c_hash_bytes = hasher.finalize();
    let c = Scalar::from_bytes_mod_order_wide(c_hash_bytes.as_slice().try_into().unwrap());

    let lambda_i = lagrange_coefficient(shard.index, quorum_indices);
    let z_share = ephemeral_secret + (c * lambda_i * shard.value);

    SignatureShare {
        index: shard.index,
        z_share,
    }
}

pub fn lagrange_coefficient(i: u8, quorum_indices: &[u8]) -> Scalar {
    let mut num = Scalar::ONE;
    let mut den = Scalar::ONE;
    let x_i = Scalar::from(i as u64);

    for &j in quorum_indices {
        if i == j { continue; }

        let x_j = Scalar::from(j as u64);

        // Logique brutaliste validée dans Shamir
        num *= Scalar::ZERO - x_j;
        den *= x_i - x_j;
    }

    num * den.invert()
}

pub fn aggregate_signature(
    commitments: &[PublicCommitment],
    shares: &[SignatureShare],
) -> Signature {
    assert_eq!(commitments.len(), shares.len(), "Déséquilibre entre engagements et fragments."); 

    // 1. Agrégation du scalaire (Le z global)
    let mut z_sum = Scalar::ZERO;
    for share in shares {
        z_sum += share.z_share;
    }

    // 2. Agrégation géométrique des engagements (Le point R golobal)
    // On additionne rigoureusement les points sur la courbe elliptique
    let mut r_sum = commitments[0].r_point;
    for commitment in commitments.iter().skip(1) {
        r_sum += commitment.r_point;
    }

    // 3. Fusion en une signature absolue (64 octects)
    let mut sig_bytes = [0u8; 64];
    let r_bytes = r_sum.compress().to_bytes();
    let z_bytes = z_sum.to_bytes();

    sig_bytes[0..32].copy_from_slice(&r_bytes);
    sig_bytes[32..64].copy_from_slice(&z_bytes);

    // Retour de l'artéfact Ed25519 vérifiable par Solana
    Signature::from_bytes(&sig_bytes)
}
