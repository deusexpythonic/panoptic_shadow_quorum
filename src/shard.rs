use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, RngCore};

#[derive(Clone, Debug)]
pub struct Shard {
    pub index: u8,
    pub value: Scalar,
}

pub fn split_secret<R: RngCore + CryptoRng>(
    secret: &Scalar,
    threshold: u8,
    total: u8,
    rng: &mut R,
) -> Vec<Shard> {
    let mut coeffs = vec![*secret];
    for _ in 1.. threshold {
        let mut rand_bytes = [0u8; 64];
        rng.fill_bytes(&mut rand_bytes);
        coeffs.push(Scalar::from_bytes_mod_order_wide(&rand_bytes));
    }

    let mut shards = Vec::new();
    for i in 1..=total {
        let x = Scalar::from(i as u64);

        // Horner explicite (sans itérateur)
        let len = coeffs.len();
        let mut y = coeffs[len - 1];    // Coefficient de plus haut degré

        for k in (0..len - 1).rev() {
            y = (y * x) + coeffs[k];    // Multiplication et addition strictes
        }
        shards.push(Shard { index: i, value: y});
    }
    shards
}

pub fn reconstruct_secret(shards: &[Shard]) -> Scalar {
    let mut secret = Scalar::ZERO;

    for i in 0..shards.len() {
        let x_i = Scalar::from(shards[i].index as u64);
        let mut num = Scalar::ONE;
        let mut den = Scalar::ONE;

        for (j, shard_j) in shards.iter().enumerate() {
            if i == j {
                continue;
            }
            let x_j = Scalar::from(shard_j.index as u64);

            // Formule originelle stricte pour x=0
            num *= Scalar::ZERO - x_j;
            den *= x_i - x_j;
        }

        // Isolation absolue des opération pour la courbe elliptique
        let l_i = num * den.invert();
        let term = shards[i].value * l_i;
        secret += term; // Addition explicite sans +=
    }

    secret
}
