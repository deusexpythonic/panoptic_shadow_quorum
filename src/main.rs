use std::env;
use std::process;
use rand_core::{OsRng, RngCore};
use curve25519_dalek::Scalar;

mod shard;
mod frost;

fn main() {
    let args: Vec<String> = env::args().collect();

    // Architecture de base du CLI
    if args.len() < 2 {
        eprintln!("ERREUR: Commande manquante.");
        eprintln!("Usage.");
        eprintln!("  {} genarate <seuil> <total_fragments>", args[0]);
        eprintln!("  {} reconstruct <index1>:<hexa1> <index2>:<hexa2> ...", args[0]);
        eprintln!("  {} sign <message> <seuil> <total_fragments>", args[0]);
        process::exit(1);
    }

    let command = &args[1];

    match command.as_str() {
        // --- BRANCHE 1 : LA FRACTURE (GENERATE) ---
        "generate" => {
            if args.len() != 4 {
                eprintln!("Usage: {} genarate <seuil> <total_fragments>", args[0]);
                process::exit(1);
            }

            let threshold: u8 = args[2].parse().expect("Le seuil doit être un entier positif. ");
            let total: u8 = args[3].parse().expect("Le total doit être un entier positif.");

            let mut rng = OsRng;
            let mut rand_bytes = [0u8; 64];
            rng.fill_bytes(&mut rand_bytes);
            let master_secret = Scalar::from_bytes_mod_order_wide(&rand_bytes);

            let secret_hex = hex::encode(master_secret.as_bytes());
            println!("MASTER_SECRET (NEVER STORE): {}", secret_hex);
            println!("--- SHARDS ---");

            let shards = shard::split_secret(&master_secret, threshold, total, &mut rng);

            for s in shards {
                let val_hex = hex::encode(s.value.as_bytes());
                println!("INDEX: {} | VALUE: {}", s.index, val_hex);
            }
        }

        // --- BRANCHE 2 : LA RÉSURRECTION (RECONSTRUCTION) ---
        "reconstruct" => {
            if args.len() < 3 {
                eprintln!("ERREUR: Fragments manquants pour la reconstruction.");
                eprintln!("Usage: {} reconstruct <index>:<valeur_hex> ...", args[0]);
                process::exit(1);
            }
            let mut shards_input = Vec::new();

            // Analyse de chaque argument de fragment fourni par l'Architecte
            for arg in &args[2..] {
                let parts: Vec<&str> = arg.split(':').collect();
                if parts.len() != 2 {
                    eprintln!("Format invalide pour le fragment: {}. Utilisez le format précis -> index:valeur_hex", arg);
                    process::exit(1);
                }

                let index: u8 = parts[0].parse().expect("L'index doit être un entier (u8).");
                let hex_value = parts[1];

                let bytes =hex::decode(hex_value).expect("La valeur fournie n'est pas un hexadécimal valide.");
                if bytes.len() != 32 {
                    eprintln!("La longueur de la valeur du fragment doit être d'exactement 32 octets.");
                    process::exit(1);
                }

                let mut scalar_bytes = [0u8; 32];
                scalar_bytes.copy_from_slice(&bytes);

                // Parsing direct et sécurisé
                let value = Scalar::from_bytes_mod_order(scalar_bytes);

                shards_input.push(shard::Shard { index, value });
            }

            // Invocation de Lagrange
            let reconstruct_secret = shard::reconstruct_secret(&shards_input);
            let secret_hex = hex::encode(reconstruct_secret.as_bytes());

            println!("--- RECONSTRUCTION DU QUORUM ---");
            println!("SECRET RESSUSCITÉ : {}", secret_hex);
        }

        // --- BRANCHE 3 : LA SIGNATURE DISTRIBUÉE (FROST) ---
        "sign" => {
            if args.len() != 5 {
                eprintln!("Usage {} sign <message> <seuil> <total_fragments>", args[0]);
                process::exit(1);
            }

            let message = args[2].as_bytes();
            let threshold: u8 = args[3].parse().expect("Le seui doit être un entier.");
            let total: u8 = args[4].parse().expect("Le total doit être un entier.");

            let mut rng = OsRng;

            println!("--- DÉMARRAGE DU PROTOCOLE FROST ---");

            // 1. Génération du secret Maître (Simulé pour la démo)
            let mut rand_bytes = [0u8; 64];
            rng.fill_bytes(&mut rand_bytes);
            let master_secret = Scalar::from_bytes_mod_order_wide(&rand_bytes);
            let shards = shard::split_secret(&master_secret, threshold, total, &mut rng);

            // On sélectionne un quorum valide (ex: les 'threshold' premiers fragments)
            let quorum_shards = &shards[0..(threshold as usize)];
            let quorum_indices: Vec<u8> = quorum_shards.iter().map(|s| s.index).collect();

            // 2. ROUND 1 : Engagements (Nonces)
            println!(">> Round 1: Génération des engagements éphémères...");
            let mut commitments = Vec::new();
            let mut ephemeral_secrets = Vec::new();

            for s in quorum_shards {
                let (ephemeral, commit) = frost::generate_commitment(s.index, &mut rng);
                ephemeral_secrets.push(ephemeral);
                commitments.push(commit);
            }

            // 3. ROND 2 : Parts de signature
            println!(">> Round 2: Génération des parts de signature...");
            let mut signature_shares = Vec::new();

            for (i, s) in quorum_shards.iter().enumerate() {
                let sig_share = frost::generate_signature_share(
                    s,
                    &ephemeral_secrets[i],
                    &commitments,
                    message,
                    &quorum_indices,
                );
                signature_shares.push(sig_share);
            }

            // 4. ROUND 3 : Agrégation
            println!(">> Round 3 : Agrégation du Quorum...");
            let final_signature = frost::aggregate_signature(&commitments, &signature_shares);

            let sig_hex = hex::encode(final_signature.to_bytes());
            println!("--- SIGNATURE RESSUSCITÉE ---");
            println!("SIGNATURE DE SCHNORR : {}", sig_hex);
        }

        _ => {
            eprintln!("Commande inconnu: {}", command);
            process::exit(1);
        }
    }
}
