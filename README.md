# OMBRELLE // PANOPTIC_SHADOW-QUORUM

**PANOPTIC/NULL x NULL/PARONAGE**

Infrastruture cryptographique de seuil (Shamir Secret Sharing + FROST) pour la génération de signatures Ed25519 distribuées en environnement air-gapped.

Forée en chambre blanche. Arithmétique modulaire stricte isolée sur la courbe d'Edwards. Conçue pour briser l'heuristique de corrélation et maintenir le Secret Maître dans l'obscurité totale lors de la signature.

* Zéro télémétrie.
* Zéro dépendance superfue.
* Architecture Brutaliste (Noeud unique).

## DOCTRINE

Sovereignty-by-design. Privacy-first, Hype-last. Sovereignty-Always.

## OPÉRATIONS (CLI)

Génération du quorum (Fracture de l'entropie) :
`./panoptic_shadow_quorum generate <seuil> <total_fragments>`

Résurrection du Master Scret (Alignement d'entropie) :
`./panoptic_shadow_quorum reconstruct <index>:<valeur_hex1> <index2>:<valeur2> ...`

Signature FROST (Ed25519) distribuée :
`./panoptic_shadow_quorum sign "<message>" <seuil> <total_fragments>`

## EXIT

Read. Fork. Run. Exit.
