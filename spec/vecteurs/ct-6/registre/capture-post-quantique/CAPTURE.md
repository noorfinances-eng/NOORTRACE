# Capture d'une chaîne post-quantique (28 décembre 2026)

Ce répertoire s'AJOUTE à `../capture/` (capture d'octobre 2026, consensus à
signature simple), qui reste l'entrée des vecteurs engendrés de CT-4 et de
CT-6 et prouve que les dossiers d'avant se vérifient toujours. Aucun
générateur ne lit ni ne réécrit ce répertoire.

## Ce que c'est

Les pièces réelles d'un parcours TE-4 (`scripts/e2e/parcours-registre.mjs`,
CT-4 7.4 à 7.9) joué le 28 décembre 2026 sur un réseau jetable de quatre
validateurs noorcore, construit depuis noorchain-core
`7761ee0b6022e407663907eb58d29779e2c23d47` (Go 1.26.12, correctif
`noor_getCommitCertificate` d'empreinte `6c3886d0…9f9d7bd8`), chaîne
`noortrace-2124-dev` (2124) :

- consensus à double signature (`noor/v2/bft`) : chaque ligne de proposition
  et de précommit porte `sig` (secp256k1) et `sigPq` (ML-DSA-65, FIPS 204) ;
- double signature des transactions EXIGÉE (`genese.json` : `pqTxRequired`,
  `pqPubKey` de chaque compte doté ; nœuds lancés avec
  `NOOR_PQ_TX_REQUIRED=1`) : chaque transaction des blocs capturés est, dans
  la proposition, sous l'enveloppe `0x4E ‖ RLP([transaction signée, signature
  ML-DSA-65])` ; l'en-tête et le hachage portent sur la transaction
  intérieure (CT-4 CP-4, EX-8.15).

| Entrée | Contenu |
| --- | --- |
| `dossier/` | dossier de vérification de la période 1 (événement seq 2, voisins, chemin, manifeste et signature, `cles.json`, `registre.json`, `certificat-commit.json`, `validateurs.json`) |
| `ancres.json` | fichier d'ancres du réviseur (`ancres-confiance-v0`) : jeu de validateurs à clés ML-DSA-65, clé de l'enregistreur |
| `captures/` | captures de l'outil de référence, telles qu'écrites : blocs 108 à 132, reçus, certificats, envois, issues, index |
| `genese.json` | genèse du réseau (clés publiques seulement) |
| `attendu.json` | attendus des deux vérificateurs : code 3, verdict `incomplet` (`piece_essai`), contrôles 1, 2, 3, 6 et 8 réussis, R-1 à R-10 réussies |

## Clés

Toutes les clés sont des clés de TEST publiées, sans aucune valeur : comptes
Hardhat de la mnémonique publique, secrets
SHA-256(UTF-8("noortrace/parcours-registre/v0/<nom>")), graines ML-DSA-65
SHA-256(UTF-8("noortrace/dev-net/graine-pq/<adresse en minuscules>")). Aucune
clé privée n'est dans ce répertoire ; les clés des validateurs n'y figurent
que par leur partie publique.

## Ce que cette capture ne prouve pas

- La signature ML-DSA-65 de chaque enveloppe n'est pas revérifiable hors
  ligne depuis le dossier : la clé post-quantique d'un expéditeur est dans
  l'état de la chaîne (registre natif), sauf pour les comptes de la genèse
  (`genese.json`). Son acceptation est attestée par le quorum du bloc.
- Elle n'est pas reproductible à l'identique : les signatures ML-DSA-65 des
  enveloppes sont aléatoires, l'organisation porte l'horodatage du parcours
  (`demo-registre-20261228094228`).
- Épreuve : `test/verificateur.test.js`, suite « capture d'une chaîne
  post-quantique ».
