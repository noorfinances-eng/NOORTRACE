# CT-1 — Modèle d'événement et formats

Version 0.6, 14 novembre 2026 (révision 0.6, textuelle et minimale, suites
de la revue de sécurité interne de l'étape 8 : borne des 1 024 décisions
jugées une à une par A-2 (section 11.4), A-4 en échec pour un `approval`
objet dont `request_hash` est absent ou mal typé (section 11.4) et plancher
du vérificateur indépendant Go (section 13) ; aucun format v0 n'est retiré ni modifié, aucun
dossier ni journal publié ne change de verdict ni de liste de contrôles en
échec. La version 0.5 du 3 novembre 2026 avait tranché dans le texte les
passages que la version 0.4
laissait ouverts et les contradictions relevés par la construction,
sections 3, 4, 5.3, 7.2, 10.5, 11.1, 11.4, 11.5, 13 et 17, sans format v0
retiré ni modifié, sans changement de verdict ni de liste de contrôles en
échec d'un dossier ou d'un journal publié. La version 0.4 du
26 octobre 2026 avait ajouté la partie facultative
`attestation-perimetre.json` du dossier, quatorzième partie, et les
vérifications AT-1 à AT-7, sections 1, 2, 3, 11.1 à 11.5, 13, 15, 17 et
annexe B ; l'attestation de périmètre elle-même est définie par CT-7
section 7 ; rien du format v0 n'avait été retiré ni modifié. La version 0.3 du
25 octobre 2026 avait ajouté le point de contrôle de la période en cours, la
preuve de cohérence RFC 9162 et la partie facultative
`points-de-controle.json`, sections 10.5 à 10.9, 11.2, 11.4 et 17. La
version 0.2 du 21 octobre 2026 avait suivi la confrontation de
l'implémentation de référence `scripts/lib/journal.mjs` et du vérificateur
indépendant Go de `spec/vecteurs/ct-1/verificateur-independant`).
Spécification normative, soumise
à la revue de la porte 1 du plan de projet (document interne). Elle met en œuvre la section « Modèle
d'événement » et la chaîne de traitement de l'[architecture cible](../ARCHITECTURE.md)
et clôt ses décisions ouvertes 1 et 5 (section 14).

Les mots DOIT, NE DOIT PAS, DEVRAIT et PEUT ont le sens de la RFC 2119. Une règle
notée « le vérificateur rejette » est un contrôle que le vérificateur de CT-6
exécute ; la table de la section 11.4 les récapitule avec leur identifiant.
Les clés JSON sont en anglais ; les valeurs énumérées sont en français, sans
accent, comme dans l'architecture (`a_approuver`, `approuve`).

## 1. Objet et périmètre

CT-1 fixe, pour la version 0 du format :

1. l'événement de journal, ses dix-sept clés et leurs contraintes ;
2. la forme canonique sur laquelle portent le hachage et la signature ;
3. le hachage SHA-256 et la signature Ed25519 de chaque événement, avec les
   préfixes de domaine, octet par octet ;
4. le chaînage par `seq` et `prev_hash` et ce qu'il détecte ;
5. la rotation de clé de l'enregistreur, qui est un événement du journal ;
6. l'arbre de Merkle RFC 6962 des événements d'une période, la convention de la
   période vide et la preuve d'inclusion ;
7. le manifeste de période, son hachage `periodHash`, sa signature et sa
   continuité avec la période précédente et avec le contrat `PeriodRegistry` ;
8. le dossier de preuve, fichier par fichier, et les contrôles du vérificateur
   que CT-1 rend exécutables ;
9. les correspondances d'export, en tables, sans implémentation ;
10. les clés et comptes de test des vecteurs.
11. (révision 0.3) le point de contrôle de la période en cours, tête signée de
    l'arbre à cadence courte, sa preuve de cohérence avec le manifeste et la
    partie facultative `points-de-controle.json` du dossier (sections 10.5 à
    10.9, 11.2 et 11.4) ; l'ancrage des points relève de CT-5, leur
    vérification de CT-6 (révision 0.2).
12. (révision 0.4) la partie facultative `attestation-perimetre.json` du
    dossier, qui joint à l'événement prouvé l'attestation de périmètre de
    CT-7 (section 7), signée par des membres du jeu d'approbateurs, son jeu
    déclaré et son inscription au journal, et les vérifications AT-1 à
    AT-7 de sa forme et de sa liaison au dossier (sections 11.1, 11.2 et
    11.4) ; ces vérifications sont signalées sans rendre le dossier
    invalide, et leur rattachement aux contrôles relève de CT-6 (révision
    0.3).

Hors périmètre : la capture (CT-2), le langage de règles et le cycle de vie des
tickets (CT-3), le registre (CT-4), les ancres RFC 3161 et OpenTimestamps
(CT-5), la ligne de commande du vérificateur (CT-6). La section 15 dresse la
liste de ce que cette version ne couvre pas.

## 2. Terminologie

| Terme | Définition |
|---|---|
| Journal | Suite d'événements d'une organisation, identifiée par (`org_id`, `journal_id`), en ajout seul, numérotée par `seq` à partir de 1. |
| Événement | Un enregistrement du journal : un appel d'outil, un échange avec le modèle, une décision d'approbation, ou un événement du journal sur lui-même (rotation de clé, changement de politique). |
| Enregistreur | Composant chez le client qui produit, chaîne et signe les événements. Il détient une clé Ed25519 identifiée par `recorder_key_id`. |
| Pièce | Contenu volumineux ou rédigé (arguments, résultat, messages, document) conservé chez le client et désigné dans l'événement par une référence (section 5.4). |
| Référence | Objet `{ sha256, length, redacted }` qui désigne une pièce par le SHA-256 de ses octets. |
| Période | Une heure UTC pleine `[period_start, period_end)`. Lot de clôture : arbre de Merkle, manifeste, signature. |
| Manifeste | Objet qui décrit une période ; son hachage `periodHash` est ce que `PeriodRegistry` enregistre. |
| Racine | Racine de l'arbre de Merkle des événements d'une période, 32 octets. |
| Chemin d'audit | Preuve d'inclusion d'une feuille dans l'arbre, RFC 6962 §2.1.1. |
| Point de contrôle | (révision 0.3) Tête signée de l'arbre de la période en cours : racine des `n` premières feuilles, dernier `seq` couvert et son `hash`, instant, chaînage au point précédent de la période ; produit par l'enregistreur à cadence courte, ancré par CT-5. Section 10.5. |
| Preuve de cohérence | (révision 0.3) Liste de nœuds qui prouve que l'arbre des `m` premières feuilles est un préfixe de l'arbre de `n ≥ m` feuilles, RFC 9162 §2.1.4. Section 10.7. |
| Attestation de périmètre | (révision 0.4) Déclaration, signée en EIP-191 par des membres du jeu d'approbateurs de l'organisation, du périmètre de capture : agents, canaux, outils joignables seulement par le mandataire, règles de sortie, identifiants que seule la passerelle détient, exceptions connues. Définie par CT-7 section 7 ; jointe au dossier par la partie `attestation-perimetre.json` (section 11.2). Déclarative : sa vérification établit qui l'a signée, non qu'elle est vraie. |
| Dossier | Répertoire exporté pour un événement, avec tout ce qu'il faut pour le vérifier hors ligne. |
| Vérificateur | Programme hors ligne de CT-6 qui exécute les contrôles de la section 11.4. |
| Approbateur | Personne dont l'adresse secp256k1 est membre du jeu d'approbateurs de l'organisation (`CuratorSet`) ; signe en EIP-191. |
| JCS | JSON Canonicalization Scheme, RFC 8785, avec la restriction v0 de la section 4. |

## 3. Conventions d'encodage

| Donnée | Encodage | Exemple |
|---|---|---|
| Octets (hachages, clés, signatures, nonces) | Hexadécimal minuscule, préfixe `0x`, sans espace. Un hachage de 32 octets fait 66 caractères ; une signature Ed25519 de 64 octets, 130 ; une signature EIP-191 de 65 octets, 132 ; une adresse de 20 octets, 42. Les majuscules sont refusées, y compris dans les adresses (pas de somme de contrôle EIP-55). | `0x471dab56…dc00` |
| Horodatages | RFC 3339, UTC, exactement trois décimales de seconde, suffixe `Z` : `AAAA-MM-JJThh:mm:ss.mmmZ`. Pas de décalage horaire, pas de seconde intercalaire (`:60`). La date DOIT exister dans le calendrier grégorien proleptique : `2026-02-30`, `2026-04-31` ou `2026-02-29` (année non bissextile) respectent le motif des schémas mais ne se décodent pas, et rendent le document invalide (E-1) ; un vérificateur dont l'analyseur renormalise une telle date (`Date.parse` d'ECMAScript fait du 30 février un 2 mars) DOIT la rejeter, jamais la décaler. Toute comparaison d'horodatages (C-1, E-11, P-2, P-3, P-5) porte sur les instants décodés, à la milliseconde, jamais sur les chaînes. | `2026-11-03T13:52:41.090Z` |
| Secondes UNIX (manifeste) | Entier, secondes depuis 1970-01-01T00:00:00Z, sans fraction. | `1793710800` |
| Entiers | Nombres JSON entiers dans `[-(2^53-1), 2^53-1]`. Au-delà, chaîne décimale. | `412` |
| Montants | Chaîne décimale `^-?(0|[1-9][0-9]*)(\.[0-9]{1,8})?$`, jamais un nombre JSON (section 4). | `"7400.00"` |
| Identifiants de clés | Chaîne `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. | `rec-test-01` |
| `org_id`, `journal_id` | 32 octets, ceux que `RecorderRegistry` et `PeriodRegistry` connaissent (`keccak256(slug)` et `keccak256(nom)` dans `scripts/lib/noortrace.mjs`, mais opaques pour CT-1 : n'importe quels 32 octets non nuls). Le schéma admet 32 octets nuls ; le vérificateur les refuse (révision 0.5) : E-1 pour un événement, P-1 pour un manifeste. | `0xa581bb78…daab` |
| Valeur nulle | `null` JSON. Une clé optionnelle par le sens est toujours présente, à `null` : la forme d'un objet est fixe. Deux exceptions, et deux seulement : `media_type` et `value` d'une référence (section 5.4) sont **absentes** quand elles ne s'appliquent pas, jamais `null` (le schéma refuse `"media_type": null`, E-1). | `"on_behalf_of": null` |
| Octets en base64 (révision 0.3) | Réservé aux deux fichiers binaires embarqués dans `points-de-controle.json` (jeton RFC 3161 en DER, preuve `.ots`) : base64 de la RFC 4648 §4, alphabet standard, remplissage `=`, sans saut de ligne ; les octets décodés sont le fichier tel qu'il a été produit, jamais réencodé (CT-6 EX-13.3). Partout ailleurs, les octets restent en hexadécimal `0x`. Révision 0.4 : la même convention vaut pour le document de politique embarqué dans `attestation-perimetre.json` (`inscription.policy_document`, section 11.2) ; les octets décodés sont la pièce de l'ensemble de politique telle qu'elle est stockée (CT-2 EX-8.11), jamais réencodée. | `MIIINAYJ…RYkA==` |
| Chaîne non vide (révision 0.5) | Chaîne qui contient au moins un caractère qui n'est pas un blanc. Les blancs sont les points de code de la propriété Unicode `White_Space` (U+0009 à U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000 à U+200A, U+2028, U+2029, U+202F, U+205F, U+3000) et U+FEFF. La chaîne vide et une chaîne de blancs ne sont pas des chaînes non vides. S'applique à la raison d'absence d'une partie du dossier (section 11.1, D-2) et à `policy.redaction` d'un événement qui porte une référence rédigée (section 5.3, E-4). | `"aucune approbation liée"` ; `" "` n'en est pas une |

Les fichiers JSON sont en UTF-8 sans marque d'ordre d'octets. Leur mise en forme
(indentation, ordre des clés) est libre : seule la forme canonique compte pour les
hachages et les signatures. Le SHA-256 d'un fichier du dossier (section 11)
porte, lui, sur les octets du fichier tel qu'il est écrit.

Révision 0.5 : une suite d'octets qui n'est pas de l'UTF-8 bien formé
(RFC 3629), ou qui commence par la marque d'ordre d'octets `EF BB BF`, n'est
pas un texte JSON : le document est refusé avant toute analyse, et, dans un
dossier, la partie est inexploitable et le contrôle qui la porte échoue
(section 11.4 ; E-1 pour `evenement.json`). Seule exception : une séquence
de trois octets qui code un point de code de U+D800 à U+DFFF (`ED A0 80` à
`ED BF BF`), seule ou suivie d'une autre comme dans une paire encodée à la
manière de CESU-8, est un substitut isolé au sens de la section 4 (règle 3) :
le document n'a pas de forme canonique (E-2), comme avec l'échappement
`\ud800`.

## 4. Forme canonique : JCS v0

La forme canonique d'une valeur JSON est celle de la RFC 8785 (JCS), avec une
restriction : **aucun nombre non entier**. Règles exactes, applicables par un
implémenteur qui ne lit pas la RFC :

1. **Objets.** Les membres sont triés par nom, les noms comparés comme suites
   d'unités de code UTF-16 (ordre lexicographique des unités de code, pas des
   points de code ni de la locale ; c'est l'ordre de `Array.prototype.sort` sans
   comparateur en ECMAScript). Deux membres de même nom : le document est
   invalide (le vérificateur rejette, E-2). Sérialisation : `{` `"nom"` `:` valeur
   (`,` …) `}` sans aucun espace ni saut de ligne.
2. **Tableaux.** Dans l'ordre donné : `[` valeur (`,` …) `]` sans espace.
3. **Chaînes.** Sérialisées comme `JSON.stringify` d'ECMAScript 2019 et
   suivants : guillemet `"` → `\"`, barre oblique inverse `\` → `\\`, U+0008 →
   `\b`, U+0009 → `\t`, U+000A → `\n`, U+000C → `\f`, U+000D → `\r`, les autres
   caractères de contrôle U+0000–U+001F → `\u00XX` avec `XX` en **minuscules** ;
   tout autre caractère, y compris `/`, les caractères non ASCII, U+007F, U+2028
   et U+2029, en clair, encodé en UTF-8. Les chaînes DOIVENT être des suites de
   points de code Unicode bien formées : un substitut isolé (U+D800–U+DFFF non
   apparié) est invalide (E-2) ; un substitut écrit directement en octets
   (`ED A0 80` à `ED BF BF`, apparié ou non) en est un aussi (section 3,
   révision 0.5), seule une paire écrite par échappements (`\ud83d\ude00`)
   est appariée. Aucune normalisation Unicode (NFC, NFD) n'est
   appliquée : `é` précomposé et `e` + U+0301 sont deux chaînes différentes.
4. **Nombres.** Seuls les entiers de `[-(2^53-1), 2^53-1]` sont admis.
   Sérialisation : signe `-` si négatif, puis chiffres décimaux sans zéro de
   tête, sans fraction, sans exposant ; `-0` se sérialise `0`. Un nombre avec une
   partie fractionnaire, un exposant, ou hors de l'intervalle, rend le document
   invalide (E-2), même si JCS saurait le sérialiser : la restriction supprime la
   seule partie de la RFC 8785 dont les implémentations divergent (algorithme de
   plus courte représentation des flottants). Un montant, un taux, un score sont
   des chaînes décimales ou des entiers en unité mineure.
5. **Littéraux.** `true`, `false`, `null` en minuscules.
6. **Rien d'autre.** Aucun espace, aucune indentation, aucun saut de ligne, pas
   de marque d'ordre d'octets. La sortie est une chaîne, encodée en UTF-8 pour le
   hachage.
7. **Profondeur (révision 0.5).** Un texte JSON du format v0 (événement,
   manifeste, signature de manifeste, point de contrôle, chaque fichier JSON
   d'un dossier, `cles.json` d'un journal) a une profondeur d'au plus
   **128**. La profondeur d'un texte est le plus grand nombre d'objets et de
   tableaux imbriqués les uns dans les autres, la racine comprise quand elle
   en est un : `1` et `"a"` sont de profondeur 0, `[]` et `{}` de profondeur
   1, `[[1]]` et `{"a":[]}` de profondeur 2. Un texte plus profond est refusé
   pendant la lecture, sans récursion dont la hauteur dépende de l'entrée :
   dans un dossier, la partie est inexploitable et le contrôle qui la porte
   échoue (section 11.4, comme pour une limite de taille) ; un événement d'un
   journal vérifié hors dossier (section 7.2), de profondeur comptée depuis
   l'objet de l'événement, échoue à E-1. La borne est celle de CT-6 EX-4.13 :
   un document que CT-1 admet n'est jamais refusé par le vérificateur de CT-6
   pour sa profondeur. Un événement de profondeur 127 ou 128, admis seul, rend
   `voisins.json` ou `approbations.json` qui le contient plus profond que la
   borne : l'enregistreur (CT-2) n'a aucune raison d'en produire. Révision
   0.5, compléments : la même borne et le même comptage valent pour le
   document de politique décodé d'une attestation (AT-6), lu sans contrainte
   sur ses nombres (il n'est pas un texte du format v0 et sa forme canonique
   n'est pas exigée) : au-delà, il n'est pas un objet JSON lisible et AT-6
   échoue ; et, dans CT-6, pour le fichier d'ancres, le fichier d'en-têtes et
   le second manifeste (CT-6 EX-4.16). Il n'y a pas d'autre borne ni d'autre
   comptage : CT-6 EX-4.13 et EX-4.16 disent la même chose, un document de
   profondeur 128 est admis partout, un document de profondeur 129 nulle
   part.

Cas limites, avec le résultat attendu :

| Entrée (JSON) | Forme canonique | Remarque |
|---|---|---|
| `{"b":1,"a":2}` | `{"a":2,"b":1}` | tri des clés |
| `{"é":1,"z":2,"Z":3}` | `{"Z":3,"z":2,"é":1}` | unités UTF-16 : `Z` (0x5A) < `z` (0x7A) < `é` (0xE9) |
| `{"é":1}` | `{"é":1}` | la clé est décodée avant le tri, puis écrite en clair |
| `{"a😀":1}` | `{"a😀":1}` | la paire de substituts code un seul caractère, écrit en UTF-8 (4 octets) |
| `{"a":"x\u0001y"}` | `{"a":"x\u0001y"}` | contrôle → `\u0001`, minuscules |
| `{"a":"\u007f"}` | `{"a":"<U+007F en clair>"}` | U+007F n'est pas échappé |
| `{"a":"/"}` | `{"a":"/"}` | `/` n'est pas échappé |
| `{"a":1.0}` | invalide | non entier (même valeur entière, forme fractionnaire) |
| `{"a":1e3}` | invalide | exposant |
| `{"a":9007199254740993}` | invalide | hors intervalle sûr |
| `{"a":-0}` | `{"a":0}` | zéro négatif |
| `{"a":[]}`, `{"a":{}}` | `{"a":[]}`, `{"a":{}}` | conteneurs vides |
| `{"a":"\ud800"}` | invalide | substitut isolé |
| `{"a":1,"a":2}` | invalide | clé en double |

Vérification par un implémenteur : pour tout objet JSON qui respecte la
restriction, `JSON.stringify` d'ECMAScript appliqué après tri récursif des clés
donne exactement la forme canonique. C'est l'implémentation de référence des
vecteurs.

## 5. Événement v0

### 5.1 Vue d'ensemble

Un événement est un objet JSON à dix-sept clés, toutes obligatoires, sans autre
clé (`additionalProperties: false`). Neuf forment l'enveloppe, huit sont le
modèle de l'architecture.

```text
version, seq, ts, org_id, journal_id, recorder_key_id, prev_hash,   ─ enveloppe (chaînage)
delegation, code, intent, policy, approval, execution, effects, context,   ─ les huit champs
hash, sig                                                           ─ enveloppe (scellement)
```

Quatre sortes d'événements partagent cette forme. Elles se distinguent par
`execution.tool`, dont l'espace de noms `noortrace.` est réservé : le mandataire
NE DOIT PAS relayer un outil réel dont le nom commence par `noortrace.`, et un tel
nom ailleurs que dans la liste suivante est invalide (E-3).

| Sorte | `execution.tool` | `execution.arguments` | `execution.result` |
|---|---|---|---|
| Appel d'outil (`tools/call` MCP) | nom de l'outil tel qu'annoncé par `tools/list` | référence aux arguments | référence au résultat, ou `null` si l'appel n'a pas été exécuté |
| Échange avec le modèle | `noortrace.modele.echange` | référence à la requête (messages envoyés, prompt système) | référence à la réponse |
| Décision d'approbation | `noortrace.approbation.decision` | référence **en ligne** (`value`) à l'objet signé par les approbateurs (section 5.3, `approval`) | `null` |
| Rotation de clé | `noortrace.journal.rotation-cle` | référence en ligne à l'annonce de rotation (section 8) | `null` |
| Changement de politique | `noortrace.journal.politique` | référence en ligne `{ "policy_version": …, "policy_sha256": … }` | `null` |

Un lot est une heure UTC (section 9). Un événement par appel d'outil et par
échange avec le modèle : c'est la décision ouverte 1 de l'architecture, close en
section 14.

### 5.2 Enveloppe, champ par champ

| Clé | Type | Contraintes | Exemple |
|---|---|---|---|
| `version` | entier | Constante `0`. | `0` |
| `seq` | entier | `≥ 1`, `≤ 2^53-1`. Le premier événement d'un journal porte `1` ; chaque événement suivant porte `seq` précédent + 1, sans trou ni doublon. | `4` |
| `ts` | horodatage | Horloge de l'enregistreur. NE DOIT PAS être antérieur au `ts` de l'événement précédent (égalité admise). La stratégie de l'enregistreur quand son horloge recule est du ressort de CT-2 ; l'invariant est celui-ci. Appartient à la période `[period_start, period_end)` du manifeste qui couvre `seq`. | `"2026-11-03T13:52:41.090Z"` |
| `org_id` | hex 32 octets | Non nul. Identique pour tous les événements du journal. | `"0xa581…daab"` |
| `journal_id` | hex 32 octets | Non nul. Identique pour tous les événements du journal. | `"0x0e27…c64b"` |
| `recorder_key_id` | identifiant de clé | Clé Ed25519 qui a produit `sig`. Change exactement après un événement de rotation (section 8). | `"rec-test-01"` |
| `prev_hash` | hex 32 octets | `hash` de l'événement `seq - 1` ; `0x00…00` (32 octets nuls) si et seulement si `seq = 1`. | `"0xadeb…d832"` |
| `hash` | hex 32 octets | Section 6.1. | `"0x471d…dc00"` |
| `sig` | hex 64 octets | Section 6.2. | `"0xcd09…bf00"` |

### 5.3 Les huit champs

Chaque sous-champ est obligatoire ; « nullable » signifie que `null` est admis.

**`delegation` — provenance de la délégation.** Qui a lancé l'agent, pour le
compte de qui, avec quels droits.

| Sous-champ | Type | Contraintes | Exemple |
|---|---|---|---|
| `launched_by` | chaîne 1–256 | Identité de la personne ou du service qui a lancé l'agent, telle que le système d'identité du client la nomme. Pour un événement du journal sur lui-même (rotation de clé, changement de politique) : `"noortrace-enregistreur"` (E-3, révision 0.5). | `"u.martin@assureur-demo.example"` |
| `on_behalf_of` | chaîne ≤ 256, nullable | Pour le compte de qui (service, client final, dossier). | `"service-sinistres"` |
| `scope` | chaîne 1–1024 | Droits accordés à l'agent, dans le vocabulaire du client. | `"sinistres:lecture,paiement"` |
| `run_id` | chaîne ≤ 128, nullable | Identifiant de l'exécution de l'agent, pour regrouper ses événements. | `"run-2026-11-03-0142"` |

**`code` — provenance du code.**

| Sous-champ | Type | Contraintes | Exemple |
|---|---|---|---|
| `model` | chaîne ≤ 256, nullable | Identifiant du modèle tel que vu au proxy de sortie : fournisseur, nom, version. `null` quand aucun modèle n'intervient. | `"fournisseur/modele@2026-09"` |
| `prompt_version` | hex 32 octets, nullable | SHA-256 des octets UTF-8 du prompt système **tel qu'il est conservé chez le client** : une pièce comme une autre (section 5.4), rédigée avant hachage si elle contient une donnée sensible (règle de CT-2). Ce champ identifie une version du prompt ; il ne doit pas permettre de la recouper, d'où la règle de la section 5.4 et le risque énoncé en section 15. `null` si inconnu. | `"0xb715…6b58"` |
| `policy_version` | chaîne 1–128 | Version de la politique en vigueur, nommée par le client (CT-3). | `"2026-11-01"` |
| `recorder` | chaîne 1–64 | Version du logiciel de l'enregistreur. | `"0.1.0"` |

**`intent` — intention.** Chaîne ≤ 4096 caractères, ou référence (section 5.4)
quand le texte est plus long ou rédigé, ou `null`. Pour un appel d'outil, c'est le
texte de l'assistant qui précède l'appel dans la réponse du modèle, s'il existe.
Pour un échange avec le modèle, le texte produit par l'assistant. `null` pour les
décisions d'approbation et les événements du journal.

**`policy` — évaluation de politique.**

| Sous-champ | Type | Contraintes | Exemple |
|---|---|---|---|
| `rule` | chaîne ≤ 1024, nullable | Règle appliquée, dans la syntaxe de CT-3. Obligatoire (non nulle) quand `decision` vaut `a_approuver` ; `null` quand `decision` vaut `sans_objet`. | `"paiement > 5000 CHF"` |
| `decision` | énumération | `autorise`, `a_approuver`, `refuse` : les trois sorties de l'architecture, pour un appel d'outil. `sans_objet` : l'événement n'est pas soumis à la politique (échange avec le modèle, décision d'approbation, événement du journal). | `"a_approuver"` |
| `ticket` | chaîne ≤ 128, nullable | Identifiant du ticket d'approbation. Obligatoire quand `decision` vaut `a_approuver` ; repris par la décision d'approbation et par l'appel relayé. | `"apr-1192"` |
| `redaction` | chaîne ≤ 128, nullable | Nom et version de la règle de rédaction appliquée aux pièces de l'événement avant hachage (CT-2). `null` si aucune pièce n'a été rédigée. Toute référence avec `redacted: true` dans l'événement exige ici une chaîne non vide au sens de la section 3 : `null`, `""` et une chaîne de blancs mettent E-4 en échec (révision 0.5). | `"pii-v1"` |

**`approval` — approbation humaine.** `null` si aucune approbation n'est liée.
Sinon un objet, identique dans l'événement de décision et dans l'appel relayé
qui en découle.

| Sous-champ | Type | Contraintes | Exemple |
|---|---|---|---|
| `decision` | énumération | `approuve`, `refuse`, `expire` (délai écoulé sans décision : refus journalisé). | `"approuve"` |
| `ticket` | chaîne 1–128 | Le ticket de `policy.ticket`. | `"apr-1192"` |
| `request_hash` | hex 32 octets | `hash` de l'événement qui a créé le ticket : l'appel d'outil retenu (`execution.status = "retenue"`). Lie la décision à l'outil et aux arguments exacts qui ont été soumis. | `"0xdd3b…fce0"` |
| `threshold` | objet `{ required, size }` | Entiers ≥ 1 : signatures requises sur la taille du jeu, lus dans le `CuratorSet` de l'organisation au moment de la décision. | `{ "required": 2, "size": 3 }` |
| `approvers` | tableau d'adresses | Adresses secp256k1 (20 octets, minuscules) des approbateurs qui ont signé, sans doublon. Vide si `decision` vaut `expire`. | `["0x7099…79c8", "0x3c44…93bc"]` |
| `signatures` | tableau de signatures EIP-191 | `signatures[i]` a été produite par `approvers[i]` ; même longueur que `approvers` (E-5). Format en section 6.3. | `["0x9b56…a01b", "0xed53…151b"]` |
| `at` | horodatage | Instant où le seuil a été atteint (ou le délai écoulé), horloge de l'enregistreur. | `"2026-11-03T13:52:40.511Z"` |
| `reason` | chaîne ≤ 1024, nullable | Motif donné par les approbateurs. | `"Pièces validées"` |

L'objet signé par chaque approbateur est `A = { decision, journal_id, org_id,
request_hash, ticket }` (section 6.3). `threshold`, `approvers`, `at` et `reason`
ne sont pas signés par les approbateurs : ils sont attestés par la signature de
l'enregistreur sur l'événement. CT-3 fixe le cycle de vie du ticket et peut
ajouter des champs signés dans une version 1 du condensé ; la forme du champ
`approval` ne change pas.

**`execution` — exécution.**

| Sous-champ | Type | Contraintes | Exemple |
|---|---|---|---|
| `tool` | chaîne `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` | Nom de l'outil MCP, ou nom réservé (section 5.1). | `"sap.payments.create"` |
| `arguments` | référence | Arguments de l'appel (`params.arguments` du `tools/call`), rédigés selon `policy.redaction` puis hachés. Toujours une référence, jamais les arguments eux-mêmes, sauf référence en ligne (`value`) pour les événements réservés ou les petits arguments non rédigés. | `{ "sha256": "0x0fb2…aaf9", "length": 96, "redacted": true }` |
| `status` | énumération | `executee` : l'appel a été relayé et a répondu ; `retenue` : non relayé, en attente d'approbation (ticket créé) ; `refusee` : non relayé (politique `refuse`, approbation `refuse` ou `expire`). | `"executee"` |
| `result` | référence, nullable | Résultat (`result` du `tools/call`, ou réponse du modèle). Référence obligatoire si `status = "executee"` et que l'événement est un appel d'outil ou un échange avec le modèle ; `null` si `status` vaut `retenue` ou `refusee`, et toujours `null` pour une décision d'approbation, une rotation de clé et un changement de politique (table ci-dessous ; E-1 et E-3). | `{ "sha256": "0x8bbf…9624", "length": 85, "redacted": false }` |
| `duration_ms` | entier ≥ 0, nullable | Durée entre l'envoi au serveur d'outils (ou au modèle) et la réception de la réponse, millisecondes. Entier obligatoire si `status = "executee"` et que l'événement est un appel d'outil ou un échange avec le modèle ; `null` sinon (appel retenu ou refusé, décision d'approbation, rotation, changement de politique). | `412` |
| `is_error` | booléen, nullable | Drapeau `isError` de la réponse MCP (ou erreur HTTP du modèle). Booléen obligatoire dans les mêmes cas que `duration_ms` ; `null` sinon. | `false` |

Les trois sous-champs se lisent sorte par sorte ; le vérificateur applique cette
table (E-3) et le schéma la porte dans l'`allOf` de `execution` (E-1) :

| Sorte | `status` | `result` | `duration_ms` | `is_error` |
|---|---|---|---|---|
| Appel d'outil exécuté | `executee` | référence | entier ≥ 0 | booléen |
| Appel d'outil retenu ou refusé | `retenue` ou `refusee` | `null` | `null` | `null` |
| Échange avec le modèle | `executee` | référence à la réponse | entier ≥ 0 | booléen |
| Décision d'approbation, rotation de clé, changement de politique | `executee` | `null` | `null` | `null` |

Un échange avec le modèle est toujours `executee` : une requête qui n'obtient
pas de réponse exploitable est journalisée avec `is_error: true` et une
référence à ce qui a été reçu (corps d'erreur, ou pièce vide de longueur 0). Un
échange sans `result`, sans `duration_ms` ou sans `is_error` est invalide (E-1,
E-3) : l'événement seq 1 de l'annexe A porte les trois.

**Cohérence avec la sorte : règle exacte de E-3 (révision 0.5).** La sorte
se lit sur `execution.tool` (table de la section 5.1). Un nom qui commence
par `noortrace.` sans être l'un des quatre noms réservés met E-3 en échec, et
aucune autre règle de E-3 ne s'applique à cet événement. Sinon, E-3 échoue
dès qu'une règle ci-dessous n'est pas tenue ; une valeur absente, ou d'un
autre type que celui que la règle nomme, ne la tient pas.

1. Appel d'outil (nom hors de l'espace `noortrace.`). `policy.decision` vaut
   `autorise`, `a_approuver` ou `refuse` (jamais `sans_objet`) ; `approval`
   n'est non nul qu'avec `a_approuver`. Selon `execution.status` :
   `retenue` exige `a_approuver` et `approval` nul ; `executee` exige
   `autorise`, ou `a_approuver` avec `approval.decision = "approuve"` ;
   `refusee` exige `refuse`, ou `a_approuver` avec `approval.decision` égal
   à `refuse` ou `expire`. `result`, `duration_ms` et `is_error` suivent la
   table ci-dessus : référence, entier ≥ 0 et booléen pour `executee` ;
   `null` pour `retenue` et `refusee`. `effects` est vide pour `retenue` et
   `refusee` : un appel qui n'a pas été relayé n'a pas d'effet.
2. Échange avec le modèle. `policy.decision = "sans_objet"`, `approval` nul,
   `execution.status = "executee"`, `result` référence, `duration_ms` entier
   ≥ 0, `is_error` booléen. `intent` et `effects` ne sont pas contraints par
   E-3.
3. Décision d'approbation, rotation de clé, changement de politique.
   `policy.decision = "sans_objet"`, `execution.status = "executee"`,
   `result`, `duration_ms` et `is_error` nuls, `intent` nul,
   `execution.arguments` porte un membre `value` (référence en ligne). En
   plus :
   - décision : `approval` est un objet ; `execution.arguments.value` a la
     même forme canonique que l'objet `A` construit depuis l'événement
     (section 6.3) ; `effects` est vide (les effets de l'appel approuvé sont
     déclarés par l'appel relayé, non par la décision) ;
   - rotation : `approval` nul ; `delegation.launched_by =
     "noortrace-enregistreur"` ; `effects` est exactement
     `[{ "system": "noortrace", "action": "ecriture", "object":
     "cle:<new_key_id>", "amount": null, "currency": null }]`, `new_key_id`
     étant lu dans `execution.arguments.value` (section 8, règle 4) ; le
     contenu de l'annonce relève de E-10 ;
   - changement de politique : `approval` nul ; `delegation.launched_by =
     "noortrace-enregistreur"` ; `execution.arguments.value` est un objet de
     deux membres exactement, `policy_version`, chaîne de 1 à 128
     caractères comme `code.policy_version`, et `policy_sha256`, 32 octets
     en hexadécimal (section 3) ; `effects` n'est pas contraint par E-3 (CT-2
     EX-15.6 fixe l'effet que l'enregistreur écrit ; l'événement de
     politique des vecteurs publiés a des effets vides).

`policy.rule` et `policy.ticket` selon `policy.decision` relèvent du schéma
(E-1) ; `approval.ticket = policy.ticket` relève de E-5 seule. Une même
défaillance peut mettre en échec E-1 et E-3, quand le schéma porte aussi la
règle (table ci-dessus, dans l'`allOf` de `execution`) : les deux sont alors
rapportées (vecteur `invalide-echange-sans-reponse`).

**`effects` — effets.** Tableau, vide si aucun effet (appel retenu, refusé,
lecture pure sans objet nommé). E-3 exige un tableau vide pour un appel
retenu ou refusé et pour une décision d'approbation, et l'effet unique de la
section 8 pour une rotation ; il ne contraint pas les effets d'un appel
exécuté, d'un échange avec le modèle ni d'un changement de politique
(révision 0.5, règle exacte de E-3 plus haut). Chaque élément :

| Sous-champ | Type | Contraintes | Exemple |
|---|---|---|---|
| `system` | chaîne 1–128 | Système du client touché. | `"SAP"` |
| `action` | énumération | `lecture`, `ecriture`, `suppression`, `envoi`, `execution`. | `"ecriture"` |
| `object` | chaîne 1–512 | Identifiant de la ressource dans ce système. | `"PAY-2026-55120"` |
| `amount` | chaîne décimale, nullable | Montant en unité majeure, point décimal, jusqu'à huit décimales. | `"7400.00"` |
| `currency` | chaîne `^[A-Z]{3}$`, nullable | Code ISO 4217. `amount` et `currency` sont tous deux `null` ou tous deux renseignés. | `"CHF"` |

Les effets sont déclarés par le mandataire à partir de la description de l'outil
et de ses arguments (CT-2, CT-3) ; ils ne prouvent pas que le système du client
a bien changé, ils prouvent ce que l'enregistreur a vu passer.

**`context` — provenance du contexte.** Tableau de références, vide si aucune.
Chaque élément porte `sha256`, `length`, `redacted` (section 5.4) et `kind` ∈
{`document`, `donnees`, `memoire`, `autre`}, plus `media_type` optionnel. Pas de
valeur en ligne : un document du contexte est toujours une pièce.

### 5.4 Références de charge utile et rédaction

Tout champ volumineux ou rédigé est remplacé par une référence :

```json
{ "sha256": "0x…", "length": 96, "redacted": true }
```

| Clé | Type | Règle |
|---|---|---|
| `sha256` | hex 32 octets | SHA-256 des octets de la pièce **telle qu'elle est stockée** chez le client, après rédaction s'il y a lieu. |
| `length` | entier ≥ 0 | Nombre d'octets de la pièce stockée. |
| `redacted` | booléen | `true` si la pièce stockée diffère de ce qui a circulé (règle de rédaction `policy.redaction`). |
| `media_type` | chaîne, optionnelle | Type de média de la pièce, en minuscules (`application/json`, `application/pdf`). |
| `value` | valeur JSON, optionnelle | Pièce en ligne. Interdite si `redacted` vaut `true`. Quand `value` est présente, la pièce **est** `JCS(value)` en UTF-8 : `sha256 = SHA-256(JCS(value))` et `length` = longueur en octets de `JCS(value)` (E-6). `value` respecte JCS v0 (aucun nombre non entier). |

Règles :

- La rédaction se fait avant hachage. Le journal ne contient donc jamais la
  donnée sensible, ni en clair ni par un hachage de sa forme en clair. Une
  référence rédigée ne peut pas être recoupée avec l'original.
  `code.prompt_version` suit la même règle : c'est le SHA-256 du prompt système
  tel qu'il est stocké, après rédaction s'il y a lieu (section 5.3).
- `media_type` et `value` sont absentes quand elles ne s'appliquent pas
  (section 3) : une référence qui porte `"media_type": null` est invalide
  (E-1), et sa forme canonique différerait de celle de la référence sans
  `media_type`.
- La pièce stockée est conservée à côté du journal, chez le client, sous son
  `sha256` ; le dossier (section 11) ne l'emporte pas, sauf décision du client.
  Un vérificateur qui reçoit la pièce la hache et compare (E-6).
- Comment une requête ou une réponse est sérialisée en octets avant hachage
  (par exemple la ligne JSON-RPC telle que reçue) est fixé par CT-2 ; CT-1
  n'impose que ceci : la pièce stockée est exactement ce qui a été haché.

### 5.5 Exemple complet

L'appel relayé après approbation de l'exemple de référence (seq 4 ; les quatre
autres événements sont en annexe A). Il valide contre
`schemas/evenement-v0.schema.json` ; ses `hash` et `sig` sont recalculés en
section 6.4.

<!-- schema: evenement -->
```json
{
  "version": 0,
  "seq": 4,
  "ts": "2026-11-03T13:52:41.090Z",
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "recorder_key_id": "rec-test-01",
  "prev_hash": "0xadeb42cb3a4557effbf1bf2dd0a973a1e74563cd39fbb747202d6a4a0f5ad832",
  "delegation": {
    "launched_by": "u.martin@assureur-demo.example",
    "on_behalf_of": "service-sinistres",
    "scope": "sinistres:lecture,paiement",
    "run_id": "run-2026-11-03-0142"
  },
  "code": {
    "model": "fournisseur/modele@2026-09",
    "prompt_version": "0xb71552443a0b6e9793dd337ab10d057b354013fba35c2c82fdbdfb6df99d6b58",
    "policy_version": "2026-11-01",
    "recorder": "0.1.0"
  },
  "intent": "Régler le sinistre 2026-77812 après validation des pièces",
  "policy": {
    "rule": "paiement > 5000 CHF",
    "decision": "a_approuver",
    "ticket": "apr-1192",
    "redaction": "pii-v1"
  },
  "approval": {
    "decision": "approuve",
    "ticket": "apr-1192",
    "request_hash": "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0",
    "threshold": {
      "required": 2,
      "size": 3
    },
    "approvers": [
      "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
      "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
    ],
    "signatures": [
      "0x9b56cadb515c1fc18cc37f5b85bc78be8c916daef1ef9017fb3067f19dbcc8585ae2b338117e554f3ec7faa77bc615c82a17a695a4f76295383d9c931d2648a01b",
      "0xed53b07b60869c24a79d2f3db4729bdbc7ff581b1540e19e188f15ffed99d73f1f69b4e247299dcaecf9d69ad3487c313cd48fc1a7d7874f0a55a27330c074151b"
    ],
    "at": "2026-11-03T13:52:40.511Z",
    "reason": "Pièces validées"
  },
  "execution": {
    "tool": "sap.payments.create",
    "arguments": {
      "sha256": "0x0fb2fc1e0625e460687315e9861347a2f0ac8680068c84582080b3f46c8faaf9",
      "length": 96,
      "redacted": true
    },
    "status": "executee",
    "result": {
      "sha256": "0x8bbf8ae044c8bb12e88bf5065c9bf73bf5e2ea3222208355a24893722ab19624",
      "length": 85,
      "redacted": false
    },
    "duration_ms": 412,
    "is_error": false
  },
  "effects": [
    {
      "system": "SAP",
      "action": "ecriture",
      "object": "PAY-2026-55120",
      "amount": "7400.00",
      "currency": "CHF"
    }
  ],
  "context": [
    {
      "sha256": "0x2aca5294d591501378fe8629f9713fdf75af93a641fb1ab58c8e231edec823a4",
      "length": 48,
      "redacted": false,
      "kind": "document"
    },
    {
      "sha256": "0x7a184a4b8008ea03571b17038db8e653df769bba34b014c3df866a265af9de21",
      "length": 44,
      "redacted": false,
      "kind": "document"
    }
  ],
  "hash": "0x471dab56146ae2e4c678120af7faf5eed7b1f8e5db3657226de97614bde4dc00",
  "sig": "0xcd09159db6ca010502826e1130f1415f3c07e06aa9b663bb47a8ad0bff58d5ebaae96ef204dffc490dc1684386e9d7270256b41f3f2bf4f0b75ec369276cbf00"
}
```

Les pièces référencées, pour que l'exemple soit reproductible (octets UTF-8 du
texte, sans saut de ligne final) :

| Pièce | Octets | `length` | `sha256` |
|---|---|---|---|
| arguments (rédigés, `pii-v1`) | `{"claim_id":"2026-77812","amount":"7400.00","currency":"CHF","beneficiary_iban":"[REDIGE:iban]"}` | 96 | `0x0fb2fc1e0625e460687315e9861347a2f0ac8680068c84582080b3f46c8faaf9` |
| résultat | `{"content":[{"type":"text","text":"Paiement PAY-2026-55120 créé"}],"isError":false}` | 85 | `0x8bbf8ae044c8bb12e88bf5065c9bf73bf5e2ea3222208355a24893722ab19624` |
| pièce 1 | `piece 1 (contenu fictif) : constat du 2026-10-28` | 48 | `0x2aca5294d591501378fe8629f9713fdf75af93a641fb1ab58c8e231edec823a4` |
| pièce 2 | `piece 2 (contenu fictif) : facture du garage` | 44 | `0x7a184a4b8008ea03571b17038db8e653df769bba34b014c3df866a265af9de21` |
| `code.prompt_version` | `prompt systeme fictif v3` | 24 | `0xb71552443a0b6e9793dd337ab10d057b354013fba35c2c82fdbdfb6df99d6b58` |

Les octets de la pièce « arguments » sont ici dans l'ordre des clés du
réseau. CT-1 n'impose que l'égalité entre la pièce stockée et la pièce hachée ;
l'enregistreur de CT-2 sérialise les pièces JSON en forme canonique intégrale
après rédaction (CT-2 §8), si bien que le même appel y produit une autre
empreinte, de même longueur (CT-2, annexe A). Les vecteurs de CT-1 ne changent
pas.

## 6. Hachage et signature

### 6.1 Hachage d'un événement

Soit `E` l'événement et `E'` l'objet `E` privé de ses clés `hash` et `sig`
(quinze clés). Soit `C = JCS(E')`, encodé en UTF-8.

```text
hash = SHA-256( P_H || C )
P_H  = octets UTF-8 de "noortrace/evenement/v0\n"
     = 6e6f6f7274726163652f6576656e656d656e742f76300a   (23 octets, le dernier est 0x0a)
```

Le préfixe de domaine sépare les hachages d'événements de tout autre usage de
SHA-256 dans le système (manifeste, feuilles de Merkle, pièces). Le vérificateur
recalcule `hash` depuis `E'` et compare à `E.hash` (E-7). Il n'utilise jamais
`E.hash` comme entrée d'un autre calcul sans l'avoir recalculé.

### 6.2 Signature d'un événement

```text
sig = Ed25519.Sign( sk(recorder_key_id), P_S || C )
P_S = octets UTF-8 de "noortrace/signature-evenement/v0\n"
    = 6e6f6f7274726163652f7369676e61747572652d6576656e656d656e742f76300a   (33 octets)
```

Ed25519 « pur » de la RFC 8032 §5.1 : pas de pré-hachage (pas Ed25519ph), pas de
contexte (pas Ed25519ctx). Le message signé est le préfixe suivi des octets
canoniques, pas le hachage : la signature ne dépend pas du champ `hash`, et le
vérificateur la contrôle depuis `E'` (E-8). Signature de 64 octets `R || S` ;
le vérificateur DOIT refuser une signature dont `S` n'est pas réduit modulo
l'ordre du groupe (contrôle de la RFC 8032 §5.1.7) et une clé publique de
petit ordre. Clé publique de 32 octets (RFC 8032 §5.1.5), trouvée dans
`cles.json` par `recorder_key_id` (section 11).

Équation de vérification : la forme **sans cofacteur** de la RFC 8032 §5.1.7,
`[S]B = R + [k]A`, et non `[8][S]B = [8]R + [8][k]A`. `R` et `A` DOIVENT être
des encodages canoniques (coordonnée `y < p`, RFC 8032 §5.1.3 : un `y ≥ p` est
refusé, pas réduit) ; `A` NE DOIT PAS être l'un des huit points de petit ordre
(`8·A = 0`, encodages en annexe B). Une clé d'ordre mixte (`A' + T`, `T` de
petit ordre) n'est pas exclue par ces règles et les deux équations divergent
sur elle : c'est pourquoi l'équation est fixée, et pourquoi une bibliothèque qui
vérifie avec le cofacteur n'est pas conforme. Les deux implémentations du dépôt
vérifient sans cofacteur.

### 6.3 Signature d'une décision d'approbation (EIP-191)

Les approbateurs signent avec leur clé secp256k1, comme pour les contrats du
registre, par `personal_sign` (EIP-191, version `0x45`). Le condensé interne
reste en SHA-256 ; keccak256 n'intervient que là où EIP-191 l'impose, dans le
préfixe.

```text
A   = { "decision": …, "journal_id": …, "org_id": …, "request_hash": …, "ticket": … }
D_A = SHA-256( P_A || JCS(A) )          32 octets
P_A = octets UTF-8 de "noortrace/approbation/v0\n"
    = 6e6f6f7274726163652f617070726f626174696f6e2f76300a   (25 octets)
M   = keccak256( "\x19Ethereum Signed Message:\n32" || D_A )
sig = ECDSA-secp256k1.Sign( sk(approbateur), M ) = r (32) || s (32) || v (1), v ∈ {0x1b, 0x1c}
```

C'est exactement `signer.signMessage(getBytes(D_A))` d'ethers et la convention
de `ThresholdSignatures.prefixed`. Le vérificateur recouvre l'adresse depuis
`(M, r, s, v)` et la compare à `approvers[i]` (E-9) ; il refuse une signature
non canonique (`s` dans la moitié haute de l'ordre, `v` hors de {27, 28}),
comme le contrat. Il n'y a pas de domaine de chaîne ni d'adresse de contrat
dans `A` : la décision est hors chaîne, liée à l'organisation, au journal, au
ticket et à l'événement de demande. Complément du 2026-12-27 (audit du 2026-12-01, constat W-4), forme lisible : les 32 octets de `D_A` ne disent rien à l'approbateur, dont le portefeuille n'affiche qu'une suite hexadécimale (CT-3 §9.3). Une seconde forme signée vaut donc, à égalité : le texte `T_A`, six lignes ASCII jointes par U+000A sans saut de ligne final, dans cet ordre, `noortrace/approbation/v1`, `Decision: <decision>`, `Ticket: <ticket>`, `Organisation: <org_id>`, `Journal: <journal_id>`, `Demande: <request_hash>`, signé par `personal_sign` : `M_T = keccak256( "\x19Ethereum Signed Message:\n" || longueur décimale de T_A en octets || T_A )`, soit `signer.signMessage(T_A)` d'ethers ; le portefeuille affiche ce texte tel quel. `T_A` porte les cinq champs de `A` et rien d'autre : il lie la même décision que `D_A`. Il n'existe que si `decision` est fait de 1 à 16 lettres de `a` à `z`, si `ticket` est fait de 1 à 128 caractères ASCII imprimables (U+0020 à U+007E) sans espace en tête ni en queue, et si `org_id`, `journal_id` et `request_hash` sont 32 octets en hexadécimal minuscule préfixé ; sinon seule la forme `D_A` existe. Une signature vaut pour `approvers[i]` si, canonique, elle recouvre cette adresse depuis `M` ou depuis `M_T` ; les deux formes peuvent se côtoyer dans une même décision. Vecteur : `test/fixtures/approbation-texte/vecteur.json` (décision seq 7 du journal valide).

### 6.4 Exemple numérique (événement seq 4)

Forme canonique `C` de l'événement de la section 5.5 (2188 octets UTF-8, une
seule ligne ; les accents sont en clair) :

```text
{"approval":{"approvers":["0x70997970c51812dc3a010c7d01b50e0d17dc79c8","0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"],"at":"2026-11-03T13:52:40.511Z","decision":"approuve","reason":"Pièces validées","request_hash":"0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0","signatures":["0x9b56cadb515c1fc18cc37f5b85bc78be8c916daef1ef9017fb3067f19dbcc8585ae2b338117e554f3ec7faa77bc615c82a17a695a4f76295383d9c931d2648a01b","0xed53b07b60869c24a79d2f3db4729bdbc7ff581b1540e19e188f15ffed99d73f1f69b4e247299dcaecf9d69ad3487c313cd48fc1a7d7874f0a55a27330c074151b"],"threshold":{"required":2,"size":3},"ticket":"apr-1192"},"code":{"model":"fournisseur/modele@2026-09","policy_version":"2026-11-01","prompt_version":"0xb71552443a0b6e9793dd337ab10d057b354013fba35c2c82fdbdfb6df99d6b58","recorder":"0.1.0"},"context":[{"kind":"document","length":48,"redacted":false,"sha256":"0x2aca5294d591501378fe8629f9713fdf75af93a641fb1ab58c8e231edec823a4"},{"kind":"document","length":44,"redacted":false,"sha256":"0x7a184a4b8008ea03571b17038db8e653df769bba34b014c3df866a265af9de21"}],"delegation":{"launched_by":"u.martin@assureur-demo.example","on_behalf_of":"service-sinistres","run_id":"run-2026-11-03-0142","scope":"sinistres:lecture,paiement"},"effects":[{"action":"ecriture","amount":"7400.00","currency":"CHF","object":"PAY-2026-55120","system":"SAP"}],"execution":{"arguments":{"length":96,"redacted":true,"sha256":"0x0fb2fc1e0625e460687315e9861347a2f0ac8680068c84582080b3f46c8faaf9"},"duration_ms":412,"is_error":false,"result":{"length":85,"redacted":false,"sha256":"0x8bbf8ae044c8bb12e88bf5065c9bf73bf5e2ea3222208355a24893722ab19624"},"status":"executee","tool":"sap.payments.create"},"intent":"Régler le sinistre 2026-77812 après validation des pièces","journal_id":"0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b","org_id":"0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab","policy":{"decision":"a_approuver","redaction":"pii-v1","rule":"paiement > 5000 CHF","ticket":"apr-1192"},"prev_hash":"0xadeb42cb3a4557effbf1bf2dd0a973a1e74563cd39fbb747202d6a4a0f5ad832","recorder_key_id":"rec-test-01","seq":4,"ts":"2026-11-03T13:52:41.090Z","version":0}
```

| Calcul | Valeur |
|---|---|
| `SHA-256(P_H ‖ C)` = `hash` | `0x471dab56146ae2e4c678120af7faf5eed7b1f8e5db3657226de97614bde4dc00` |
| `Ed25519(sk(rec-test-01), P_S ‖ C)` = `sig` | `0xcd09159db6ca010502826e1130f1415f3c07e06aa9b663bb47a8ad0bff58d5ebaae96ef204dffc490dc1684386e9d7270256b41f3f2bf4f0b75ec369276cbf00` |
| Clé publique `rec-test-01` | `0xe2116fdce7f27ff208971b6c821f9691a4a9a29bc407224eaf0c4b60c1174045` |

Décision d'approbation (événement seq 3, annexe A), objet signé et signatures :

```text
JCS(A) = {"decision":"approuve","journal_id":"0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b","org_id":"0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab","request_hash":"0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0","ticket":"apr-1192"}
D_A    = 0x59b49949b9e97d7e3fd9d46a3992476dd2cc27c48e25ef77b467816d144f37a7
```

| Approbateur | Adresse | Signature `r ‖ s ‖ v` |
|---|---|---|
| Compte Hardhat 1 | `0x70997970c51812dc3a010c7d01b50e0d17dc79c8` | `0x9b56cadb515c1fc18cc37f5b85bc78be8c916daef1ef9017fb3067f19dbcc858` ‖ `5ae2b338117e554f3ec7faa77bc615c82a17a695a4f76295383d9c931d2648a0` ‖ `1b` |
| Compte Hardhat 2 | `0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc` | `0xed53b07b60869c24a79d2f3db4729bdbc7ff581b1540e19e188f15ffed99d73f` ‖ `1f69b4e247299dcaecf9d69ad3487c313cd48fc1a7d7874f0a55a27330c07415` ‖ `1b` |

## 7. Chaînage

### 7.1 Règles

1. Le premier événement d'un journal porte `seq = 1` et `prev_hash =
   0x0000000000000000000000000000000000000000000000000000000000000000`.
2. Tout événement `seq = n > 1` porte `prev_hash = hash(événement n − 1)`.
3. `seq` croît de 1 en 1 : pas de trou, pas de doublon, pas de retour en arrière.
4. `ts` ne décroît jamais le long de la chaîne.
5. `org_id` et `journal_id` sont constants le long de la chaîne.
6. `recorder_key_id` est constant, sauf immédiatement après un événement de
   rotation (section 8).
7. Le journal est en ajout seul : un événement écrit n'est ni modifié ni
   supprimé. Une correction est un nouvel événement.

### 7.2 Ce que la chaîne détecte

Soit un vérificateur qui tient deux événements consécutifs `a` et `b` (`b.seq =
a.seq + 1`) et recalcule leurs hachages et signatures.

| Altération | Symptôme | Contrôle |
|---|---|---|
| Modification d'un champ de `a` | `hash(a)` recalculé ≠ `a.hash`, ou `sig(a)` invalide si `a.hash` a été réécrit ; et `b.prev_hash ≠ hash(a)` | E-7, E-8, C-2 |
| Suppression de `a` (le vérificateur tient `a−1` et `b`) | `b.seq ≠ (a−1).seq + 1` ; `b.prev_hash ≠ hash(a−1)` | C-1, C-2 |
| Insertion d'un événement `x` entre `a` et `b` | `x.seq` en double ou `b.seq` décalé ; `b.prev_hash ≠ hash(x)` ; `x.sig` invalide si l'attaquant n'a pas la clé | C-1, C-2, E-8 |
| Réordonnancement (`b` avant `a`) | `b.prev_hash ≠ hash(a)` et `a.prev_hash ≠ hash(b)` ; `seq` non croissant | C-1, C-2 |
| Troncature de la fin du journal, ou d'une période | Non détectable par la chaîne seule : détectée par le manifeste de période (`last_seq`, racine) et ses ancres (sections 9 et 10), et par tout dossier qui porte le voisin omis (P-3 : un voisin de `seq = last_seq + 1` horodaté avant `period_end` prouve que le manifeste a tronqué sa période) | P-3, P-4 |
| Réécriture complète par qui détient la clé | Non détectable par la chaîne ni par la signature : détectée par les ancres externes de la période (CT-5) et par le registre (CT-4), qui bornent la fenêtre de réécriture à une heure | hors CT-1 |

La colonne « Contrôle » liste **tous** les symptômes observables, et un
vérificateur de chaîne les rapporte tous, pas seulement le premier : il
contrôle chaque événement pour lui-même (E-1 à E-11), puis la suite des
`seq` sur tout le fichier (C-1 : doublons, trous, retours en arrière), puis
chaque couple d'événements consécutifs **dans l'ordre du fichier** (C-1 :
`ts`, `org_id`, `journal_id` ; C-2 : `prev_hash` contre le hachage recalculé
du précédent ; C-3 : clé), selon la règle exacte ci-dessous (révision 0.5,
qui retire `seq` de la lecture couple par couple). Une suppression se voit
donc à la fois par le trou de `seq` (C-1) et par le `prev_hash` qui ne
correspond plus (C-2) ; une
modification, par E-7 et E-8 sur l'événement et C-2 sur le suivant. Pour
l'insertion, E-8 n'apparaît que si l'attaquant n'a pas la clé de
l'enregistreur ; les vecteurs publient les deux cas (`journal-insere`, événement
forgé signé avec la clé : C-1, C-2 ; `journal-insere-sans-cle` : C-1, C-2, E-8).

**Vérification d'un journal : règle exacte (révision 0.5).** Le vérificateur
de chaîne reçoit les événements dans l'ordre du fichier et le `cles.json` du
journal, de la forme de la section 11.2. Chaque symptôme qu'il rapporte porte
un type, un contrôle et le `seq` de l'événement qu'il désigne (`null` quand
aucun) ; les contrôles en échec sont ceux qu'au moins un symptôme nomme. Il
procède en trois temps, et rapporte les symptômes dans cet ordre :

1. **Chaque événement pour lui-même**, dans l'ordre du fichier : E-1 à E-11
   (section 11.4), puis l'origine : `prev_hash` nul si et seulement si
   `seq = 1` (C-2, type `origine`), évaluée seulement pour un événement dont
   `seq` est un entier (révision 0.5, règle de la section 11.4 : un `seq` qui
   n'est pas un entier ne donne aucun symptôme `origine`, le défaut étant
   porté par E-1). `cles.json` est lu d'abord, sans
   référence à un événement (schéma, dates existantes, `key_id` et
   `public_key` uniques, `valid_to ≥ valid_from`) : s'il ne passe pas, un
   symptôme E-8 de type `cles` et de `seq` nul est rapporté en tête, et E-8
   n'est rapporté pour aucun événement. S'il passe, son `org_id` et son
   `journal_id` sont comparés à ceux de **chaque** événement : un écart est
   un symptôme E-8 de cet événement, si bien qu'un premier événement altéré
   ne masque pas les E-8 des autres.
2. **La suite des `seq` sur tout le fichier** (C-1), parmi les événements
   dont `seq` est un entier : un symptôme `insertion` pour chaque `seq`
   présent plus d'une fois, dans l'ordre de première apparition ; puis un
   symptôme `suppression` pour chaque trou entre deux valeurs consécutives
   de l'ensemble trié des `seq` distincts, désignant le `seq` qui suit le
   trou, dans l'ordre croissant ; puis un symptôme `reordonnancement` pour
   chaque événement dont le `seq` est inférieur à celui de l'événement qui le
   précède dans le fichier, dans l'ordre du fichier. Révision 0.5 :
   « l'événement qui le précède » se lit parmi les seuls événements dont
   `seq` est un entier : c'est le dernier événement à `seq` entier qui le
   précède dans le fichier ; un événement dont `seq` n'est pas un entier
   (relevé par E-1) n'entre pas dans ce temps et n'interrompt pas la
   comparaison. Les trous se lisent sur
   l'ensemble des `seq`, non couple par couple : un réordonnancement (seq 6
   avant seq 5) n'est pas aussi rapporté comme deux trous, puisqu'aucun `seq`
   ne manque (vecteur `journal-reordonne`).
3. **Chaque couple d'événements consécutifs** dans l'ordre du fichier, le
   précédent `a` et le suivant `b` : `b.prev_hash` égal au hash recalculé de
   `a` (C-2, type `rupture`) ; `ts` de `b` non antérieur à celui de `a`
   (C-1, type `horodatage`) ; `org_id` et `journal_id` égaux (C-1, type
   `journal`) ; `recorder_key_id` de `b` égal au `new_key_id` de `a` si `a`
   est une rotation, sinon à son `recorder_key_id` (C-3, type `cle`).
   Révision 0.5 : la règle des termes incalculables de la section 11.4
   s'applique à chaque couple ; un terme qui ne se calcule pas ne tient pas la
   relation, qui est rapportée. Hash de `a` incalculable (`a` sans forme
   canonique, ou qui n'est pas un objet) : symptôme `rupture` (C-2) ; `ts` de
   `a` ou de `b` qui n'est pas une date existante : symptôme `horodatage`
   (C-1), en plus de E-1 pour l'événement fautif ; `org_id`, `journal_id` ou
   `recorder_key_id` absent ou mal typé : symptôme `journal` (C-1) ou `cle`
   (C-3).

Types des symptômes de E-1 à E-11 : `schema`, `format` (E-2), `sorte`,
`redaction`, `approbation` (E-5), `reference` (E-6), `modification` (E-7),
`signature` (E-8, écart d'`org_id` ou de `journal_id` compris),
`approbateur` (E-9), `rotation`, `validite_cle` (E-11). Les vecteurs
`journal-*` publient les types, contrôles et `seq` de leurs symptômes et le
texte de leurs messages ; ce texte n'est pas normatif.

Le dossier de preuve n'emporte que les voisins immédiats (section 11) : le
vérificateur contrôle donc C-1 et C-2 sur trois événements, et s'en remet au
chemin de Merkle et au manifeste pour le reste de la période.

Révision 0.3 : la dernière ligne de la table reste vraie pour la chaîne seule.
L'heure qu'elle cite est la fenêtre des ancres horaires de la clôture. Quand
l'enregistreur produit des points de contrôle (section 10.5) et que CT-5 les
ancre à l'extérieur, la réécriture par qui détient la clé n'est plus possible
sans détection au-delà du dernier point ancré : la fenêtre est bornée par la
cadence des points et le délai d'obtention de l'ancre, non plus par l'heure
(section 10.9).

## 8. Rotation de clé

Une rotation est un événement du journal, `execution.tool =
"noortrace.journal.rotation-cle"`, signé par l'**ancienne** clé
(`recorder_key_id` = ancienne) et contresigné par la **nouvelle** à l'intérieur
du corps, donc sous le hachage et la signature de l'ancienne.

`execution.arguments` est une référence en ligne dont `value` est :

```json
{
  "journal_id": "0x…",
  "new_key_id": "rec-test-02",
  "new_public_key": "0x…",
  "old_key_id": "rec-test-01",
  "org_id": "0x…",
  "valid_from": "2026-11-03T13:59:59.999Z",
  "counter_sig": "0x…"
}
```

```text
R           = value sans counter_sig (six clés)
counter_sig = Ed25519.Sign( sk(new_key_id), P_R || JCS(R) )
P_R         = octets UTF-8 de "noortrace/signature-rotation/v0\n"
            = 6e6f6f7274726163652f7369676e61747572652d726f746174696f6e2f76300a   (32 octets)
```

Règles :

1. `old_key_id` = `recorder_key_id` de l'événement de rotation ; `valid_from` =
   `ts` de l'événement ; `org_id` et `journal_id` = ceux de l'événement (E-10).
2. Tout événement de `seq` strictement supérieur à celui de la rotation porte
   `recorder_key_id = new_key_id`, jusqu'à la rotation suivante (C-3).
3. Dans `cles.json` (section 11), la nouvelle clé a `valid_from = ts` de la
   rotation et l'ancienne a `valid_to = ts` (bornes incluses : à l'instant exact
   de la rotation, les deux valent). Cette règle est normative quelle que soit
   la `source` nommée dans `cles.json` : la validité d'une clé issue d'une
   rotation du journal est celle que le journal annonce, et non la date
   d'inscription au registre (`registeredAt` de `RecorderRegistry`, qui relève
   du contrôle 8). Quand le dossier prouve l'événement de rotation, le
   vérificateur la contrôle (E-10) ; dans tous les cas, il contrôle que le `ts`
   de chaque événement est dans l'intervalle annoncé de la clé qui le signe
   (E-11). `new_key_id` DOIT différer de `old_key_id` (E-10) : les identifiants
   sont uniques dans `cles.json`, et une rotation vers le même identifiant
   rendrait C-3 et E-11 indécidables.
4. `effects` porte `{ "system": "noortrace", "action": "ecriture", "object":
   "cle:<new_key_id>", "amount": null, "currency": null }`.
5. L'inscription de la nouvelle clé dans `RecorderRegistry` (signatures des
   approbateurs au seuil, `registerDigest`) et la révocation de l'ancienne
   relèvent de CT-4 (§8.4) ; la cohérence entre l'événement de rotation et le
   registre relève du contrôle 8 (CT-6 §11).

Exemple (seq 5 de l'annexe A) : `JCS(R)` et sa contresignature.

```text
JCS(R)      = {"journal_id":"0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b","new_key_id":"rec-test-02","new_public_key":"0xfd08757fa4798c3c8757bbf5a0db49580cbcb80075ddb30f13f881b0f47aacb3","old_key_id":"rec-test-01","org_id":"0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab","valid_from":"2026-11-03T13:59:59.999Z"}
counter_sig = 0xe107f72204e19597866fb4967e8c30285027f5f87af7fe865a7360c640a8926d1c9c0699e25bb1fe6c6e0fdf161fbbbe5e0edeb8e2fb153234e863ae4598ae04
```

Un changement de politique suit le même schéma avec `noortrace.journal.politique`
et `value = { "policy_version": "…", "policy_sha256": "0x…" }` (SHA-256 des
octets de l'ensemble de politique, défini par CT-2 EX-8.11), sans
contresignature.

## 9. Arbre de Merkle, période vide, preuve d'inclusion

### 9.1 Construction (RFC 6962 §2.1)

Entrées : les `hash` des événements de la période, dans l'ordre des `seq`,
`D[0..n-1]` (`D[i]` = hachage de l'événement `first_seq + i`, 32 octets).

```text
feuille  L(i)        = SHA-256( 0x00 || D[i] )                               33 octets hachés
nœud     N(g, d)     = SHA-256( 0x01 || g || d )                             65 octets hachés
MTH(D[0..0])         = L(0)                                                  n = 1
MTH(D[0..n-1])       = N( MTH(D[0..k-1]), MTH(D[k..n-1]) )                   n > 1, k = plus grande puissance de 2 strictement inférieure à n
```

Le préfixe `0x00` des feuilles et `0x01` des nœuds rend impossible de faire
passer un nœud pour une feuille (attaque de second pré-image). `D[i]` est le
hachage de l'événement, pas sa forme canonique : la feuille se recalcule depuis
le seul `hash`, mais le vérificateur d'un dossier recalcule d'abord `hash`
depuis l'événement (E-7) avant d'en faire une feuille (M-1).

### 9.2 Période vide

Une période sans événement a pour racine **32 octets nuls** :
`0x0000000000000000000000000000000000000000000000000000000000000000`.

C'est une convention NOORTRACE, imposée par `PeriodRegistry.submitPeriod` qui
exige `root == bytes32(0)` quand `lastSeq + 1 == firstSeq`, et non le hachage de
l'arbre vide de la RFC 6962 (`MTH({}) = SHA-256("") =
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`). Un
implémenteur qui reprend une bibliothèque RFC 6962 DOIT traiter `n = 0` à part.
Inversement, une période non vide ne peut pas avoir une racine nulle (P-4) : la
probabilité qu'un SHA-256 soit nul est négligeable, et le contrat la refuse.

### 9.3 Preuve d'inclusion

Pour la feuille d'indice `m` (0 ≤ m < n) dans l'arbre de taille `n`, le chemin
d'audit `PATH(m, D[0..n-1])` de la RFC 6962 §2.1.1 :

```text
PATH(0, {d0})          = {}
PATH(m, D[0..n-1])     = PATH(m, D[0..k-1])     || { MTH(D[k..n-1]) }     si m < k
                       = PATH(m − k, D[k..n-1]) || { MTH(D[0..k-1]) }     si m ≥ k
```

Le fichier `chemin.json` porte `tree_size = n`, `leaf_index = m = seq −
first_seq`, `leaf_hash = L(m)`, `path` (du bas vers le haut) et `root`.

Vérification (algorithme de la RFC 9162 §2.1.3.2, reproduit pour qu'il n'y ait
pas à la lire) :

```text
entrées : leaf_hash, m, n, path[0..p-1], root attendue
si m ≥ n : rejeter
fn ← m ; sn ← n − 1 ; r ← leaf_hash
pour chaque h de path, dans l'ordre :
    si sn = 0 : rejeter                      (chemin trop long)
    si fn est impair ou fn = sn :
        r ← SHA-256(0x01 || h || r)           (h est à gauche)
        tant que fn n'est pas impair et fn ≠ 0 : fn ← fn >> 1 ; sn ← sn >> 1
    sinon :
        r ← SHA-256(0x01 || r || h)           (h est à droite)
    fn ← fn >> 1 ; sn ← sn >> 1
accepter si et seulement si sn = 0 et r = root
```

Le vérificateur DOIT exécuter cet algorithme, et non recalculer la racine en
devinant la position des nœuds : il garantit que `path` a exactement la longueur
attendue pour `(m, n)` (M-2).

### 9.4 Exemple numérique complet

Période `[2026-11-03T13:00:00Z, 14:00:00Z)`, cinq événements (annexe A), `n = 5`,
`k = 4`.

| | Valeur |
|---|---|
| `D[0]` = hash seq 1 | `0x64994cc38adf2e7532b2f02fae0e78086b1970c5ffd36a37dc3c78143cfe8179` |
| `D[1]` = hash seq 2 | `0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0` |
| `D[2]` = hash seq 3 | `0xadeb42cb3a4557effbf1bf2dd0a973a1e74563cd39fbb747202d6a4a0f5ad832` |
| `D[3]` = hash seq 4 | `0x471dab56146ae2e4c678120af7faf5eed7b1f8e5db3657226de97614bde4dc00` |
| `D[4]` = hash seq 5 | `0x506e54e1ec35a6432114fc06947b23c753ce6d5cf4260354b7fdbed011b04f05` |
| `L(0)` = SHA-256(00 ‖ D[0]) | `0xd5e2098df5be8721f7343aab8ad414a5bea5b55bb0fb0e72eb8fb9bb6c3f5a8b` |
| `L(1)` | `0x3ef9fdf53c5fd27d37c20efdce9d0d8bfcfd459d491e5cb66dd3f384540d270c` |
| `L(2)` | `0x8380b74438d71a5fb81aa3b62f1c7e0b06cb0e9c73f5d5a42f44372e203fbf3e` |
| `L(3)` | `0x3617a8c28e38e476cc671a109baf783cd70e1f24eca0278280a215b28f1c55db` |
| `L(4)` | `0xa93b6b900d821b68a351fb3e8e986f8298a21254f1c348f108843f7ede2f1ec0` |
| `N01` = SHA-256(01 ‖ L(0) ‖ L(1)) | `0xa5b5b030de6510a06da18b109b73e7b85c4afe3e6d0fb89b4bd9b53b3d42f79e` |
| `N23` = SHA-256(01 ‖ L(2) ‖ L(3)) | `0x2fb61705d23c09d71bebc1a297940ce119c3bda5b3357d39d76043cb554cfea8` |
| `N0123` = SHA-256(01 ‖ N01 ‖ N23) | `0x22264c23c7f8fea323dd1998376576e0fa4d14c67dc577dc7a01e5ae9c2e4cf6` |
| racine = SHA-256(01 ‖ N0123 ‖ L(4)) | `0x6782bad9bd4717caf61b261a0a7f86fa9263f4b5b76c1d80d4c3bfbe0512ed06` |

```text
                racine
               /      \
          N0123        L(4)
         /     \
      N01       N23
     /   \     /   \
   L(0) L(1) L(2) L(3)
```

Preuve d'inclusion de l'événement seq 4 (`m = 3`, `n = 5`) : `path = [L(2), N01,
L(4)]`.

<!-- schema: chemin -->
```json
{
  "version": 0,
  "tree_size": 5,
  "leaf_index": 3,
  "leaf_hash": "0x3617a8c28e38e476cc671a109baf783cd70e1f24eca0278280a215b28f1c55db",
  "path": [
    "0x8380b74438d71a5fb81aa3b62f1c7e0b06cb0e9c73f5d5a42f44372e203fbf3e",
    "0xa5b5b030de6510a06da18b109b73e7b85c4afe3e6d0fb89b4bd9b53b3d42f79e",
    "0xa93b6b900d821b68a351fb3e8e986f8298a21254f1c348f108843f7ede2f1ec0"
  ],
  "root": "0x6782bad9bd4717caf61b261a0a7f86fa9263f4b5b76c1d80d4c3bfbe0512ed06"
}
```

Déroulé de la vérification : `fn = 3, sn = 4, r = L(3)`.

| Étape | `h` | Condition | Calcul | `fn, sn` après |
|---|---|---|---|---|
| 1 | `L(2)` | `fn = 3` impair | `r = SHA-256(01 ‖ L(2) ‖ L(3)) = N23` | `1, 2` |
| 2 | `N01` | `fn = 1` impair | `r = SHA-256(01 ‖ N01 ‖ N23) = N0123` | `0, 1` |
| 3 | `L(4)` | `fn = 0` pair, `fn ≠ sn` | `r = SHA-256(01 ‖ N0123 ‖ L(4)) = racine` | `0, 0` |

`sn = 0` et `r = root` : la preuve est acceptée.

## 10. Manifeste de période

### 10.1 Contenu

<!-- schema: manifeste -->
```json
{
  "version": 0,
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "period_start": 1793710800,
  "period_end": 1793714400,
  "first_seq": 1,
  "last_seq": 5,
  "count": 5,
  "root": "0x6782bad9bd4717caf61b261a0a7f86fa9263f4b5b76c1d80d4c3bfbe0512ed06",
  "prev_period_hash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "recorder_key_id": "rec-test-02",
  "nonce": "0xcfcd0a8277074d0839e4469fdced701c0fdf2855f1001e17d3fada335da05547",
  "generated_at": "2026-11-03T14:00:00.250Z"
}
```

| Clé | Type | Contraintes |
|---|---|---|
| `version` | entier | Constante `0`. Ce `0` est aussi la valeur `version` de `PeriodMeta`. |
| `org_id`, `journal_id` | hex 32 octets | Ceux des événements. |
| `period_start` | secondes UNIX | Heure UTC pleine : multiple de 3600. Inclus. |
| `period_end` | secondes UNIX | `period_start + 3600`. Exclu. |
| `first_seq` | entier ≥ 1 | `1` pour la première période du journal ; sinon `last_seq` de la période précédente + 1. |
| `last_seq` | entier ≥ 0 | Dernier `seq` de la période ; `first_seq − 1` si la période est vide. |
| `count` | entier ≥ 0 | `last_seq − first_seq + 1`. |
| `root` | hex 32 octets | Section 9 ; 32 octets nuls si et seulement si `count = 0`. |
| `prev_period_hash` | hex 32 octets | `periodHash` de la période précédente du journal ; 32 octets nuls pour la première. |
| `recorder_key_id` | identifiant de clé | Clé qui signe le manifeste : la clé **en vigueur à la clôture**, c'est-à-dire la dernière clé annoncée dont `valid_from ≤ generated_at` ; autrement dit la clé du dernier événement du journal avant la clôture, ou `new_key_id` si cet événement est une rotation. Une rotation en dernier événement de la période fait donc signer le manifeste par la nouvelle clé. |
| `nonce` | hex 32 octets | Aléa frais par manifeste. Deux clôtures d'une même heure n'ont jamais la même empreinte ; un `periodHash` ne se répète donc jamais, ce que `PeriodRegistry` exige (unicité par organisation). |
| `generated_at` | horodatage | Instant de production du manifeste, ≥ `period_end` en temps nominal. |

Les événements de la période sont ceux dont `period_start ≤ ts < period_end`,
et ils sont contigus en `seq` puisque `ts` ne décroît pas (section 7). La
rotation de clé de l'exemple (seq 5, `rec-test-01` → `rec-test-02`) est le
dernier événement de la période : l'événement de rotation lui-même est signé
par l'ancienne clé, mais le manifeste, produit après lui, l'est par la
nouvelle, comme celui de la période vide qui suit.

### 10.2 Hachage et signature

```text
C_M        = JCS(manifeste), UTF-8
periodHash = SHA-256( P_M || C_M )
P_M        = octets UTF-8 de "noortrace/manifeste/v0\n"
           = 6e6f6f7274726163652f6d616e6966657374652f76300a   (23 octets)
sig_M      = Ed25519.Sign( sk(recorder_key_id), P_SM || C_M )
P_SM       = octets UTF-8 de "noortrace/signature-manifeste/v0\n"
           = 6e6f6f7274726163652f7369676e61747572652d6d616e6966657374652f76300a   (33 octets)
```

La signature est portée **à côté** du manifeste, dans `manifeste.sig`, jamais
dedans : `periodHash` ne dépend pas de la signature, et le contrat ne voit que
`periodHash`.

<!-- schema: manifeste_sig -->
```json
{
  "version": 0,
  "period_hash": "0xa864281e05663ee5b6feaf22b65d0375d0ad41e10018e1e89d39acecddd4c9f1",
  "recorder_key_id": "rec-test-02",
  "sig": "0xaddb3e23b4616a69b345932cb717b41c8aedf30b2aa676ff8f657f7180277c0f16c7f468f09d4b5caa331d44de0a1562451a3aec01b9bd44cf5083b45a41ed01"
}
```

Exemple : forme canonique du manifeste de la section 10.1 et résultats.

```text
C_M        = {"count":5,"first_seq":1,"generated_at":"2026-11-03T14:00:00.250Z","journal_id":"0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b","last_seq":5,"nonce":"0xcfcd0a8277074d0839e4469fdced701c0fdf2855f1001e17d3fada335da05547","org_id":"0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab","period_end":1793714400,"period_start":1793710800,"prev_period_hash":"0x0000000000000000000000000000000000000000000000000000000000000000","recorder_key_id":"rec-test-02","root":"0x6782bad9bd4717caf61b261a0a7f86fa9263f4b5b76c1d80d4c3bfbe0512ed06","version":0}
periodHash = 0xa864281e05663ee5b6feaf22b65d0375d0ad41e10018e1e89d39acecddd4c9f1
sig_M      = 0xaddb3e23b4616a69b345932cb717b41c8aedf30b2aa676ff8f657f7180277c0f16c7f468f09d4b5caa331d44de0a1562451a3aec01b9bd44cf5083b45a41ed01   (clé rec-test-02)
```

### 10.3 Période vide et continuité

La période suivante de l'exemple est vide, signée par la clé issue de la
rotation :

<!-- schema: manifeste -->
```json
{
  "version": 0,
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "period_start": 1793714400,
  "period_end": 1793718000,
  "first_seq": 6,
  "last_seq": 5,
  "count": 0,
  "root": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "prev_period_hash": "0xa864281e05663ee5b6feaf22b65d0375d0ad41e10018e1e89d39acecddd4c9f1",
  "recorder_key_id": "rec-test-02",
  "nonce": "0x2b2b0095b99b60b2b3baae78815fd1590b4c01c6e63304ab0a682e5f6270f86d",
  "generated_at": "2026-11-03T15:00:00.112Z"
}
```

```text
periodHash = 0x3ed80e52f0d52f184986da64ba009947998cfd41624899ad5137594c58f9be4b
sig_M      = 0x054847990ed1662c10a2b5cde8d7389a17af5a074d6e068c0a3ed855b79d2368c4cd95e425d0b28a3534b108864018c6f6b9bfc994ab0bdc639adf5f0b9fbb03   (clé rec-test-02)
```

Continuité entre deux manifestes consécutifs `p` et `q` du même journal
(contrôle P-5, quand le vérificateur tient les deux) :

- `q.period_start = p.period_end` ;
- `q.first_seq = p.last_seq + 1` ;
- `q.prev_period_hash = periodHash(p)`.

Les deux premières règles sont celles que `PeriodRegistry.submitPeriod` impose
(« discontinuité temporelle », « discontinuité de sequence ») ; la troisième
chaîne les manifestes entre eux indépendamment du registre.

### 10.4 Correspondance avec `PeriodRegistry`

`PeriodRegistry.PeriodMeta` reçoit, champ pour champ :

| `PeriodMeta` | Source | Remarque |
|---|---|---|
| `orgId` | `org_id` | |
| `journalId` | `journal_id` | |
| `periodHash` | `periodHash` = SHA-256 de la section 10.2 | Opaque pour le contrat, qui exige seulement non nul et unique par organisation. La NatSpec de `contracts/PeriodRegistry.sol` (`PeriodMeta.periodHash`) et le calcul de `scripts/e2e/dev-roundtrip.mjs` sont alignés sur cette définition : SHA-256 du manifeste canonique préfixé, `version: 0` (section 16). |
| `root` | `root` | Nulle si et seulement si la période est vide. |
| `periodStart`, `periodEnd` | `period_start`, `period_end` | |
| `firstSeq`, `lastSeq` | `first_seq`, `last_seq` | |
| `version` | `version` (= 0) | |
| `uri` | emplacement du manifeste, libre | Pas dans le manifeste : il ne peut pas se contenir. |

`count`, `prev_period_hash`, `recorder_key_id`, `nonce` et `generated_at` ne vont
pas au contrat ; ils sont couverts par `periodHash`. Le condensé que les
approbateurs signent pour la clôture, `periodDigest`, et l'empreinte ancrée dans
`AttestationRegistry`, `anchorFingerprint = keccak256(org_id ‖ journal_id ‖
periodHash)`, restent en keccak256 parce que l'EVM l'impose, et sont ceux de
`scripts/lib/noortrace.mjs`. Pour l'exemple :
`anchorFingerprint = 0x3200e496c555b46459191c852a7f79b1e0b4156802cac2f2df7b80b0aa9d823b`.
Le contrôle de ces valeurs contre le registre est le contrôle 8 (CT-6 §11).

### 10.5 Point de contrôle (révision 0.3)

Le manifeste n'engage la période qu'à sa clôture, une fois par heure : entre
deux clôtures, qui détient la clé de l'enregistreur peut réécrire et signer de
nouveau toute la période en cours (section 7.2, CT-6 §3.4). Le **point de
contrôle** réduit cette fenêtre. C'est une tête signée de l'arbre de Merkle de
la période en cours, que l'enregistreur produit à cadence courte et que CT-5
ancre à l'extérieur (registre, autorité RFC 3161, OpenTimestamps) : un
événement couvert par un point ancré ne peut plus être réécrit sans que l'ancre
le contredise.

Règles :

1. **Cadence.** L'enregistreur produit un point de contrôle à chaque instant
   `period_start + j × checkpoint_interval_s`, `j = 0 … 3600 /
   checkpoint_interval_s − 1` (paramètre de la configuration de
   l'enregistreur, CT-2 révision 0.4, EX-12.24 ; défaut : 60 ; diviseur de
   3600), à la tolérance d'alignement de 1 s près (`checkpoint_ts` dans
   `[instant, instant + 1 s]`), et un point à la clôture de la période, avant
   ou avec le manifeste ; deux points alignés consécutifs sont donc distants
   d'au plus `checkpoint_interval_s` + 1 s. Le point de clôture suit le
   dernier point aligné de `checkpoint_interval_s` (à la tolérance
   d'alignement près) plus le délai de production de la clôture après
   `period_end`, que la règle 1 ne borne pas ; le constat de cadence (CT-5
   AN-2) signale l'écart quand il dépasse `checkpoint_interval_s` + 1 s. Une
   période compte au plus `3600 /
   checkpoint_interval_s + 1` points (précision de la révision 0.3 faite avec
   CT-5 révision 0.2 ; le format ne change pas). Un point sans nouvel
   événement est permis et attendu (preuve de vie) ; il ne change que
   `checkpoint_ts` et `prev_checkpoint_hash`. La cadence n'est ni un contrôle
   du vérificateur de dossier, qui ne voit qu'un point (section 11), ni une
   condition de validité de la série (règles 2 à 5) : un arrêt légitime de
   l'enregistreur produit un écart ; elle se constate sur la série, par la
   supervision (CT-2) et par CT-5 (constat de cadence et alerte
   `point_manquant`, CT-5 AN-2, 8.9). La série de l'exemple de 10.8 est
   volontairement incomplète (quatre points pour la période 1) ; les séries
   des vecteurs (section 13) sont alignées, un point par minute et la
   clôture.
2. **Contenu.** Le point d'indice de taille `n` engage les `n` premiers
   événements de la période, dans l'ordre des `seq` : `root` est la racine
   RFC 6962 de `D[0..n-1]` par la règle de hachage de la section 9.1, les
   feuilles étant les mêmes que celles du manifeste ; `tree_size = n` ;
   `last_seq = first_seq + n − 1` (`first_seq` du manifeste de la période) ;
   `last_hash` est le `hash` de l'événement `last_seq`, tête de la chaîne au
   moment du point. Pour `n = 0` (aucun événement encore dans la période),
   `root` vaut 32 octets nuls (convention de la section 9.2),
   `last_seq = first_seq − 1` et `last_hash` est le `hash` de ce dernier
   événement, qui appartient à la période précédente, ou 32 octets nuls si le
   journal est vide.
3. **Chaîne des points.** Les points d'une période se chaînent par
   `prev_checkpoint_hash` : le `checkpointHash` (section 10.6) du point
   précédent de la même période, 32 octets nuls pour le premier point de la
   période. Le long de la chaîne, `tree_size` ne décroît jamais et
   `checkpoint_ts` ne décroît jamais ; `checkpoint_ts ≥ period_start`. Chaque
   période ouvre une nouvelle chaîne : les périodes se chaînent entre elles par
   `prev_period_hash` (section 10.3), non par les points.
4. **Dernier point.** Le dernier point d'une période a `tree_size = count`,
   `root = root` et `last_seq = last_seq` du manifeste : c'est la jonction
   entre la série des points et le manifeste, et c'est elle qui rend la preuve
   de cohérence de la section 10.7 applicable à tout point de la période.
5. **Clé.** `key_id` est la clé de l'enregistreur en vigueur à
   `checkpoint_ts`, par la règle de `recorder_key_id` du manifeste
   (section 10.1) : la clé du dernier événement de `seq ≤ last_seq`, ou
   `new_key_id` si cet événement est une rotation. Même espace de noms que
   `recorder_key_id` ; la clé est trouvée dans `cles.json` (section 11).
   Cette phrase dit ce que l'exportateur doit fournir ; quand la clé du point
   manque dans un `cles.json` exploitable, l'échec est porté par K-3, non par
   E-8 (section 11.4), et le dossier est invalide, puisque K-3 échoue dans le
   contrôle 6. Règle exacte de la clé en vigueur (révision 0.5), pour la
   vérification d'une série (règle `cle_en_vigueur` ci-dessous) : quand
   l'événement de `seq = last_seq` est fourni au vérificateur, c'est son
   `new_key_id` s'il est une rotation, sinon son `recorder_key_id` ; sinon
   (`last_seq = 0`, journal encore vide, ou événement non fourni), c'est la
   règle de la section 10.1 appliquée à `cles.json` : la clé de plus grand
   `valid_from` inférieur ou égal à `checkpoint_ts` (instants décodés,
   section 3), la dernière dans l'ordre de `keys` en cas d'égalité ; si
   aucune clé ne remplit la condition, `key_id` n'est la clé en vigueur
   d'aucun point et la règle est violée. Un événement de `seq` inférieur à
   `last_seq` ne remplace jamais l'événement `last_seq` manquant. Les points
   de `last_seq = 0` de la période 1 des vecteurs (`points-de-controle/`,
   clé `rec-test-01`) suivent cette règle.
6. **Ce que le point ne porte pas.** Ni nonce ni `first_seq` : `first_seq` se
   déduit de `last_seq − tree_size + 1`, et l'unicité de deux points de même
   contenu est donnée par `checkpoint_ts` et par le chaînage. Ni signature de
   tiers : les ancres du point sont portées à côté (CT-5 ; section 11.2).

Noms des règles de série. La vérification d'une série de points d'une
période contre son manifeste (`verifierSeriePointsDeControle` de la
référence ; famille `points-de-controle/` de la section 13, champ
`rules_failed`) nomme chaque écart par l'une de ces règles : `chainage`
(règle 3, `prev_checkpoint_hash`), `tree_size_decroissant` et
`checkpoint_ts_decroissant` (règle 3), `period_start` (en-tête du point ou
`checkpoint_ts < period_start`, règle 3), `root`, `last_seq` et `last_hash`
(règle 2), `dernier_point` (règle 4), `cle_en_vigueur` (règle 5 : `key_id`
n'est pas la clé en vigueur), `signature` (signature invalide sous la clé
désignée), `validite_cle` (règle 5 : `checkpoint_ts` hors de l'intervalle
`valid_from`, `valid_to` de la clé dans `cles.json`, comme E-8 pour un
événement). La cadence (règle 1) n'a pas de nom de règle : c'est un constat
de CT-5, non un écart de validité. Révision 0.5 : la liste est fermée, et
aucun autre nom n'est employé. Un point contraire à son schéma ou à sa forme
(en-tête, champ mal formé), ou dont `org_id`, `journal_id` ou `period_start`
diffère du manifeste, viole `period_start` (« en-tête du point ») ; une
racine nulle pour `tree_size ≥ 1`, ou non nulle pour `tree_size = 0`, viole
`root` ; `tree_size` supérieur à `count` viole `last_seq` (puisque
`last_seq` dépasse alors celui du manifeste) ; une clé `key_id` absente de
`cles.json` viole `signature` (la signature ne se vérifie sous aucune clé
désignée), et `cle_en_vigueur` si la clé en vigueur est une autre. Les noms
`format`, `journal`, `tree_size` et `cle_absente` ne sont pas des noms de
règle.

Règles `root` et `last_hash` quand des événements manquent (révision 0.5).
La vérification d'une série reçoit les points, le manifeste, les événements
qu'on lui fournit et `cles.json`. Elle évalue chaque règle point par point,
et distingue deux issues :

- **violée** : les données fournies contredisent la règle. La règle figure
  dans `rules_failed` ;
- **non évaluée** : il manque, pour ce point, une donnée sans laquelle la
  règle ne se décide pas. La règle figure dans `rules_not_evaluated`, liste
  de `{ "rule", "reason" }`, avec l'une de deux raisons :
  `piece_hors_dossier` (l'événement nécessaire n'est pas fourni) ou
  `prerequis_en_echec` (il est fourni mais son hash ne se recalcule pas,
  faute de forme canonique, E-2). Une règle violée pour un point n'est pas
  aussi rapportée non évaluée pour ce point. Révision 0.5 : quand, pour un
  même point et une même règle, un événement nécessaire manque et un autre
  est fourni sans forme canonique, la raison est `prerequis_en_echec` (la
  première dans l'ordre de CT-6 EX-6.5) : une donnée fournie et défectueuse
  ne passe pas pour une absence. `rules_not_evaluated` porte une entrée par
  couple (règle, raison) distinct sur toute la série, sans doublon ;
  `rules_failed` porte chaque règle violée une fois ; les deux listes suivent
  l'ordre des noms de règle donné ci-dessus (`chainage` d'abord,
  `validite_cle` en dernier), puis, pour une même règle, `prerequis_en_echec`
  avant `piece_hors_dossier`.

Pour un point de taille `n` :

- `root` : `n = 0` exige 32 octets nuls (section 9.2), sans aucun événement ;
  pour `n ≥ 1`, la règle se décide si les événements `first_seq` à
  `first_seq + n − 1` sont tous fournis et que leur hash se recalcule :
  `root` doit égaler la racine RFC 6962 de ces hash recalculés (section 9.1),
  sinon elle est violée ; s'il en manque un, la règle n'est pas évaluée pour
  ce point (`piece_hors_dossier`), ou `prerequis_en_echec` si l'un d'eux est
  fourni sans forme canonique ;
- `last_hash` : `last_seq = 0` exige 32 octets nuls, sans aucun événement ;
  sinon la règle se décide si l'événement `seq = last_seq` est fourni et que
  son hash se recalcule : `last_hash` doit égaler ce hash recalculé, sinon
  elle est violée ; événement non fourni : non évaluée
  (`piece_hors_dossier`) ; fourni sans forme canonique : non évaluée
  (`prerequis_en_echec`). Pour `n = 0` et `last_seq ≥ 1`, l'événement
  `last_seq` appartient à la période précédente : il doit être fourni, et
  32 octets nuls ne le remplacent jamais.

Un événement manquant ne rend donc jamais une règle violée, et une valeur
par défaut ne remplace jamais un événement manquant. Les points dont les
événements sont fournis sont évalués même si d'autres ne le sont pas. Une
série n'est déclarée valide que si `rules_failed` et `rules_not_evaluated`
sont vides : sans les événements de la période, elle n'est ni valide ni
invalide sur ces deux règles, et le rapport le dit. Les autres règles
(`chainage`, `tree_size_decroissant`, `checkpoint_ts_decroissant`,
`period_start`, `last_seq`, `dernier_point`, `signature`, `validite_cle`) se
décident sans événement ; `cle_en_vigueur` suit la règle 5 ci-dessus.
Révision 0.5 : `signature`, `validite_cle` et, quand l'événement `last_seq`
n'est pas fourni, `cle_en_vigueur` lisent `cles.json` ; sans `cles.json`, ces
règles ne sont pas évaluées (`piece_hors_dossier`), et avec un `cles.json`
qui ne passe pas la première partie de E-8 sans référence à un événement
(schéma, dates, unicité, `valid_to ≥ valid_from`), elles ne sont pas
évaluées (`prerequis_en_echec`) ; aucune n'est alors violée. Dans
`attendu.json` de la famille `points-de-controle/`, un
`rules_not_evaluated` absent vaut liste vide : les séries publiées, vérifiées
avec tout le journal, n'en ont aucune.

Dans un dossier, où le vérificateur ne tient qu'un point, ces deux contenus
sont portés par des vérifications K- qui ne demandent pas les événements de
la période : `root` est liée à la racine du manifeste par la preuve de
cohérence (K-5 : réussie ou en échec, jamais non exécutée faute
d'événements) ; `last_hash` par K-6 : l'événement `last_seq` est l'événement
prouvé ou un voisin et son hash recalculé diffère, échec ; il ne l'est pas,
non exécutée, `piece_hors_dossier`, raison admise ; `voisins.json`
inexploitable alors que `last_seq` n'est pas le `seq` de l'événement prouvé,
ou hash de cet événement incalculable (E-2), non exécutée,
`prerequis_en_echec`, sans raison admise (CT-6 EX-5.9). Révision 0.5 : quand
`last_seq` est le `seq` de l'événement prouvé, K-6 se juge sur lui seul,
quel que soit l'état de `voisins.json`.

<!-- schema: point-de-controle -->
```json
{
  "version": 0,
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "period_start": 1793710800,
  "tree_size": 4,
  "root": "0x22264c23c7f8fea323dd1998376576e0fa4d14c67dc577dc7a01e5ae9c2e4cf6",
  "last_seq": 4,
  "last_hash": "0x471dab56146ae2e4c678120af7faf5eed7b1f8e5db3657226de97614bde4dc00",
  "checkpoint_ts": "2026-11-03T13:53:00.000Z",
  "prev_checkpoint_hash": "0xfbc4715789d5bfeec5b3a0b44e26d13236a726950e92e03a2fce8c6f7b4284f4",
  "key_id": "rec-test-01",
  "sig": "0x29f6f3f6463ecba15185a160d923033e48d4c15f97f747105894b0dd49a3e021b489a9b6591416fcc71f68e174a251d9cf790fcbac39b6fdc74fd6a61f49870f"
}
```

| Clé | Type | Contraintes |
|---|---|---|
| `version` | entier | Constante `0`. |
| `org_id`, `journal_id` | hex 32 octets | Ceux des événements et du manifeste. |
| `period_start` | secondes UNIX | Le `period_start` du manifeste de la période (heure UTC pleine). |
| `tree_size` | entier ≥ 0 | `n`, nombre d'événements de la période engagés par le point ; `≤ count` du manifeste. |
| `root` | hex 32 octets | Racine RFC 6962 des `n` premières feuilles (section 9.1) ; 32 octets nuls si et seulement si `n = 0`. |
| `last_seq` | entier ≥ 0 | `first_seq + n − 1` ; `first_seq − 1` si `n = 0`. |
| `last_hash` | hex 32 octets | `hash` de l'événement `last_seq` (tête de chaîne) ; 32 octets nuls si `last_seq = 0`. |
| `checkpoint_ts` | horodatage | Instant de production, horloge de l'enregistreur : déclaratif, comme `ts` et `generated_at`. Seule une contresignature extérieure date le point (section 10.9). |
| `prev_checkpoint_hash` | hex 32 octets | `checkpointHash` du point précédent de la même période ; 32 octets nuls pour le premier. |
| `key_id` | identifiant de clé | Clé Ed25519 qui a produit `sig` (règle 5). |
| `sig` | hex 64 octets | Section 10.6. Portée **dans** l'objet, à la différence du manifeste : le point circule seul vers les ancres. |

Schéma : `schemas/point-de-controle-v0.schema.json`. Les relations
arithmétiques et le chaînage ne sont pas exprimables dans le schéma ; ce sont
les vérifications K-1 à K-6 de la section 11.4.

### 10.6 Hachage et signature du point

```text
K'             = point privé de sa clé sig (onze clés)
C_K            = JCS(K'), UTF-8
checkpointHash = SHA-256( P_K || C_K )
P_K            = octets UTF-8 de "noortrace/point-de-controle/v0\n"
               = 6e6f6f7274726163652f706f696e742d64652d636f6e74726f6c652f76300a   (31 octets)
sig            = Ed25519.Sign( sk(key_id), P_SK || C_K )
P_SK           = octets UTF-8 de "noortrace/signature-point-de-controle/v0\n"
               = 6e6f6f7274726163652f7369676e61747572652d706f696e742d64652d636f6e74726f6c652f76300a   (41 octets)
```

Ed25519 « pur », mêmes règles de vérification qu'en section 6.2. Le hachage ne
couvre pas la signature : `checkpointHash` est l'empreinte que les ancres
portent (jeton RFC 3161 sur `checkpointHash`, empreinte d'ancre
`keccak256(org_id ‖ journal_id ‖ checkpointHash)` au registre avec le `docType`
`noortrace/point-de-controle/v0`, fichier `P_K ‖ C_K` pour OpenTimestamps),
exactement comme `periodHash` l'est pour le manifeste (section 10.4). Ces deux
préfixes s'ajoutent aux six de l'annexe B ; aucun préfixe existant ne change.

Exemple : le point `K2` ci-dessus (quatre événements engagés, signé par
`rec-test-01`).

```text
C_K            = {"checkpoint_ts":"2026-11-03T13:53:00.000Z","journal_id":"0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b","key_id":"rec-test-01","last_hash":"0x471dab56146ae2e4c678120af7faf5eed7b1f8e5db3657226de97614bde4dc00","last_seq":4,"org_id":"0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab","period_start":1793710800,"prev_checkpoint_hash":"0xfbc4715789d5bfeec5b3a0b44e26d13236a726950e92e03a2fce8c6f7b4284f4","root":"0x22264c23c7f8fea323dd1998376576e0fa4d14c67dc577dc7a01e5ae9c2e4cf6","tree_size":4,"version":0}
checkpointHash = 0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff
sig            = 0x29f6f3f6463ecba15185a160d923033e48d4c15f97f747105894b0dd49a3e021b489a9b6591416fcc71f68e174a251d9cf790fcbac39b6fdc74fd6a61f49870f   (clé rec-test-01)
```

### 10.7 Preuve de cohérence (RFC 9162 §2.1.4)

Le manifeste engage les `N = count` feuilles de la période ; un point de
contrôle de taille `n < N` engage les `n` premières. La preuve de cohérence
entre `root(n)` et `R = root(N)` établit que l'arbre du point est un **préfixe**
de l'arbre du manifeste : les `n` premières feuilles sont les mêmes dans les
deux. Un événement d'indice de feuille `i < n`, prouvé inclus dans `R` par
`chemin.json` (section 9.3), est donc couvert par le point sans second chemin
d'inclusion : c'est ce que la partie `points-de-controle.json` exploite
(section 11.2). Pour `n = N`, la preuve est vide et les racines sont égales.

Génération, RFC 9162 §2.1.4.1 (identique à RFC 6962 §2.1.2) ; `k` est la plus
grande puissance de deux strictement inférieure à `n` :

```text
PROOF(m, D[0..n-1])             = SUBPROOF(m, D[0..n-1], vrai)                                 0 < m < n
SUBPROOF(m, D[0..m-1], vrai)    = {}                                                           m = n, racine déjà connue
SUBPROOF(m, D[0..m-1], faux)    = { MTH(D[0..m-1]) }                                           m = n, racine à fournir
SUBPROOF(m, D[0..n-1], b)       = SUBPROOF(m, D[0..k-1], b)        || { MTH(D[k..n-1]) }       si m ≤ k
                                = SUBPROOF(m − k, D[k..n-1], faux) || { MTH(D[0..k-1]) }       si m > k
```

La preuve compte au plus `⌈log2 n⌉ + 1` nœuds. Les cas `m = 0` et `m > n` ne
sont pas définis ; `m = n` donne la preuve vide. La période vide (`n = 0`,
racine nulle, section 9.2) n'a pas de tête RFC 6962 : aucune preuve ne part
d'elle ni n'y mène. Certaines implémentations acceptent pourtant une preuve
vide depuis une taille nulle : `transparency-dev/merkle` v0.0.2
(`proof.VerifyConsistency`, « Any size greater than 0 is consistent with size
0 ») le fait sans lire `first_root`, ce que la branche principale du même
dépôt refuse ; la confrontation de CT-5 (annexe A.6, `confrontation/coherence`)
relève ce cas comme une limite de l'outil. Le rejet de `m = 0` ci-dessous est
donc délibéré : il évite qu'une racine nulle de NOORTRACE soit confondue avec
la racine RFC 6962 de l'arbre vide, `SHA-256("")`.

Vérification, algorithme de la RFC 9162 §2.1.4.2, reproduit pour qu'il n'y ait
pas à la lire (la RFC 6962 ne donne pas d'algorithme de vérification) :

```text
entrées : m = first_size, n = second_size, first_root, second_root, path[0..p-1]
si m = 0 ou n < m : rejeter                                 (hors de la définition)
si m = n : accepter si et seulement si path est vide et first_root = second_root
si path est vide : rejeter
si m est une puissance de 2 : préposer first_root à path    (la racine de l'ancien arbre n'y figure pas)
fn ← m − 1 ; sn ← n − 1
tant que fn est impair : fn ← fn >> 1 ; sn ← sn >> 1
fr ← path[0] ; sr ← path[0]
pour chaque h de path à partir du deuxième élément, dans l'ordre :
    si sn = 0 : rejeter                                     (chemin trop long)
    si fn est impair ou fn = sn :
        fr ← SHA-256(0x01 || h || fr)                       (h est à gauche, dans les deux arbres)
        sr ← SHA-256(0x01 || h || sr)
        tant que fn n'est pas impair et fn ≠ 0 : fn ← fn >> 1 ; sn ← sn >> 1
    sinon :
        sr ← SHA-256(0x01 || sr || h)                       (h est à droite, dans le second arbre seulement)
    fn ← fn >> 1 ; sn ← sn >> 1
accepter si et seulement si fr = first_root et sr = second_root et sn = 0
```

Le vérificateur DOIT exécuter cet algorithme, et non recalculer les deux
racines en devinant la position des nœuds : il garantit que `path` a
exactement la longueur attendue pour `(m, n)` et refuse un nœud en trop, un
nœud manquant, un nœud permuté, des racines échangées et des tailles qui ne
correspondent pas à la preuve (K-5). Une implémentation écrite d'après ce texte
reproduit nœud pour nœud les vecteurs de cohérence publiés par les
implémentations de référence de Certificate Transparency (arbres de huit
feuilles de 0 à 16 octets, preuves `(1, 8)`, `(6, 8)`, `(2, 5)`, `(6, 7)`) et
refuse leurs sondes de corruption ; ces vecteurs et leurs sondes sont à
rejouer dans `test/journal.test.js` (section 17).

### 10.8 Exemple numérique complet

Série des points de l'exemple de référence (annexe A ; feuilles, nœuds et
racine de la section 9.4). La série est volontairement courte pour rester
lisible : un enregistreur à la cadence par défaut produirait un point par
minute, les points supplémentaires étant des preuves de vie qui ne changent
que `checkpoint_ts` et `prev_checkpoint_hash`. `K2` est l'exemple de la
section 10.5 ; `K4` est le point de clôture de la période 1 (`tree_size = 5 =
count`, `root` = racine du manifeste, signé par `rec-test-02`, clé en vigueur
après la rotation de seq 5) ; `K5` et `K6` sont les deux points de la période
vide (`tree_size = 0`, racine nulle, `last_hash` = `hash` de seq 5, tête de
chaîne héritée de la période 1).

| Point | `tree_size` | `root` | `last_seq` | `checkpoint_ts` | `prev_checkpoint_hash` | `key_id` | `checkpointHash` | `sig` |
|---|---|---|---|---|---|---|---|---|
| K1 | 2 | `0xa5b5b030de6510a06da18b109b73e7b85c4afe3e6d0fb89b4bd9b53b3d42f79e` | 2 | `2026-11-03T13:42:00.000Z` | `0x0000000000000000000000000000000000000000000000000000000000000000` | `rec-test-01` | `0xfbc4715789d5bfeec5b3a0b44e26d13236a726950e92e03a2fce8c6f7b4284f4` | `0x96c006c0f2be56f834413b6ee08961badd810c893bbdd9d40bb5d48bd498f7d66b89cb29979e0907e48b4ec33250e7f0b89f89447f0d4f57d78b11cf6675c409` |
| K2 | 4 | `0x22264c23c7f8fea323dd1998376576e0fa4d14c67dc577dc7a01e5ae9c2e4cf6` | 4 | `2026-11-03T13:53:00.000Z` | `0xfbc4715789d5bfeec5b3a0b44e26d13236a726950e92e03a2fce8c6f7b4284f4` | `rec-test-01` | `0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff` | `0x29f6f3f6463ecba15185a160d923033e48d4c15f97f747105894b0dd49a3e021b489a9b6591416fcc71f68e174a251d9cf790fcbac39b6fdc74fd6a61f49870f` |
| K3 | 4 | `0x22264c23c7f8fea323dd1998376576e0fa4d14c67dc577dc7a01e5ae9c2e4cf6` | 4 | `2026-11-03T13:54:00.000Z` | `0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff` | `rec-test-01` | `0x3feb86ac4d6d8c054bef224f131f0276d2f1c9c9db2a6ce06adec173378d8867` | `0x8e37a2cf042ceacaab8d81df08591802228330d76e398a2fe1813ec10b6d2bb9c68282f3e6a481a4723ec76fd48179f76568cfec12e7c1ba32d2120cbf2a4c0a` |
| K4 | 5 | `0x6782bad9bd4717caf61b261a0a7f86fa9263f4b5b76c1d80d4c3bfbe0512ed06` | 5 | `2026-11-03T14:00:00.250Z` | `0x3feb86ac4d6d8c054bef224f131f0276d2f1c9c9db2a6ce06adec173378d8867` | `rec-test-02` | `0x804585ae4e9601a9405fdff8d7d01988d5071999e70c6092f4137f0669ac7107` | `0xe2dd1ae0b182e6da7d34a6ebb611dc8a628297a09b03e987e921f8c71659c572fcf70b428f678380fb4c05d73bf6118a41d5e25ffb7d10eb8e689a426c63e80e` |
| K5 | 0 | `0x0000000000000000000000000000000000000000000000000000000000000000` | 5 | `2026-11-03T14:01:00.000Z` | `0x0000000000000000000000000000000000000000000000000000000000000000` | `rec-test-02` | `0x3c4bd86148138e52a1ef6912c7ab4fa98ffdaf90879900887833e726b5a9e153` | `0x7bd3835f0f686cdd5141f0d0d590b293a09724cd1bce9b6ffd3e337f3dfa189f77945264ca4a0743d6e5e35c164dc7f81f64b877974b497a567094b6a130730f` |
| K6 | 0 | `0x0000000000000000000000000000000000000000000000000000000000000000` | 5 | `2026-11-03T15:00:00.112Z` | `0x3c4bd86148138e52a1ef6912c7ab4fa98ffdaf90879900887833e726b5a9e153` | `rec-test-02` | `0xd6e22871885b68962dadee69f9fa2ff3a76949d23550d1682d3564bcc705474d` | `0x4993daaf14482da9001d4eb6123dab4720cfa62f8da39e8ecc9a7cdd547d67c520acaaddddfa6684e6a1a368ae0f4e982c019c254ecf2e64f8aff26a591c0d02` |

Le premier point de la période vide, complet :

<!-- schema: point-de-controle -->
```json
{
  "version": 0,
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "period_start": 1793714400,
  "tree_size": 0,
  "root": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "last_seq": 5,
  "last_hash": "0x506e54e1ec35a6432114fc06947b23c753ce6d5cf4260354b7fdbed011b04f05",
  "checkpoint_ts": "2026-11-03T14:01:00.000Z",
  "prev_checkpoint_hash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "key_id": "rec-test-02",
  "sig": "0x7bd3835f0f686cdd5141f0d0d590b293a09724cd1bce9b6ffd3e337f3dfa189f77945264ca4a0743d6e5e35c164dc7f81f64b877974b497a567094b6a130730f"
}
```

```text
C_K            = {"checkpoint_ts":"2026-11-03T14:01:00.000Z","journal_id":"0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b","key_id":"rec-test-02","last_hash":"0x506e54e1ec35a6432114fc06947b23c753ce6d5cf4260354b7fdbed011b04f05","last_seq":5,"org_id":"0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab","period_start":1793714400,"prev_checkpoint_hash":"0x0000000000000000000000000000000000000000000000000000000000000000","root":"0x0000000000000000000000000000000000000000000000000000000000000000","tree_size":0,"version":0}
checkpointHash = 0x3c4bd86148138e52a1ef6912c7ab4fa98ffdaf90879900887833e726b5a9e153
```

Racines des préfixes de l'arbre de la période 1 (`MTH(D[0..m-1])`, notation de
la section 9.4) :

| `m` | Racine | Valeur |
|---|---|---|
| 1 | `L(0)` | `0xd5e2098df5be8721f7343aab8ad414a5bea5b55bb0fb0e72eb8fb9bb6c3f5a8b` |
| 2 | `N01` | `0xa5b5b030de6510a06da18b109b73e7b85c4afe3e6d0fb89b4bd9b53b3d42f79e` |
| 3 | `N012 = SHA-256(01 ‖ N01 ‖ L(2))` | `0x3f18df046e3c8dbff1ec006b9533cb0be82d756c347c8838a25f03bfda5cd399` |
| 4 | `N0123` | `0x22264c23c7f8fea323dd1998376576e0fa4d14c67dc577dc7a01e5ae9c2e4cf6` |
| 5 | racine | `0x6782bad9bd4717caf61b261a0a7f86fa9263f4b5b76c1d80d4c3bfbe0512ed06` |

Preuves de cohérence vers la racine (`n = 5`, `k = 4`) :

| `PROOF(m, D[5])` | Dérivation | Nœuds, dans l'ordre |
|---|---|---|
| `m = 1` | `SUBPROOF(1, D[0..3], vrai) ‖ {L(4)}` → `SUBPROOF(1, D[0..1], vrai) ‖ {N23} ‖ {L(4)}` → `{L(1)}` puis `N23`, `L(4)` | `[L(1), N23, L(4)]` |
| `m = 2` | `SUBPROOF(2, D[0..3], vrai) ‖ {L(4)}` → `SUBPROOF(2, D[0..1], vrai) = {}` puis `N23`, `L(4)` | `[N23, L(4)]` |
| `m = 3` | `SUBPROOF(3, D[0..3], vrai) ‖ {L(4)}` → `3 > 2` : `SUBPROOF(1, D[2..3], faux) ‖ {N01}` → `{L(2)} ‖ {L(3)}` | `[L(2), L(3), N01, L(4)]` |
| `m = 4` | `SUBPROOF(4, D[0..3], vrai) = {}` puis `L(4)` | `[L(4)]` |

Valeurs :

```text
PROOF(1, D[5]) = ["0x3ef9fdf53c5fd27d37c20efdce9d0d8bfcfd459d491e5cb66dd3f384540d270c", "0x2fb61705d23c09d71bebc1a297940ce119c3bda5b3357d39d76043cb554cfea8", "0xa93b6b900d821b68a351fb3e8e986f8298a21254f1c348f108843f7ede2f1ec0"]
PROOF(2, D[5]) = ["0x2fb61705d23c09d71bebc1a297940ce119c3bda5b3357d39d76043cb554cfea8", "0xa93b6b900d821b68a351fb3e8e986f8298a21254f1c348f108843f7ede2f1ec0"]
PROOF(3, D[5]) = ["0x8380b74438d71a5fb81aa3b62f1c7e0b06cb0e9c73f5d5a42f44372e203fbf3e", "0x3617a8c28e38e476cc671a109baf783cd70e1f24eca0278280a215b28f1c55db", "0xa5b5b030de6510a06da18b109b73e7b85c4afe3e6d0fb89b4bd9b53b3d42f79e", "0xa93b6b900d821b68a351fb3e8e986f8298a21254f1c348f108843f7ede2f1ec0"]
PROOF(4, D[5]) = ["0xa93b6b900d821b68a351fb3e8e986f8298a21254f1c348f108843f7ede2f1ec0"]
```

Déroulé de la vérification de `PROOF(3, D[5])` (`m = 3` n'est pas une
puissance de deux : rien n'est préposé) : `fn = 2`, `sn = 4`, `fn` pair, pas de
décalage initial, `fr = sr = L(2)`.

| Étape | `h` | Condition | `fr` | `sr` | `fn, sn` après |
|---|---|---|---|---|---|
| 1 | `L(3)` | `fn = 2` pair, `fn ≠ sn` | `L(2)` | `SHA-256(01 ‖ L(2) ‖ L(3)) = N23` | `1, 2` |
| 2 | `N01` | `fn = 1` impair | `SHA-256(01 ‖ N01 ‖ L(2)) = N012` | `SHA-256(01 ‖ N01 ‖ N23) = N0123` | `0, 1` |
| 3 | `L(4)` | `fn = 0` pair, `fn ≠ sn` | `N012` | `SHA-256(01 ‖ N0123 ‖ L(4)) = racine` | `0, 0` |

`fr = N012 = first_root`, `sr = racine = second_root`, `sn = 0` : la preuve est
acceptée.

Déroulé de `PROOF(4, D[5])`, le cas du point `K2` (`m = 4` est une puissance de
deux) : `first_root = N0123` est préposé, `path = [N0123, L(4)]` ; `fn = 3`,
`sn = 4` ; `fn` impair → décalages jusqu'à `fn = 0`, `sn = 1` ;
`fr = sr = N0123`. Pour `h = L(4)` : `sn ≠ 0`, `fn = 0` pair et `fn ≠ sn`, donc
`sr = SHA-256(01 ‖ N0123 ‖ L(4)) = racine`, puis `fn = 0`, `sn = 0`.
`fr = N0123`, `sr = racine`, `sn = 0` : acceptée. Sans la préposition, `path`
n'aurait qu'un élément et `fr`, `sr` vaudraient `L(4)` : refusée, comme il se
doit.

### 10.9 Ce qu'un point de contrôle prouve et ne prouve pas

Un point de contrôle **signé** par l'enregistreur n'est qu'une attribution :
qui détient la clé peut en produire autant qu'il veut, à n'importe quel
`checkpoint_ts`. Ce qui donne au point sa valeur est ce que CT-5 y attache,
pièce par pièce :

| Ancre du point | Ce qu'elle prouve, quand sa vérification réussit | Ce qu'elle ne prouve pas |
|---|---|---|
| Jeton RFC 3161 sur `checkpointHash` | Le point, donc les `n` premiers événements de la période (par `root`) et la tête de chaîne (`last_hash`), existaient au plus tard à `genTime` augmenté de la précision du jeton, selon l'autorité qui l'a signé (CT-6 §9, EX-9.20 ; qualification selon le fichier d'ancres du réviseur). | Que l'autorité est digne de confiance (fichier d'ancres, hypothèses H3 et H4 de CT-6) ; une borne « pas avant » ; la date de l'événement lui-même (`ts` reste déclaratif). Un jeton d'un serveur interne, non qualifié, prouve seulement qu'une clé contrôlée par l'exploitant a signé ce condensé et cette heure déclarée : il s'étiquette tel quel dans le fichier d'ancres et dans l'énoncé (CT-6 §7). |
| Ancre au registre (`AttestationRegistry.anchor`, empreinte `keccak256(org_id ‖ journal_id ‖ checkpointHash)`, `docType` `noortrace/point-de-controle/v0`) | Sous les hypothèses H6 et H7 de CT-6 : l'ordre, entre les blocs, de l'empreinte du point par rapport aux autres empreintes ancrées, et l'unicité de cette empreinte sur la chaîne. | Aucune date : l'horodatage d'un bloc est celui de son proposant (CT-6 §7, §11.8). Aucune position : le registre accepte toute empreinte nouvelle, et qui tient la clé de l'enregistreur et la clé de chaîne peut ancrer une autre série ; seul le contrôle de complétude au registre sur la série publiée le révèle (CT-5 EX-10.7, AN-61). |
| Preuve OpenTimestamps du fichier `P_K ‖ C_K` | Le point existait avant la création d'un bloc Bitcoin, sous `k` confirmations, indépendamment de toute autorité (CT-6 §10). | La preuve n'existe qu'à l'inclusion dans Bitcoin (plusieurs heures après la soumission) ; avant, l'attestation est en attente et ne prouve rien. |

**Fenêtre de réécriture.** Soit un événement de `ts = t_e`. Qui détient la clé
de l'enregistreur peut réécrire et signer de nouveau tout ce qui n'est pas
encore engagé par une ancre extérieure. La fenêtre pendant laquelle une
réécriture de cet événement reste indétectable est `W = T − t_e`, où `T` est
l'instant de la première ancre extérieure qui engage l'événement. Avec les
seules ancres horaires (manifeste), `T` est l'instant du jeton de la clôture :
`W ≤ 3600 s + d_clôture + d_jeton` (CT-6 §3.4). Avec des points de contrôle
ancrés par un moyen, la borne générale est `W ≤ c_moyen + d_moyen`, où
`c_moyen` est l'intervalle entre deux ancres successives de ce moyen et
`d_moyen` son délai d'obtention : `c_K` (60 s) pour le registre, qui ancre
chaque point engageant un nouvel événement, d'où un ordre (non une date) à
`60 s + d_registre` ; `c_T` (300 s) pour le jeton, CT-5 contresignant, à chaque
échéance de 300 s (CT-5 §4.2), le premier point produit à partir de cette
échéance s'il engage un nouvel événement, d'où une date à `300 s + d_jeton`
(CT-5 EX-3.5 décompose `d_jeton`). L'ancre au registre ne fournit aucun
instant `T` : `60 s + d_registre` est la durée de conception `W_ordre` de
CT-5 §3.3, mesurée par l'exploitant (CT-5 P-2) ; ce n'est pas une borne de
`W` qu'un dossier prouve. Seules les ancres qui datent fournissent `T` : le
jeton, dont l'instant `genTime` augmenté de la précision est prouvé selon son
autorité (K-7) ; la création du bloc Bitcoin termine aussi la fenêtre (K-9),
sans que cet instant soit prouvé. Le manifeste de la période reste
contresigné par le prestataire qualifié de la clôture (CT-5 EX-3.4) ; le point
de clôture n'a de jeton propre que s'il est sélectionné par une échéance
antérieure (CT-5 EX-4.3) ou par le repli de clôture (CT-5 EX-4.2). Après `T`,
une réécriture de l'événement, du point ou d'un point antérieur de la chaîne
change `root`, `last_hash` ou `prev_checkpoint_hash`, donc `checkpointHash`, que
l'ancre ne porte plus : elle devient détectable. Confrontée à l'ancre
d'origine (dossier d'origine qui porte la partie, ou série et ancres
publiées), la version réécrite ne passe plus K-2, K-5 et K-7 (ou K-9, ou K-8
et R-11 de CT-6 ; section 11.4). Présentée seule, elle peut passer le
vérificateur : sans la partie, avec la seule borne de la clôture ; avec un
nouveau point contresigné plus tard, avec ses K- et un `T` postérieur, que le
rapport montre (`rewrite_window_end`, CT-6 EX-6.17). C'est le sens de CT-6
§7.9 : détectable par quiconque détient le dossier d'origine, non détectée.
Avant `T`, rien ne l'empêche, et le vérificateur de dossier le dit (CT-6
§7).

**Ce que le dossier ne montre pas.** Le dossier (section 11.2) ne porte que le
point qui couvre l'événement prouvé, avec sa preuve de cohérence vers le
manifeste et ses ancres : il prouve que cet événement était engagé par ce point
à l'instant de l'ancre. Il ne porte pas la série : le chaînage
(`prev_checkpoint_hash`), la monotonie de `tree_size` et de `checkpoint_ts` et
la cadence se contrôlent sur la série des points, chez le client et par CT-5 ;
un point inséré ou antidaté dans une série déjà ancrée ne chaîne plus les
points ancrés et contredit leur preuve de cohérence, mais c'est la série qui
le montre, pas un dossier. Le dossier ne prouve pas non plus que le point est
le premier à couvrir l'événement : l'exportateur choisit, parmi les points de
`tree_size > i`, celui qui porte la meilleure ancre (jeton, puis `.ots`
complète, puis registre, section 11.2 ; CT-5 EX-10.2), et la borne `T` est
celle de ce point. Il ne prouve pas non plus qu'aucune autre série n'a été
ancrée pour la même période (CT-5 EX-10.7).

## 11. Dossier de preuve v0

### 11.1 Forme

Un dossier est un répertoire. Il prouve **un** événement : il ne contient
jamais d'autre événement que l'événement prouvé, ses deux voisins immédiats, et
les événements de décision d'approbation liés à son ticket (pour le dossier
d'une décision, `approbations.json` contient l'événement prouvé lui-même, A-2).
Les fichiers du répertoire que `dossier.json` ne déclare pas (le fichier
`attendu.json` des vecteurs, par exemple) sont ignorés par le vérificateur : ni
vérifiés, ni exploités. Les pièces fournies à part (E-6) et un second manifeste
(continuité, P-5) ne sont pas des parties du dossier : ce sont des entrées
supplémentaires de la ligne de commande du vérificateur, fixées par CT-6. Son
index est `dossier.json` :

<!-- schema: dossier -->
```json
{
  "version": 0,
  "event": {
    "seq": 4,
    "hash": "0x471dab56146ae2e4c678120af7faf5eed7b1f8e5db3657226de97614bde4dc00"
  },
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "generated_at": "2026-11-04T09:15:00.000Z",
  "parts": [
    { "name": "evenement", "file": "evenement.json", "sha256": "0x389595f49b2f8576ac9c6784f5cdb4f4cfc5ff6841d154c36f0457246bd11115", "present": true, "reason_if_absent": null },
    { "name": "voisins", "file": "voisins.json", "sha256": "0xe8f1b441393b1c743d162d69dc5406a240ed43431644321653d33e3bf78bb7b8", "present": true, "reason_if_absent": null },
    { "name": "chemin", "file": "chemin.json", "sha256": "0x128b24e022caccbfb5398e8dc6cbe2d4488fca71bfd066a358ccebcc5f85900b", "present": true, "reason_if_absent": null },
    { "name": "manifeste", "file": "manifeste.json", "sha256": "0x2ba05975e6ce3c0dce6f44107a1406bc4389fdaddeb5d7ad2787c175b0baae2a", "present": true, "reason_if_absent": null },
    { "name": "manifeste_sig", "file": "manifeste.sig", "sha256": "0xc65e38f9dd1853e0989934335095ef543163e61c46da8b54b6986420de5d9251", "present": true, "reason_if_absent": null },
    { "name": "cles", "file": "cles.json", "sha256": "0xd3832a43940191a60512937c61900c0b1a00299e5bb7177765d744bfd25c377f", "present": true, "reason_if_absent": null },
    { "name": "approbations", "file": "approbations.json", "sha256": "0xa9b7effadb2793db2a5bc0ae8e4f9f7181aadcd9510860ef69071437da4341ba", "present": true, "reason_if_absent": null },
    { "name": "jeton_rfc3161", "file": "jeton-rfc3161.der", "sha256": null, "present": false, "reason_if_absent": "hors périmètre CT-1" },
    { "name": "preuve_ots", "file": "preuve.ots", "sha256": null, "present": false, "reason_if_absent": "hors périmètre CT-1" },
    { "name": "registre", "file": "registre.json", "sha256": null, "present": false, "reason_if_absent": "hors périmètre CT-1" },
    { "name": "certificat_commit", "file": "certificat-commit.json", "sha256": null, "present": false, "reason_if_absent": "hors périmètre CT-1" },
    { "name": "validateurs", "file": "validateurs.json", "sha256": null, "present": false, "reason_if_absent": "hors périmètre CT-1" }
  ]
}
```

Les douze parties sont toujours déclarées, dans cet ordre. `sha256` est le
SHA-256 des octets du fichier tel qu'il est dans le répertoire (D-2), ce qui
fige le dossier : la mise en forme des fichiers JSON du dossier est libre, mais
elle ne doit plus changer une fois l'index écrit. Les SHA-256 ci-dessus sont ceux
des fichiers écrits par `JSON.stringify(objet, null, 2)` suivi d'un saut de
ligne, l'implémentation de référence des vecteurs. Une partie absente a
`sha256: null`, `present: false` et une raison qui est une chaîne non vide
au sens de la section 3 (révision 0.5 : une raison faite de blancs met D-2
en échec, la chaîne vide met D-1 en échec par le schéma). Les cinq dernières
parties sont réservées à CT-5 (jeton RFC 3161, preuve OpenTimestamps) et CT-4
(reçu de la transaction du registre, certificat de commit du bloc, jeu de
validateurs) ; dans les vecteurs de CT-1 elles sont absentes avec la raison
« hors périmètre CT-1 ». Les six premières sont toujours présentes ;
`approbations.json` est absent, avec la raison « aucune approbation liée »,
quand `approval` de l'événement prouvé vaut `null`. Révision 0.5 : cette
raison est exigée à l'identique (A-1) ; `approval` nul avec la partie
présente, ou absente sous une autre raison, met A-1 en échec.

Révision 0.3 : une **treizième partie facultative**, `points_de_controle`
(`points-de-controle.json`, section 11.2), peut suivre les douze, toujours en
treizième position, présente avec son SHA-256 ou absente avec une raison
(« aucun point de contrôle », par exemple). Un index à douze parties reste
valide : les dossiers produits avant la révision 0.3 et ceux dont
l'exportateur ne connaît pas la partie ne changent pas de verdict (K-1 à
K-9 ne sont pas exécutées et ne figurent pas au rapport, CT-6 EX-5.7). Avec la
partie, l'index du dossier de référence ci-dessus reçoit la ligne suivante après
`validateurs`, tout le reste étant inchangé (`generated_at` compris) :

```json
{"name": "points_de_controle", "file": "points-de-controle.json", "sha256": "0xe9340e56c7c7ad6d7b1e168ad1e5d8616f3aa6dfc31e46a49860c89f38460a05", "present": true, "reason_if_absent": null}
```

et, quand l'exportateur déclare la partie sans la fournir :

```json
{"name": "points_de_controle", "file": "points-de-controle.json", "sha256": null, "present": false, "reason_if_absent": "aucun point de contrôle"}
```

Le schéma `dossier-v0.schema.json` admet les deux formes de l'index (douze
parties exactement, ou treize dont la treizième est `points_de_controle`) ;
un index à quatorze parties, ou dont la treizième porte un autre nom ou un
autre fichier, est invalide (D-1).

Révision 0.4 : une **quatorzième partie facultative**,
`attestation_perimetre` (`attestation-perimetre.json`, section 11.2), peut
suivre les treize, toujours en quatorzième position ; elle n'est déclarée
que si la treizième (`points_de_controle`) l'est aussi, présente ou absente
avec sa raison. La quatorzième est présente avec son SHA-256, ou absente
avec une raison (« aucune attestation de périmètre », par exemple). Un index
à douze ou treize parties reste valide, et les dossiers produits avant la
révision 0.4 ne changent pas de verdict : AT-1 à AT-7 n'y sont pas
exécutées et ne figurent pas au rapport (CT-6 EX-5.10). La phrase du
paragraphe précédent sur l'index à quatorze parties se lit désormais ainsi :
un index à quinze parties, ou dont la treizième n'est pas
`points_de_controle`, ou dont la quatorzième porte un autre nom que
`attestation_perimetre` ou un autre fichier que
`attestation-perimetre.json`, est invalide (D-1). Avec les deux parties
facultatives, l'index du dossier de référence ci-dessus reçoit, après la
ligne `points_de_controle` de la révision 0.3, la ligne suivante, tout le
reste étant inchangé :

```json
{"name": "attestation_perimetre", "file": "attestation-perimetre.json", "sha256": "0x08c7b70e7b757bebc9137210446eabb60032c38f8d7bc2434da2df97cb423072", "present": true, "reason_if_absent": null}
```

Sans point de contrôle, la treizième ligne est celle de la révision 0.3 qui
déclare la partie absente (« aucun point de contrôle ») ; quand l'exportateur
déclare l'attestation sans la fournir :

```json
{"name": "attestation_perimetre", "file": "attestation-perimetre.json", "sha256": null, "present": false, "reason_if_absent": "aucune attestation de périmètre"}
```

Le schéma `dossier-v0.schema.json` admet les trois formes de l'index (douze,
treize ou quatorze parties, `oneOf` de trois tuples) ; les cinquante dossiers
de CT-1 et les soixante-huit de CT-6 publiés avant la révision restent
valides contre lui.

### 11.2 Fichiers

| Fichier | Schéma | Contenu |
|---|---|---|
| `dossier.json` | `dossier-v0.schema.json` | L'index ci-dessus. |
| `evenement.json` | `evenement-v0.schema.json` | L'événement prouvé, complet. |
| `voisins.json` | `dossier-v0.schema.json#/$defs/voisins` | `{ "version": 0, "previous": événement ou null, "next": événement ou null }`. `previous` est `null` si et seulement si `seq = 1` ; `next` est `null` si l'événement est le dernier connu du journal au moment de l'export. |
| `chemin.json` | `#/$defs/chemin` | Preuve d'inclusion (section 9.3). `leaf_index = seq − first_seq` du manifeste. |
| `manifeste.json` | `manifeste-v0.schema.json` | Le manifeste de la période qui contient l'événement. |
| `manifeste.sig` | `#/$defs/manifeste_sig` | Signature du manifeste (section 10.2). JSON malgré son extension. |
| `cles.json` | `#/$defs/cles` | `{ "version": 0, "org_id", "journal_id", "keys": [ { "key_id", "algorithm": "ed25519", "public_key", "valid_from", "valid_to", "source" } ] }`. Toutes les clés nommées par les événements et le manifeste du dossier y figurent. `org_id` et `journal_id` sont ceux de l'événement prouvé ; `key_id` et `public_key` sont uniques dans `keys` (deux entrées de même identifiant, ou deux identifiants pour une même clé publique, rendent le fichier inexploitable : E-8) ; `valid_to`, s'il n'est pas `null`, est ≥ `valid_from`. `valid_from` et `valid_to` (nullable) sont la période de validité **telle qu'annoncée** : `source` nomme d'où l'exportateur la tient (registre CT-4, événement de rotation, onboarding, vecteurs), et le vérificateur ne peut pas la prouver par lui-même sans `registre.json` ; pour une clé introduite par une rotation du journal, elle est fixée par la section 8, règle 3. |
| `approbations.json` | `#/$defs/approbations` | `{ "version": 0, "ticket", "request_hash", "approver_set": { "threshold": { "required", "size" }, "members": [adresses], "source" }, "events": [événements de décision complets] }`. Le jeu déclaré et sa source ; les événements `noortrace.approbation.decision` du ticket. `source` est un texte libre (1 à 256 caractères) qui dit d'où vient le jeu (`CuratorSet` lu à telle hauteur, vecteurs) ; il entre dans le SHA-256 du fichier, d'où l'exemple complet ci-dessous. |
| `jeton-rfc3161.der` | CT-6 §9 | Jeton d'horodatage qualifié sur `periodHash` (section 10.2), produit par CT-5. |
| `preuve.ots` | CT-6 §10 | Preuve OpenTimestamps de `periodHash`, produite par CT-5. |
| `registre.json` | `registre-v0.schema.json` (CT-6 §11.2.1) | Entrées des transactions prouvées (inscription de clé, `anchor`, `submitPeriod`) : en-tête et tous les reçus de leur bloc, index du reçu et du journal prouvés ; aucune valeur d'état. Produit par CT-4. |
| `certificat-commit.json` | `registre-v0.schema.json#/$defs/certificat_commit` (CT-6 §11.2.2) | Un certificat de commit (`noor_getCommitCertificate`) par bloc nommé dans `registre.json`. Produit par CT-4. |
| `validateurs.json` | `validateurs-v0.schema.json` (CT-6 §11.2.3) | Jeux de validateurs déclarés, avec leurs hauteurs de validité. Produit par CT-4. |
| `points-de-controle.json` | `#/$defs/points_de_controle` | (révision 0.3, facultative) `{ "version": 0, "checkpoint", "checkpoint_hash", "consistency", "anchors" }`. `checkpoint` : un point de contrôle (section 10.5) de `tree_size` strictement supérieur à `leaf_index` de `chemin.json`, choisi par l'exportateur dans cet ordre de préférence (révision 0.3 précisée avec CT-5 révision 0.2, EX-10.2) : un point qui porte un jeton RFC 3161, à défaut une preuve `.ots` complète, à défaut une ancre au registre, à défaut un point sans ancre ; à rang égal le plus petit `tree_size`, puis le premier de la série (plus petit `checkpoint_ts`) ; le vérificateur accepte tout point qui couvre l'événement (K-4) ; `checkpoint_hash` : son `checkpointHash` (section 10.6), recalculé par le vérificateur ; `consistency` : la preuve de cohérence de la section 10.7, `{ "version": 0, "first_size" = tree_size, "second_size" = count du manifeste, "first_root" = root du point, "second_root" = root du manifeste, "path" }`, vide si `tree_size = count` ; `anchors` : `rfc3161` (`{ "token" }`, `TimeStampToken` DER en base64 dont le `messageImprint` est (SHA-256, `checkpoint_hash`)), `registry` (référence de l'ancre du point au registre : `chain_id`, `contract`, `fingerprint = keccak256(org_id ‖ journal_id ‖ checkpoint_hash)`, `doc_type`, `block_number`, `block_hash`, `transaction_hash`, `log_index` ; entiers de la section 3, non les quantités hexadécimales de `registre.json`), `ots` (`{ "proof" }`, fichier `.ots` en base64 sur `P_K ‖ C_K`) ; chaque ancre non fournie vaut `null`. Une seule disposition : le jeton et la preuve sont embarqués en base64 (section 3) plutôt que placés dans des fichiers séparés, pour que la partie n'en fasse qu'une (un SHA-256 dans l'index, D-2) et que les parties v0 restent douze. La preuve d'inclusion de la transaction du registre (en-tête, reçus, certificat de commit) n'est pas dans cette partie : CT-6 (révision 0.2) fixe comment `registre.json` et `certificat-commit.json` la portent (vérification K-8) ; sans elle, la référence `registry` est déclarative. Le point est produit par CT-2 (révision 0.4, 12.10) ; ses ancres par CT-5 (jeton, preuve) et CT-4 (référence au registre). Pour la référence au registre : le composant d'ancrage de CT-5 décide quand l'ancre du point part (CT-5 EX-4.6, EX-9.3) et l'envoie avec la clé de chaîne de CT-2 ; CT-4 fixe la transaction, la conduite d'envoi (§8.6) et la capture (§9.4) ; l'exportateur lit la référence dans l'index de capture de CT-4 (CT-5 EX-10.3). |
| `attestation-perimetre.json` | `#/$defs/attestation_perimetre` | (révision 0.4, facultative) `{ "version": 0, "signed", "approver_set", "inscription" }`. `signed` : l'attestation signée de CT-7 (EX-7.9 ; `attestation-perimetre-v0.schema.json#/$defs/attestation_signee`) : l'attestation `P`, son condensé `digest` et ses signatures `{ "address", "signature" }`. `approver_set` : le jeu d'approbateurs auquel les signataires sont comparés, de même forme que celui de `approbations.json` (`threshold`, `members`, `source`), déclaratif, lu par l'exportateur dans le `CuratorSet` de l'organisation à la date des signatures. `inscription` : `null`, ou `{ "event", "policy_document" }` : l'événement `noortrace.journal.politique` complet qui inscrit l'attestation au journal (CT-7 EX-7.10), et les octets du document d'ensemble de politique dont il annonce le SHA-256, en base64 (section 3 ; au plus 2 097 152 octets décodés). L'attestation vaut pour l'événement prouvé quand sa validité couvre son `ts` et que son inscription le précède (CT-7 EX-7.13). Condensé et signature, fixés par CT-7 EX-7.6 et reproduits ici à l'identique (en cas d'écart, CT-7 fait foi) : `P_P` = octets UTF-8 de `"noortrace/attestation-perimetre/v0\n"` = `6e6f6f7274726163652f6174746573746174696f6e2d706572696d657472652f76300a` (35 octets) ; `D_P = keccak256(P_P ‖ JCS(P))`, `JCS` de la section 4 ; chaque signature est une signature EIP-191 de `D_P`, exactement comme celle de `D_A` en section 6.3 (`M = keccak256("\x19Ethereum Signed Message:\n32" ‖ D_P)`). Produite par l'exportateur à partir de l'attestation signée que le client remet (CT-7 §7.4). |

Exemple de `cles.json` du dossier de référence :

<!-- schema: cles -->
```json
{
  "version": 0,
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "keys": [
    {
      "key_id": "rec-test-01",
      "algorithm": "ed25519",
      "public_key": "0xe2116fdce7f27ff208971b6c821f9691a4a9a29bc407224eaf0c4b60c1174045",
      "valid_from": "2026-11-01T00:00:00.000Z",
      "valid_to": "2026-11-03T13:59:59.999Z",
      "source": "vecteurs CT-1"
    },
    {
      "key_id": "rec-test-02",
      "algorithm": "ed25519",
      "public_key": "0xfd08757fa4798c3c8757bbf5a0db49580cbcb80075ddb30f13f881b0f47aacb3",
      "valid_from": "2026-11-03T13:59:59.999Z",
      "valid_to": null,
      "source": "vecteurs CT-1"
    }
  ]
}
```

Exemple de `approbations.json` du même dossier (la décision seq 3 de l'annexe A,
complète ; son SHA-256 est celui que `dossier.json` de la section 11.1 déclare) :

<!-- schema: approbations -->
```json
{
  "version": 0,
  "ticket": "apr-1192",
  "request_hash": "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0",
  "approver_set": {
    "threshold": {
      "required": 2,
      "size": 3
    },
    "members": [
      "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
      "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
      "0x90f79bf6eb2c4f870365e785982e1f101e93b906"
    ],
    "source": "comptes Hardhat 1 à 3 (vecteurs CT-1)"
  },
  "events": [
    {
      "version": 0,
      "seq": 3,
      "ts": "2026-11-03T13:52:40.511Z",
      "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
      "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
      "recorder_key_id": "rec-test-01",
      "prev_hash": "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0",
      "delegation": {
        "launched_by": "u.martin@assureur-demo.example",
        "on_behalf_of": "service-sinistres",
        "scope": "sinistres:lecture,paiement",
        "run_id": "run-2026-11-03-0142"
      },
      "code": {
        "model": "fournisseur/modele@2026-09",
        "prompt_version": "0xb71552443a0b6e9793dd337ab10d057b354013fba35c2c82fdbdfb6df99d6b58",
        "policy_version": "2026-11-01",
        "recorder": "0.1.0"
      },
      "intent": null,
      "policy": {
        "rule": null,
        "decision": "sans_objet",
        "ticket": "apr-1192",
        "redaction": null
      },
      "approval": {
        "decision": "approuve",
        "ticket": "apr-1192",
        "request_hash": "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0",
        "threshold": {
          "required": 2,
          "size": 3
        },
        "approvers": [
          "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
          "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
        ],
        "signatures": [
          "0x9b56cadb515c1fc18cc37f5b85bc78be8c916daef1ef9017fb3067f19dbcc8585ae2b338117e554f3ec7faa77bc615c82a17a695a4f76295383d9c931d2648a01b",
          "0xed53b07b60869c24a79d2f3db4729bdbc7ff581b1540e19e188f15ffed99d73f1f69b4e247299dcaecf9d69ad3487c313cd48fc1a7d7874f0a55a27330c074151b"
        ],
        "at": "2026-11-03T13:52:40.511Z",
        "reason": "Pièces validées"
      },
      "execution": {
        "tool": "noortrace.approbation.decision",
        "arguments": {
          "sha256": "0xc9b9e6f3ebf13147b98aa59a238979c3dc629b1b6d2ba3f623ea5f122df2a0bb",
          "length": 287,
          "redacted": false,
          "value": {
            "decision": "approuve",
            "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
            "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
            "request_hash": "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0",
            "ticket": "apr-1192"
          }
        },
        "status": "executee",
        "result": null,
        "duration_ms": null,
        "is_error": null
      },
      "effects": [],
      "context": [],
      "hash": "0xadeb42cb3a4557effbf1bf2dd0a973a1e74563cd39fbb747202d6a4a0f5ad832",
      "sig": "0x5ba332ccd1a5eaeebd119c0a353f9ee474338edeb07c11584d00cb7145c222a9f2a3e5a792f2e7d71588aeac7543d5d7f07ea39002db3d8b6f6c425972a23006"
    }
  ]
}
```

Exemple de `points-de-controle.json` (révision 0.3) du dossier de référence
(seq 4, `leaf_index = 3`) : le point `K2` de la section 10.8 (`tree_size = 4`,
premier point qui couvre la feuille 3), la preuve `PROOF(4, D[5])` et, pour
ancre, un jeton RFC 3161 sur `checkpointHash` produit par l'autorité
d'horodatage de test de CT-6 (`spec/vecteurs/ct-6/rfc3161/cles`, clés
publiques, sans valeur hors des tests ; RSA-3072, politique
`1.3.6.1.4.1.99999.1.1`, `genTime` `2026-11-03T13:53:02Z`, précision 1 s,
numéro de série 1001, nonce de la section 13, certificat de l'unité inclus
comme l'exige CT-6 EX-13.1). Les ancres au registre et OpenTimestamps ne sont
pas fournies (`null`). Le fichier est écrit par
`JSON.stringify(objet, null, 2)` suivi d'un saut de ligne, comme les autres
parties ; son SHA-256,
`0xe9340e56c7c7ad6d7b1e168ad1e5d8616f3aa6dfc31e46a49860c89f38460a05`, est celui
que la ligne de la section 11.1 déclare.

<!-- schema: points_de_controle -->
```json
{
  "version": 0,
  "checkpoint": {
    "version": 0,
    "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
    "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
    "period_start": 1793710800,
    "tree_size": 4,
    "root": "0x22264c23c7f8fea323dd1998376576e0fa4d14c67dc577dc7a01e5ae9c2e4cf6",
    "last_seq": 4,
    "last_hash": "0x471dab56146ae2e4c678120af7faf5eed7b1f8e5db3657226de97614bde4dc00",
    "checkpoint_ts": "2026-11-03T13:53:00.000Z",
    "prev_checkpoint_hash": "0xfbc4715789d5bfeec5b3a0b44e26d13236a726950e92e03a2fce8c6f7b4284f4",
    "key_id": "rec-test-01",
    "sig": "0x29f6f3f6463ecba15185a160d923033e48d4c15f97f747105894b0dd49a3e021b489a9b6591416fcc71f68e174a251d9cf790fcbac39b6fdc74fd6a61f49870f"
  },
  "checkpoint_hash": "0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff",
  "consistency": {
    "version": 0,
    "first_size": 4,
    "second_size": 5,
    "first_root": "0x22264c23c7f8fea323dd1998376576e0fa4d14c67dc577dc7a01e5ae9c2e4cf6",
    "second_root": "0x6782bad9bd4717caf61b261a0a7f86fa9263f4b5b76c1d80d4c3bfbe0512ed06",
    "path": [
      "0xa93b6b900d821b68a351fb3e8e986f8298a21254f1c348f108843f7ede2f1ec0"
    ]
  },
  "anchors": {
    "rfc3161": {
      "token": "MIIINAYJKoZIhvcNAQcCoIIIJTCCCCECAQMxDTALBglghkgBZQMEAgEwgccGCyqGSIb3DQEJEAEEoIG3BIG0MIGxAgEBBgorBgEEAYaNHwEBMDEwDQYJYIZIAWUDBAIBBQAEIGqOA1q5uQk3pbDUERhWfJUvPOSciVuBY2q3C1FiU+b/AgID6RgPMjAyNjExMDMxMzUzMDJaMAMCAQECCHSm9JeUIUEeoEmkRzBFMQswCQYDVQQGEwJDSDEbMBkGA1UECgwSTk9PUlRSQUNFIHZlY3RldXJzMRkwFwYDVQQDDBBUU0EgZGUgdGVzdCBDVC02oIIEcjCCBG4wggLWoAMCAQICAQIwDQYJKoZIhvcNAQELBQAwRDELMAkGA1UEBhMCQ0gxGzAZBgNVBAoMEk5PT1JUUkFDRSB2ZWN0ZXVyczEYMBYGA1UEAwwPQUMgZGUgdGVzdCBDVC02MB4XDTI2MDYwMTAwMDAwMFoXDTI3MDYwMTAwMDAwMFowRTELMAkGA1UEBhMCQ0gxGzAZBgNVBAoMEk5PT1JUUkFDRSB2ZWN0ZXVyczEZMBcGA1UEAwwQVFNBIGRlIHRlc3QgQ1QtNjCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGBANqw2sqDHnfUcwAjebW4gf/nTBnpqQrr7+tTWWi0OVuuKUHuW6uPpyKzTjTOmFt/cDnAYrww6IwWDLYX/F6od/qDz/Qec15QpuL73qfr63eU8dJqEAOgtaCTzB7f4Sy6cPi9DqYnhfDFPA/a7OR04ZsT2vSuVAi+upbtZV8eq9s7xtXugWerg44GMGcCJYznRtA8NrUuAcXdgFknS1qDKVViPGzf0bOe6do5idou5rSDAvn9VKFxwpljqZK/YJBabyg9lXPXEltyuUmd85KmapeLPef9xYYvLW4CimIFTxvUWZ/WlN8klS7U6Zgy1+ucTA8mevmzXxMikMtYPN060i70tRxRIDO2bQsL5xO0K881JkgkaLx34ycZ+gMzMxGTbCm2ESDUIG7PnLFW6hLHzIkxWvjp+fyIbAsRRj2TuZK5MIfJB8sy/w3NVbcCFKAGm4qH+npzy//8tWCrqLKKIa2O9Whi0EkgMmbMbwTnqF4ONvNQiH2pcbpBHjdhKSATpQIDAQABo2owaDAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUHAwgwHQYDVR0OBBYEFELg6KaAwgf9L7GxVCxQnxzZ8oqTMB8GA1UdIwQYMBaAFOWYQz/533+Z5pdz2xPeP7Dek5haMA0GCSqGSIb3DQEBCwUAA4IBgQCRb/3NoC1+dyvORRAAwJ2wtFtffwCRyO8WRbI8bYqnziyye2WBC4uvGRDG8ruzPgVLm0bDUAIUPgKFLU/lMD/R6Vnh5OD6G5NgQrhpGB4GeAL2XjWIzBtWO0IRl/8XDTkRfXKQO1lcsDxG44Dn8AC9+NDputiV/OYgTV6cUtNQfR5hkIIEE5vqXlEDaotKLm9rgZLrAXWGBTZq4kHdjevIMGQ5pNMNWMQWa1OqEWc2i6FA+/NdrOOfowBRz8r2ncp0djyrZTSUFDxpHjvap5oHNEYs23bUaRLlWleaxLMeMStSN+nLeB1wxWAigyqEnGfcib0Xa7whTfjRzVHH+jYhnaIacgrld8i/yGfMnCzJBXBoiEPD4A/zLl2vSSXdUP+nDYkqBoxHGHUtoX2Bpa5R0+jLYkZlUetdt3GBo2ja1HSVUrvmbXkNsmeqmDFe9jNuUIeG/S8gYP6PA/mlblS4nA2YSENJF+T0FU+NHa+2ARo+ARycP8udcZ1kzXR7fu0xggLLMIICxwIBATBJMEQxCzAJBgNVBAYTAkNIMRswGQYDVQQKDBJOT09SVFJBQ0UgdmVjdGV1cnMxGDAWBgNVBAMMD0FDIGRlIHRlc3QgQ1QtNgIBAjALBglghkgBZQMEAgGggdYwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMC8GCSqGSIb3DQEJBDEiBCBoNpAsCXTThTc1WajfFdfzug/fS2egEZGc3mweIFU3eTCBhgYLKoZIhvcNAQkQAi8xdzB1MHMwcQQgAFn6h7SwJDKrPCy+26uu/g5LSDk1KSE4XG+x3xA1w6kwTTBIpEYwRDELMAkGA1UEBhMCQ0gxGzAZBgNVBAoMEk5PT1JUUkFDRSB2ZWN0ZXVyczEYMBYGA1UEAwwPQUMgZGUgdGVzdCBDVC02AgECMA0GCSqGSIb3DQEBCwUABIIBgE3VDRv40oAM0/RJNRiKOBjgKpK7/b8jS/wwJ94RLzVwWeAAuITHtIhtd6oQD2hRARcfrvoiZdxx3UY5CURKWpNzOxBLgiGkSGwAuQZyf9Se5F1EkCEQrGR8AawmkIqPJtt6s8ug0qCS+HQN9KL0Cev4v37oSfyWglHA0BXTuOalbYVZKQ0EBUDGSecK5YiwjciTt0geHn60CONXRLxy1HCOMzeJAE9vMwYXEssje+BhihE2vmW83jJ+FmC2t3wzC10tSIdOPJfkWB/CdOHFkyjZlsVHJNYeE/oqIdPEXBBs285D+zsm24Of9RyREw4C4P++wbare48ovo4UWjeseaNqKz8whjWjN0PyrjZaUTBhGKE//H78PhhymkJmUVujRwVpt+IxSjpTXCMJb7/HLxDejfq+wjaevyFAOa+Jd2vEhnvwVopsDm937Y7NU+EoXe3La5KUrK39AFwDt0MjRXQgVVOAgHuvCqriR+Bn8PEqq2i8EfAV6e+lvNwdHREYkA=="
    },
    "registry": null,
    "ots": null
  }
}
```

Le jeton décodé fait 2104 octets (SHA-256
`0x0a7cd7a11ffdea5b7ec14f0e9af35588bf8fdfa7fb70ac9b82b6be2d0a389f91`) ; il
passe T-1 à T-10 de CT-6 avec le fichier d'ancres de test
`spec/vecteurs/ct-6/ancres/ancres-test.json` (T-11 non exécutée : autorité
non déclarée qualifiée), ce qui donne `upper_bound = 2026-11-03T13:53:03Z` ;
et, une fois le base64 décodé dans un fichier, `openssl ts -verify -digest
6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff -token_in -in
<fichier> -CAfile ac-test.pem -untrusted tsa-test.pem` rend « Verification:
OK ». La même partie avec les trois ancres à `null` (point et preuve seuls)
est valide aussi ; son SHA-256 est
`0x1c10718bce466f0f8bd31501209f7dcabd675d9c83b0eb0c81e20a1b5b86aa65`.

Forme d'une référence `registry` (valeurs illustratives : identifiant de
chaîne du réseau de développement de CT-4, adresse, bloc et transaction à
zéro ; aucune transaction de ce nom n'existe), avec l'empreinte et le
`docType` que le point `K2` recevrait :

```json
{
  "chain_id": 2124,
  "contract": "0x0000000000000000000000000000000000000000",
  "fingerprint": "0x7f721a4526c614882ff41ac33792c6d05fa7fb6dd98bc1c369d0e277029f4e44",
  "doc_type": "0x72c486c933f8fb8fef2c726539023e8fd80113cc0ca89e3fdf1314d553932178",
  "block_number": 0,
  "block_hash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "transaction_hash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "log_index": 0
}
```

`doc_type` est `keccak256(UTF-8("noortrace/point-de-controle/v0"))`, libellé
que CT-4 §6.4 inscrit dans sa table en révision 0.3 ; `fingerprint` est
`keccak256(org_id ‖ journal_id ‖ checkpoint_hash)` sur 96 octets, comme en
section 10.4.

Exemple de `attestation-perimetre.json` (révision 0.4) du dossier de
référence (seq 4 de `journal-principal`) : l'attestation de l'exemple de
CT-7 §7.1, qui couvre ce journal du 1er novembre 2026 au 31 janvier 2027,
signée par les comptes Hardhat 1 et 2, le jeu des trois comptes au seuil de
deux, et sans inscription, puisque le journal de l'exemple de référence n'a
pas d'événement de politique. Le fichier est écrit par
`JSON.stringify(objet, null, 2)` suivi d'un saut de ligne, comme les autres
parties ; il fait 5 443 octets, et son SHA-256,
`0x08c7b70e7b757bebc9137210446eabb60032c38f8d7bc2434da2df97cb423072`, est
celui que la ligne de la section 11.1 déclare. AT-1 à AT-5 réussissent ;
AT-6 et AT-7 ne sont pas exécutées (partie absente : `inscription` vaut
`null`).

<!-- schema: attestation_perimetre -->
```json
{
  "version": 0,
  "signed": {
    "version": 0,
    "attestation": {
      "version": 0,
      "org": {
        "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
        "slug": "assureur-demo",
        "name": "Assureur démo SA"
      },
      "journals": [
        {
          "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
          "name": "journal-principal"
        },
        {
          "journal_id": "0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164",
          "name": "journal-sinistres"
        }
      ],
      "validity": {
        "from": "2026-11-01T00:00:00.000Z",
        "until": "2027-01-31T23:59:59.999Z"
      },
      "issued_at": "2026-10-30T16:00:00.000Z",
      "prepared_by": {
        "identity": "oidc https://idp.assureur-demo.example admin-agents",
        "function": "administrateur de la plate-forme d'agents"
      },
      "agents": [
        {
          "agent_id": "agent-sinistres",
          "journal_id": "0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164",
          "host": "hote-agents-01",
          "framework": "service Python, SDK NOORTRACE 0.1",
          "capture_channels": [
            "mandataire_mcp",
            "passerelle"
          ],
          "notes": null
        },
        {
          "agent_id": "agent-principal",
          "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
          "host": "hote-agents-02",
          "framework": "hôte MCP de bureau",
          "capture_channels": [
            "mandataire_mcp",
            "icap"
          ],
          "notes": "requêtes de modèle vues par le mandataire HTTPS de l'organisation"
        }
      ],
      "tools_via_proxy_only": [
        {
          "server_alias": "sap",
          "tools": [
            "*"
          ],
          "enforcement": "seul l'hôte de l'enregistreur joint le serveur d'outils SAP (règle de sortie 12)"
        },
        {
          "server_alias": "crm",
          "tools": [
            "claims.get"
          ],
          "enforcement": "jeton du serveur CRM détenu par l'enregistreur seul (règle de sortie 13)"
        }
      ],
      "egress": {
        "default_policy": "refus_par_defaut",
        "rules_sha256": "0xf36e414b01b7813795a3220703368246d2904119c701835cfbef527c2bfb23ae",
        "rules_format": "export texte du pare-feu",
        "summary": "Refus par défaut. Les hôtes d'agents ne joignent que l'enregistreur ; seul l'hôte de l'enregistreur joint les fournisseurs de modèle et les serveurs d'outils ; les refus sont journalisés au pare-feu.",
        "allowed_destinations": [
          {
            "name": "fournisseurs de modèle",
            "via": "enregistreur",
            "description": "route /v1/messages de la passerelle"
          },
          {
            "name": "serveurs d'outils SAP et CRM",
            "via": "enregistreur",
            "description": "frontal MCP de l'enregistreur"
          },
          {
            "name": "relais de messagerie interne",
            "via": "direct",
            "description": "envoi de courriels hors capture, déclaré dans not_captured"
          }
        ]
      },
      "gateway_credentials": [
        {
          "route": "/v1/messages",
          "provider_label": "fournisseur",
          "secret_ref": {
            "file": "/run/secrets/cle-fournisseur"
          }
        }
      ],
      "not_captured": [
        {
          "channel": "relais de messagerie interne",
          "description": "Un courriel envoyé par le relais SMTP sans passer par l'outil mail.send n'est pas journalisé par l'enregistreur.",
          "compensating_control": "journal du relais SMTP conservé un an"
        }
      ],
      "signatories": [
        {
          "name": "Approbateur 1",
          "function": "responsable des sinistres",
          "address": "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
        },
        {
          "name": "Approbateur 2",
          "function": "responsable de la conformité",
          "address": "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
        }
      ],
      "declaration": "Nous déclarons qu'à notre connaissance, pendant la période de validité, les agents de l'inventaire n'atteignent leurs outils et leurs modèles que par les canaux de capture indiqués, sous les règles de sortie dont l'empreinte est donnée, sauf les cas déclarés non capturés."
    },
    "digest": "0x4481a2e47712539c4ca50f2eea3d6062ec11a70d497c153c1a6f707606657cfd",
    "signatures": [
      {
        "address": "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
        "signature": "0x77cd5463cb88d5e9327bc0f31aecde620267a3a2267efd3cbf18839a57955af1793571375853490a4d494f5eaf28a90812ac70c8fae00d18a7d1edb372ee44f11c"
      },
      {
        "address": "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
        "signature": "0x7d80f09897a9661ecd568bd94ccd75d0b53381566aa77c108b28cafa6b6bdc617ad35c56e5976232b50568f40b3901bb7d19d5e8be3d14bccd76c1b283e5f26f1c"
      }
    ]
  },
  "approver_set": {
    "threshold": {
      "required": 2,
      "size": 3
    },
    "members": [
      "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
      "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc",
      "0x90f79bf6eb2c4f870365e785982e1f101e93b906"
    ],
    "source": "comptes Hardhat 1 à 3 (vecteurs CT-1)"
  },
  "inscription": null
}
```

Avec l'inscription, `inscription` porte l'événement de politique et son
document ; l'exemple complet est celui du journal rejoué de CT-7 §7.5,
dossier `valide-seq-12-attestation-inscrite` des vecteurs (section 11.5),
dont la partie fait 7 359 octets, de SHA-256
`0x4e3f9bd1cbf51471154dab29848742103c619518fb962fc93869c26304c8a120` :

```text
"inscription": {
  "event": { … l'événement seq 12 de CT-7 §7.5, hash 0x5aac251a7fa898317e6fd40eae4594234960cf682e4a182cf2de0a9f65b0ef90 … },
  "policy_document": "eyJwZXJpbWV0ZXIiOnsiYXR0ZXN0YXRpb25fZGlnZXN0IjoiMHg0NDgxYTJlNDc3MTI1MzljNGNhNTBmMmVlYTNkNjA2MmVjMTFhNzBkNDk3YzE1M2MxYTZmNzA3NjA2NjU3Y2ZkIn0sInZlcnNpb24iOiIyMDI2LTExLTA1In0="
}
```

### 11.3 Les huit contrôles de l'architecture

| N° | Contrôle de l'architecture | Pièces | Exécutable avec |
|---|---|---|---|
| 1 | Hachage canonique de l'événement et égalité avec `hash` | `evenement.json` | **CT-1** |
| 2 | Continuité de la chaîne avec les voisins fournis | `voisins.json` | **CT-1** |
| 3 | Recalcul du chemin de Merkle jusqu'à la racine | `chemin.json`, `manifeste.json` | **CT-1** |
| 4 | Signature du jeton RFC 3161 et égalité avec `periodHash` (section 10.2) | `jeton-rfc3161.der`, chaîne de certificats | CT-6 (jeton produit par CT-5) |
| 5 | Preuve OpenTimestamps contre les en-têtes Bitcoin | `preuve.ots`, en-têtes | CT-6 (preuve produite par CT-5) |
| 6 | Signature Ed25519 de l'enregistreur sur l'événement | `evenement.json`, `cles.json` | **CT-1** |
| 7 | Signatures des approbateurs et respect du seuil | `approbations.json` | **CT-1** |
| 8 | Inclusion de la transaction du registre dans un bloc certifié par un quorum | `registre.json`, `certificat-commit.json`, `validateurs.json` | CT-6 (parties produites par CT-4) |

Tant que 4, 5 et 8 ne sont pas exécutables, le verdict du vérificateur est
borné : « cet événement est bien formé, chaîné à ses voisins, inclus dans la
période close par ce manifeste signé par cette clé, et approuvé par ces
adresses » ; il ne dit rien sur la date ni sur l'ancre. Le vérificateur DOIT
énoncer cette borne dans sa sortie quand des parties sont absentes.

Révision 0.3 : quand la partie `points-de-controle.json` est présente, les
vérifications K-1 à K-9 de la section 11.4 s'ajoutent aux contrôles 2, 3, 4,
5, 6 et 8 (colonne « Contrôle de l'architecture ») ; les huit contrôles
restent huit. CT-6 (révision 0.2) fixe en un seul endroit dans quels contrôles
elles comptent, la raison de non-exécution quand la partie est absente, et la
proposition qu'elles ajoutent à l'énoncé : « couvert par un point de contrôle
horodaté au plus tard le … ; une réécriture postérieure à cet instant serait
détectée », dont la section 10.9 dit la portée exacte.

Révision 0.4 : quand la partie `attestation-perimetre.json` est présente,
les vérifications AT-1 à AT-7 de la section 11.4 s'exécutent ; elles
n'ajoutent rien aux huit contrôles, qui restent huit, et ne changent ni le
statut d'un contrôle ni la validité du dossier. CT-6 (révision 0.3) fixe en
un seul endroit leur rattachement aux contrôles 6 et 7, leurs raisons de
non-exécution, et la proposition qu'elles ajoutent à l'énoncé : « le
périmètre de capture est déclaré, non prouvé, par l'attestation … ». Une
attestation ne prouve jamais le périmètre (CT-7 section 7.8).

### 11.4 Contrôles du vérificateur, numérotés

Ce qu'un réviseur peut attendre, contrôle par contrôle. Un dossier est valide si
tous les contrôles exécutés passent **et** si chaque contrôle non exécuté l'est
pour une raison admise : partie absente avec raison dans l'index (A-2, A-3 et
A-4 quand `approval` est `null` et la partie déclarée absente avec la raison
« aucune approbation liée », révision 0.5 ; contrôles des parties réservées), ou événement
de demande hors du dossier (A-4). Un seul échec rend le dossier invalide ; un
contrôle non exécuté pour toute autre raison le rend invalide aussi, et le
vérificateur le dit à part des échecs. Un contrôle dont la pièce est absente
avec raison est « non exécuté », jamais « passé ».

Révision 0.4 : les vérifications AT-1 à AT-7 font exception à cette règle.
Une AT- en échec, ou non exécutée faute de prérequis, est signalée ; elle ne
rend pas le dossier invalide et ne change aucun autre contrôle (CT-6
EX-5.11). D-2 s'applique pourtant à la partie `attestation-perimetre.json`
comme à toute partie présente : un fichier dont le SHA-256 n'est pas celui
que l'index déclare met D-2 en échec et rend le dossier invalide, parce que
l'index n'est plus celui que l'exportateur a scellé ; ce n'est pas
l'attestation qui est jugée.

Une partie déclarée présente dont le fichier n'est pas un objet JSON (texte qui
n'est pas du JSON, littéral `null`, tableau, nombre) ou qui ne respecte pas son
schéma met en échec le contrôle qui porte la partie. La révision 0.5 remplace
la suite de ce paragraphe des versions 0.2 à 0.4, qui disait non exécutés
les contrôles dépendant d'une partie contraire à son schéma, alors que les
vecteurs de la section 11.5 publient des cascades où ils s'exécutent : les
règles qui suivent disent exactement ce que font les vecteurs, partie par
partie.

**Contrôle porteur.** Chaque partie a un contrôle porteur : `dossier.json`
→ D-1 ; `evenement.json` → E-1 ; `voisins.json` → C-1 pour son enveloppe
(ses deux événements sont des événements du dossier, soumis à E-1 à E-11) ;
`chemin.json` → M-2 ; `manifeste.json` → P-1 ; `manifeste.sig` → P-5 ;
`cles.json` → E-8 ; `approbations.json` → A-1 pour son enveloppe (les
événements de `events` sont soumis à E-1 à E-11) ;
`points-de-controle.json` → K-1 ; `attestation-perimetre.json` → AT-1.

**Partie inexploitable (révision 0.5).** Une partie déclarée présente est
inexploitable dans cinq cas :

- (a) le répertoire n'a pas de fichier ordinaire de ce nom : fichier absent,
  ou entrée qui est un répertoire, un lien symbolique ou tout autre objet que
  le vérificateur n'ouvre jamais. D-2 échoue, et le contrôle porteur n'est
  pas exécuté. Une telle entrée compte aussi comme absente pour une partie
  déclarée absente. Exception (révision 0.5) : A-1, qui juge aussi la
  déclaration de la partie dans l'index, échoue quand `approval` de
  l'événement prouvé est nul et que `approbations.json` est déclarée
  présente, que son fichier existe ou non (règle d'A-1 de la table) ; D-2
  échoue en plus ;
- (b) le fichier a plus d'octets que sa limite (ci-dessous) : il n'est pas
  lu, le contrôle porteur échoue, et D-2 ne compare pas son SHA-256, que la
  limite interdit de calculer (sauf `attestation-perimetre.json`, CT-6
  EX-4.15) ;
- (c) ses octets ne sont pas un texte JSON (section 3 : UTF-8 mal formé,
  marque d'ordre d'octets, syntaxe), ou le texte est plus profond que la
  borne de la section 4 (règle 7) : le contrôle porteur échoue ;
- (d) le texte JSON n'a pas de forme canonique (nombre non entier ou hors de
  l'intervalle sûr, clé en double, substitut isolé, section 4) : E-2 échoue,
  et le contrôle porteur n'est pas exécuté ;
- (e) le texte JSON n'est pas un objet (littéral `null`, tableau, nombre,
  chaîne, booléen) : le contrôle porteur échoue.

Dans ces cinq cas, tout contrôle qui lit la partie (table des lectures
ci-dessous) n'est pas exécuté, sans raison admise (`prerequis_en_echec` dans
le rapport de CT-6), sauf s'il échoue sur ce qu'il lit des autres parties :
l'échec l'emporte. Révision 0.5 : « ce qu'il lit des autres parties » est la
part de sa règle qui ne lit pas la partie inexploitable ; elle est évaluée,
et le contrôle échoue si elle ne tient pas ; sinon il n'est pas exécuté,
jamais réussi. Exemple : `evenement.json` réduit à `null`, manifeste d'une
période de 7 200 s et `cles.json` à `key_id` en double mettent en échec E-1,
E-8 (unicité des `key_id`, lue sans l'événement), P-1 (`period_end =
period_start + 3600`) et P-5 (`periodHash` recalculé différent de
`manifeste.sig.period_hash`) ; les autres contrôles qui lisent
`evenement.json` ne sont pas exécutés. CT-6 EX-5.15 applique la même règle. Le dossier est invalide. Le vérificateur ne reprend rien
d'une partie inexploitable dans son rapport (pas de `seq` ni de `hash` lus
dans l'index à la place de `evenement.json`). Exception :
`attestation-perimetre.json`, dont tout défaut des cas (b) à (e), forme
canonique comprise, est porté par AT-1 seule, sans changer aucun autre
contrôle ni le verdict (révision 0.4) ; au cas (a), D-2 échoue (le dossier
est invalide) et AT-1 échoue aussi, AT-1 n'ayant pas de raison de
non-exécution (CT-6 EX-5.12).

**Partie contraire à son schéma (révision 0.5).** Une partie qui est un
objet JSON mais ne respecte pas son schéma, ou les relations que son
contrôle porteur ajoute au schéma (par exemple `period_end = period_start +
3600` pour P-1), met le contrôle porteur en échec et **reste exploitable** :
tous les autres contrôles s'exécutent sur elle telle qu'elle est. Cascades
publiées : `invalide-e1-attestation-non-executee` (membre hors schéma dans
`evenement.json` : E-1, E-7, E-8, C-2, M-1), `invalide-echange-sans-reponse`
(E-1, E-3), `invalide-approbateur-double` (E-1, A-3), `invalide-racine-nulle`
(M-3, P-1, P-4), `invalide-hex-majuscules` (E-1 seul) et, dans les vecteurs
de CT-6, `invalide-p1-manifeste-membre-en-trop` (P-1, P-5, aucun contrôle
de CT-1 non exécuté hors A-4). Le hash d'un événement contraire à son schéma
est recalculé sur l'objet tel qu'il est, tous ses membres sauf `hash` et
`sig` (section 6.1), dès que sa forme canonique se calcule. Chaque relation
qu'un contrôle évalue (égalité, ordre, appartenance, recalcul) porte sur les
valeurs JSON lues ; une relation dont un terme est absent, n'a pas le type
JSON que le schéma lui donne (un `seq` qui est une chaîne, un `previous` qui
est un nombre) ou ne se calcule pas (le hash d'un voisin qui n'est pas un
objet, un horodatage qui n'est pas une date existante) n'est pas tenue, et
le contrôle qui l'évalue échoue. Une relation existentielle (« le voisin dont
le hash recalculé égale… ») n'est pas une égalité à tenir : un terme
incalculable fait seulement que l'objet n'est pas trouvé. Exemple : `evenement.json` dont `seq` est
la chaîne `"7"`, sans autre changement, met en échec D-1, E-1, E-7, E-8,
C-1, C-2, M-1, M-3, P-2 et A-2. Un `previous` ou un `next` qui n'est ni un
objet ni `null`, un élément de `events` qui n'est pas un objet, est un
événement qui n'est pas un objet : E-1 échoue pour lui, et E-2 à E-11 ne
s'y exécutent pas. Trois exceptions :

- `dossier.json` contraire à son schéma, ou dont `generated_at` n'est pas
  une date existante : D-1 échoue et aucun autre contrôle n'est exécuté ;
- `cles.json` est exploitable si et seulement si la première partie de E-8
  réussit (schéma, `org_id` et `journal_id` égaux à ceux de l'événement
  prouvé, dates existantes, `key_id` et `public_key` uniques, `valid_to ≥
  valid_from`), ce qu'elle ne peut faire sans `evenement.json` exploitable ;
  sinon E-8 échoue, et `cles.json` est inexploitable pour les autres
  contrôles qui le lisent (E-10 pour ses comparaisons à `cles.json`, E-11,
  P-5, K-3, AT-6) ;
- `points-de-controle.json` : K-1 en échec rend K-2 à K-9 non exécutées
  (paragraphe de la révision 0.3 ci-dessous).

**Voisin qui n'est pas un objet (révision 0.5, règle unique).** Un membre
`previous` ou `next` de `voisins.json` absent, ou dont la valeur n'est ni
un objet ni `null`, est un voisin qui n'est pas un objet. Alors : C-1
échoue (enveloppe contraire à son schéma, et relation de `seq` non tenue) ;
E-1 échoue pour ce voisin s'il est présent, E-2 à E-11 ne s'y exécutent pas
(un membre absent n'est pas un événement : E-1 ne le concerne pas) ; C-2, C-3 et
P-3, dont une relation a ce voisin pour terme (son hash recalculé, son
`seq`, son `ts`, son `recorder_key_id`, ou, pour `next`, son `prev_hash`),
échouent ; il n'est candidat ni à la demande d'A-4 ni à l'événement
`last_seq` de K-6, son hash ne se recalculant pas : A-4 et K-6 se jugent sans
lui (`piece_hors_dossier` si aucun autre événement du dossier ne convient),
et n'échouent pas à cause de lui. `voisins.json` reste exploitable (c'est
un objet) : l'autre voisin est contrôlé normalement. Un élément de `events`
qui n'est pas un objet met en échec E-1 et A-2.

**Autres termes mal typés (révision 0.5).** `approval` de l'événement prouvé
qui n'est ni nul ni un objet : E-1 échoue, et A-1 à A-4, dont les relations
lisent `approval`, échouent (pour A-4, `request_hash` est un terme de sa
propre règle, qui ne se lit pas : la règle n'est pas tenue ; un voisin
candidat qui n'est pas un objet, lui, n'est seulement pas trouvé), en plus
des cascades que la règle des relations donne (E-3, E-5, E-9…). Révision
0.6 : de même, un `approval` objet dont `request_hash` est absent ou mal
typé : E-1 échoue et A-4 échoue, `request_hash` étant un terme de sa propre
règle ; la raison admise d'A-4 (événement de demande hors du dossier)
suppose un `request_hash` lu (vecteur `invalide-a3-approval-vide`). `execution.tool` qui n'est pas une chaîne : E-1
échoue, et E-3 échoue (la sorte ne se lit pas). La règle d'origine de C-2
(`prev_hash` nul si et seulement si `seq = 1`) s'applique à chaque événement
du dossier, voisins compris. Elle n'est évaluée que pour un événement dont `seq` est un entier : quand `seq` n'en est pas un (absent, chaîne, nombre non entier), la règle d'origine n'est ni tenue ni violée, elle n'est pas évaluée, et le défaut est porté par E-1 seule ; c'est la seule exception à la règle des relations à terme mal typé, et elle vaut à l'identique dans un journal (section 7.2, temps 1) et dans un dossier (section 11.4). Motif : « `seq = 1` » ne se décide pas sans `seq` entier, et un échec de l'origine ne dirait rien de plus que E-1 ; rien n'est caché, puisque E-1 échoue et que le `prev_hash` de l'événement reste comparé au hash recalculé de son précédent (temps 3, `rupture` ; C-2 dans un dossier). Vecteur : `journal-seq-chaine` (seq 11 écrit en chaîne : `schema`/E-1 puis `suppression`/C-1, aucun symptôme `origine`).

**`dossier.json` (révision 0.5).** Absent, ou dont les octets ne sont pas un
texte JSON (cas (a) et (c) ; profondeur au-delà de la borne comprise) :
l'entrée est inutilisable, code 2, sans verdict (CT-6 EX-4.12). Au-delà de
sa limite (cas (b)), sans forme canonique (cas (d), E-2), qui n'est pas un
objet (cas (e)) ou contraire à son schéma : D-1 échoue, ou E-2 pour le cas
(d) avec D-1 non exécuté, et aucun autre contrôle n'est exécuté. Un index à
clé en double est donc un échec de E-2, non une entrée inutilisable.

**Lectures.** Les contrôles qui lisent chaque partie, pour l'application
des règles ci-dessus (`dossier.json`, que tous supposent, relève de sa règle
propre) :

| Partie | Contrôles qui la lisent |
|---|---|
| `evenement.json` | D-1 (`seq`, `hash`, `org_id`, `journal_id`) ; E-1 à E-11 ; C-1 à C-3 ; M-1, M-3 ; P-1, P-2 ; A-1 à A-4 ; K-1, K-4, K-6 ; AT-5, AT-6 ; la première partie de E-8 (`org_id`, `journal_id`) |
| `voisins.json` | E-1 à E-11 (`previous`, `next`) ; C-1 à C-3 ; P-3 ; A-4 ; K-6 |
| `chemin.json` | M-1 à M-3 ; K-4 |
| `manifeste.json` | M-3 ; P-1 à P-5 ; K-1, K-5 |
| `manifeste.sig` | P-5 |
| `cles.json` | E-8 ; E-10 (comparaisons à `cles.json`) ; E-11 ; P-5 ; K-3 ; AT-6 |
| `approbations.json` | E-1 à E-11 (`events`) ; A-1 à A-3 (A-1 lit aussi la déclaration de la partie dans l'index) |
| `points-de-controle.json` | K-1 à K-9 |
| `attestation-perimetre.json` | AT-1 à AT-7 |
| entrées à part (CT-6 EX-4.6, EX-4.7) | E-6 (pièces), P-5 (second manifeste) |

E-1 à E-11 s'appliquent à chaque événement lu dans une partie exploitable ;
`voisins.json` ou `approbations.json` inexploitable n'apporte aucun événement
et ne rend, à lui seul, aucune d'elles non exécutée. Le statut au rapport de
chacune est : en échec si elle échoue pour au moins un événement ; sinon non
exécutée si `evenement.json` est inexploitable, ou si elle n'est pas
exécutée pour au moins un événement (raison du premier dans l'ordre :
événement prouvé, `previous`, `next`, puis `events` dans l'ordre) ; sinon
réussie.

**Limites de taille (révision 0.5).** Ce sont celles de CT-6 EX-4.13, qu'un
dossier conforme n'approche pas : `dossier.json` 1 Mio (1 048 576 octets) ;
chacune des **sept** parties JSON v0 autres que l'index (`evenement.json`,
`voisins.json`, `chemin.json`, `manifeste.json`, `manifeste.sig`,
`cles.json`, `approbations.json`) 16 Mio ; `points-de-controle.json` 1 Mio
(CT-6 EX-4.14) ; `attestation-perimetre.json` 4 Mio, au-delà de quoi seul
son SHA-256 est calculé, en flux, jusqu'au plafond de 64 Mio (CT-6 EX-4.15),
au-delà duquel l'entrée est inutilisable : code 2, type `taille_depassee`,
sans verdict (révision 0.5, comme CT-6 EX-4.15) ;
les parties réservées, les limites de CT-6. Un fichier de taille égale à sa
limite est lu ; un fichier plus grand ne l'est pas (cas (b)).

Révision 0.3 : `points-de-controle.json` présent mais inexploitable, ou
contraire à son schéma ou à ses relations au manifeste → K-1 ; quand K-1
n'a pas réussi (en échec, ou non exécutée faute de P-1 réussie), K-2 à K-9
ne sont pas exécutées, sans raison admise (`prerequis_en_echec` dans le
rapport de CT-6, EX-5.9), y compris quand une ancre vaut `null` : la raison
admise « partie absente » d'une ancre nulle ne vaut qu'avec K-1 réussie ; le
dossier est invalide, et seul K-1 est en échec (dossiers
`invalide-k1-double-defaut` de CT-1 et de CT-6). K-4 n'est pas exécutée,
sans raison admise, quand M-3 n'a pas réussi.

Révision 0.5, précisions de ce paragraphe. « Inexploitable » s'entend des
cas (a) à (e) ci-dessus, avec la même règle que pour toute partie : cas
(a), D-2 échoue et K-1 n'est pas exécutée ; cas (d), la partie sans forme
canonique met E-2 en échec et K-1 n'est pas exécutée (la version 0.4
pouvait se lire comme imputant ce cas à K-1) ; cas (b), (c) et (e), K-1
échoue. Dans tous ces cas, K-2 à K-9 ne sont pas exécutées, sans raison
admise. Quand P-1 n'a pas réussi, ou quand `evenement.json` est
inexploitable, K-1 contrôle quand même la partie contre son schéma : un
défaut met K-1 en échec ; sinon K-1 n'est pas exécutée, sans raison admise
(`prerequis_en_echec`, CT-6 EX-5.9), les relations au manifeste et à
l'événement ne pouvant se comparer. K-1 ne lie au manifeste que
`checkpoint.tree_size` (`1 ≤ tree_size ≤ count`) ; `consistency.first_size`,
`second_size`, `first_root` et `second_root` ne sont liés au point et au
manifeste que par K-5, et `chemin.tree_size` au manifeste que par M-3 (M-2
l'emploie dans l'algorithme de la section 9.3) : un écart n'est imputé qu'au
contrôle qui porte la relation.

Révision 0.4 : `attestation-perimetre.json` présent mais inexploitable
(qui n'est pas un objet JSON, qui dépasse 4 Mio, CT-6 EX-4.15), ou contraire
à son schéma ou aux relations d'AT-1 → AT-1 en échec ; AT-2 à AT-7 ne sont
alors pas exécutées (`prerequis_en_echec`), et le dossier garde son
verdict. Prérequis : AT-2 et AT-3 exigent AT-1 réussie ; AT-4 exige AT-3
réussie ; AT-5 exige AT-1 réussie et `evenement.json` exploitable (E-1,
E-2) ; AT-6 exige AT-2 réussie, `evenement.json` et `cles.json`
exploitables (première partie de E-8). Révision 0.5 : « `evenement.json`
exploitable (E-1, E-2) » veut dire ici E-1 et E-2 réussies pour l'événement
prouvé, condition plus forte que l'exploitabilité des paragraphes
précédents : un `evenement.json` contraire à son schéma reste exploitable
pour D-1 à A-4, mais AT-5 et AT-6 ne s'exécutent pas sur lui (vecteur
`invalide-e1-attestation-non-executee`) ; `cles.json` exploitable est la
première partie de E-8 réussie. Quand `inscription` vaut `null`,
AT-6 et AT-7 ne sont pas exécutées, partie absente, quels que soient AT-2,
`evenement.json` et `cles.json` : seul l'échec d'AT-1 l'emporte
(`prerequis_en_echec`). AT-6 n'est pas exécutée, ancre absente
(`ancre_absente`), quand l'événement d'inscription passe toutes ses règles
mais n'est pas signé par la clé de l'événement prouvé (`recorder_key_id`
différent) : `cles.json` est déclaré par l'exportateur, et rien ne relie
alors la clé de l'inscription au journal de l'événement. AT-7 exige AT-6
réussie ; elle n'est pas exécutée, partie absente, quand AT-6 ne l'est pas
pour cette raison, et faute de prérequis (`prerequis_en_echec`) quand AT-6
est en échec ou non exécutée pour une autre raison.

| Id | Contrôle | Contrôle de l'architecture |
|---|---|---|
| D-1 | `dossier.json` valide contre son schéma, `generated_at` date existante ; `event.seq` et `event.hash` égaux à `seq` et `hash` de `evenement.json` ; révision 0.5 : `org_id` et `journal_id` de l'index égaux à ceux de `evenement.json`. | — |
| D-2 | Pour chaque partie présente, un fichier ordinaire de ce nom dans le répertoire et son SHA-256 = `sha256` déclaré (fichier au-delà de sa limite : SHA-256 non comparé, l'échec étant porté par le contrôle de la partie) ; pour chaque partie absente, aucun fichier ordinaire de ce nom dans le répertoire et une raison qui est une chaîne non vide (section 3). | — |
| E-1 | Chaque événement du dossier valide contre `evenement-v0.schema.json` ; `ts` et, si `approval` n'est pas nul, `approval.at` dates existantes (section 3) ; `org_id` et `journal_id` non nuls (section 3, révision 0.5). | 1 |
| E-2 | Forme canonique calculable : aucun nombre non entier ou hors intervalle, aucun substitut isolé, aucune clé en double. | 1 |
| E-3 | `execution.tool` en `noortrace.` est l'un des quatre noms réservés ; les champs de l'événement sont cohérents avec sa sorte (tables 5.1 et 5.3 : `policy.decision`, `approval`, `intent`, `status`, `result`, `duration_ms`, `is_error`, `arguments.value`, `effects`, `delegation.launched_by`), selon la règle exacte de la section 5.3 (révision 0.5). | 1 |
| E-4 | Toute référence `redacted: true` (`intent`, `execution.arguments`, `execution.result`, éléments de `context`) est accompagnée d'un `policy.redaction` qui est une chaîne non vide (section 3 ; révision 0.5 : `""` et une chaîne de blancs ne suffisent pas). | 1 |
| E-5 | `approval.approvers` et `approval.signatures` ont la même longueur ; `approval.ticket = policy.ticket`. | 7 |
| E-6 | Toute référence avec `value` vérifie `sha256 = SHA-256(JCS(value))` et `length` ; toute pièce fournie à part vérifie son `sha256` et sa `length`. | 1 |
| E-7 | `hash` recalculé depuis l'objet (section 6.1) égal à `hash`. | 1 |
| E-8 | `cles.json` conforme à son schéma, `org_id` et `journal_id` égaux à ceux de l'événement, `key_id` et `public_key` uniques, `valid_to ≥ valid_from` ; `sig` valide sous la clé publique `recorder_key_id` de `cles.json`, sur `P_S ‖ C` (section 6.2) ; clé absente de `cles.json` : échec. | 6 |
| E-9 | Pour chaque indice `i` de `signatures`, `signatures[i]` est une signature canonique (65 octets, `s` dans la moitié basse, `v` ∈ {27, 28}) et l'adresse recouvrée sur `D_A` (section 6.3) = `approvers[i]` ; révision 0.5 : une signature sans `approvers[i]` met E-9 en échec, en plus de E-5 ; un approbateur sans signature relève de E-5 seule (vecteur `invalide-signature-manquante`). Complément du 2026-12-27 (section 6.3, forme lisible) : l'adresse est recouvrée sur `D_A` ou, quand `T_A` existe, sur le texte lisible `T_A` ; l'une des deux suffit. | 7 |
| E-10 | Événement de rotation : `old_key_id`, `valid_from`, `org_id`, `journal_id` cohérents avec l'enveloppe ; `new_key_id ≠ old_key_id` ; `counter_sig` valide sous `new_public_key` ; dans `cles.json`, `new_public_key` = clé de `new_key_id`, `valid_from` de `new_key_id` = `ts` et `valid_to` de `old_key_id` = `ts` (section 8, règle 3). | 6 |
| E-11 | `ts` de chaque événement dans `[valid_from, valid_to]` (bornes incluses, instants à la milliseconde) de la clé qui le signe ; `valid_to` nul : pas de borne haute. Clé absente de `cles.json` : non exécuté, l'échec est porté par E-8. | 6 |
| C-1 | `voisins.json` : objet `{ "version": 0, "previous", "next" }` ; `previous.seq = seq − 1` (ou `previous = null` et `seq = 1`), `next.seq = seq + 1` (ou `next = null`) ; `ts` non décroissants ; `org_id`, `journal_id` identiques. | 2 |
| C-2 | `prev_hash = hash(previous)` recalculé ; `next.prev_hash = hash(evenement)` recalculé ; `prev_hash` nul si et seulement si `seq = 1`. | 2 |
| C-3 | `recorder_key_id` de `next` = `new_key_id` si l'événement prouvé est une rotation, sinon = `recorder_key_id` de l'événement ; même règle entre `previous` et l'événement. | 6 |
| M-1 | `chemin.leaf_hash = SHA-256(0x00 ‖ hash)` avec `hash` recalculé (E-7). | 3 |
| M-2 | Algorithme de la section 9.3 sur `(leaf_hash, leaf_index, tree_size, path)` donne `chemin.root`. | 3 |
| M-3 | `chemin.root = manifeste.root` ; `chemin.tree_size = manifeste.count` ; `chemin.leaf_index = seq − manifeste.first_seq`. | 3 |
| P-1 | `manifeste.json` valide contre son schéma ; `generated_at` date existante ; `period_end = period_start + 3600` ; `count = last_seq − first_seq + 1` ; `org_id`, `journal_id` non nuls (révision 0.5) et égaux à ceux de l'événement. | 3 |
| P-2 | `first_seq ≤ seq ≤ last_seq` et `period_start ≤ ts < period_end` pour l'événement prouvé (instants : `ts` décodé à la milliseconde, bornes en secondes). | 3 |
| P-3 | Pour chaque voisin de la même période (`first_seq ≤ voisin.seq ≤ last_seq`), `period_start ≤ voisin.ts < period_end` ; un voisin hors période a `seq = first_seq − 1` **et** `ts < period_start`, ou `seq = last_seq + 1` **et** `ts ≥ period_end`. Un voisin hors période par `seq` mais horodaté dans la période prouve que le manifeste a tronqué sa période (section 7.2). | 2, 3 |
| P-4 | `root` nulle si et seulement si `count = 0` ; `count ≥ 1` dans un dossier (il contient un événement). | 3 |
| P-5 | `periodHash` recalculé (section 10.2) = `manifeste.sig.period_hash` ; `sig` valide sous la clé `manifeste.sig.recorder_key_id` de `cles.json` ; `manifeste.recorder_key_id` = `manifeste.sig.recorder_key_id` ; `generated_at` dans `[valid_from, valid_to]` (bornes incluses) de cette clé ; `cles.json` inexploitable (E-8) : non exécuté. Avec un second manifeste fourni à part : continuité de la section 10.3. | 3, 6 |
| A-1 | `approbations.json` présent si et seulement si `approval ≠ null` ; `ticket` et `request_hash` égaux à ceux de `approval` ; révision 0.5 : `approval` nul exige la partie déclarée absente avec la raison exacte « aucune approbation liée » (section 11.1), et A-2, A-3, A-4 sont alors non exécutées, partie absente ; partie présente, ou absente sous une autre raison : A-1 en échec, A-2 à A-4 non exécutées sans raison admise ; `approval` non nul et partie déclarée absente : A-1 en échec, A-2 et A-3 non exécutées, A-4 exécutée. `approval` nul et partie déclarée présente : A-1 en échec, que le fichier existe ou non (D-2 échoue en plus quand il manque). | 7 |
| A-2 | Chaque événement de `events`, dans la limite des 1 024 que le schéma admet (CT-6 EX-15.1), passe E-1 à E-11 ; révision 0.6 : `events` compte au moins une décision (schéma, A-1) et, vide, A-2 échoue (« aucun événement de décision ») ; au-delà de 1 024 décisions, A-1 échoue par le schéma et A-2 échoue en comptant et en nommant les éléments en trop, qui ne sont ni contrôlés ni rapportés un à un ; `execution.tool = "noortrace.approbation.decision"` ; `approval` égal, clé pour clé, à celui de l'événement prouvé ; `execution.arguments.value = A` (section 6.3). Si l'événement prouvé n'est pas une décision : chaque décision a `seq` < `seq` de l'événement prouvé et `approval.at ≤ ts` de l'événement prouvé (la décision précède l'appel relayé qui en découle). Si l'événement prouvé est une décision : il figure dans `events` (hash recalculé égal). | 7 |
| A-3 | Approbateurs distincts, tous membres de `approver_set.members`, en nombre ≥ `threshold.required` ; `threshold` de l'événement = `approver_set.threshold` ; `required ≤ size = longueur de members`. Pour `decision = "refuse"`, mêmes règles ; pour `expire`, aucune signature. | 7 |
| A-4 | `request_hash` : la demande est le voisin (`previous` ou `next`) dont le `hash` recalculé égale `request_hash` ; s'il y en a un, son `execution.status = "retenue"`. Aucun voisin ne l'étant, même si un voisin est un appel retenu d'un autre hash : non exécuté, raison admise (événement de demande hors du dossier). Révision 0.5 : `voisins.json` inexploitable : non exécuté, sans raison admise ; un voisin qui n'est pas un objet n'est pas candidat (règle du voisin qui n'est pas un objet ci-dessus). Révision 0.6 : `request_hash` absent ou mal typé d'un `approval` objet : en échec, jamais non exécuté (« Autres termes mal typés » ci-dessus). | 7 |
| K-1 | (révision 0.3) `points-de-controle.json` valide contre `#/$defs/points_de_controle` (le point contre `point-de-controle-v0.schema.json`) ; `checkpoint.org_id` et `journal_id` égaux à ceux de l'événement ; `checkpoint.period_start = manifeste.period_start` ; `1 ≤ tree_size ≤ manifeste.count` ; `last_seq = manifeste.first_seq + tree_size − 1` ; `root` non nulle ; `checkpoint_ts ≥ period_start` (instants, section 3). | 3 |
| K-2 | (révision 0.3) `checkpointHash` recalculé (section 10.6) = `checkpoint_hash` déclaré. | 3 |
| K-3 | (révision 0.3) `checkpoint.sig` valide sous la clé publique `key_id` de `cles.json`, sur `P_SK ‖ C_K` ; `checkpoint_ts` dans `[valid_from, valid_to]` (bornes incluses) de cette clé ; `cles.json` inexploitable (E-8) : non exécuté, l'échec étant porté par E-8 ; clé `key_id` absente d'un `cles.json` exploitable : échec (CT-6 §5.4 ; la section 11.2 n'exige pas que `cles.json` porte la clé du point, E-8 ne porte donc pas cet échec). | 6 |
| K-4 | (révision 0.3) Couverture : `chemin.leaf_index < tree_size` (soit `seq ≤ last_seq`) et `ts` de l'événement prouvé ≤ `checkpoint_ts` (instants à la milliseconde). | 3 |
| K-5 | (révision 0.3) `consistency.first_size = tree_size`, `second_size = manifeste.count`, `first_root = checkpoint.root`, `second_root = manifeste.root` ; l'algorithme de la section 10.7 sur `(first_size, second_size, first_root, second_root, path)` accepte (preuve vide et racines égales si `tree_size = count`). | 3 |
| K-6 | (révision 0.3) `last_hash` : si l'événement de `seq = last_seq` est dans le dossier (événement prouvé ou voisin), son `hash` recalculé (E-7) = `last_hash` ; sinon, non vérifiable, signalé (comme A-4). Révision 0.5 : `voisins.json` inexploitable alors que `last_seq` n'est pas le `seq` de l'événement prouvé : non exécuté, sans raison admise, comme A-4 ; `last_seq` égal au `seq` de l'événement prouvé : jugé sur lui, quel que soit `voisins.json`. | 2 |
| K-7 | (révision 0.3) `anchors.rfc3161` non nul : `token` décodé (base64 canonique, remplissage exact), puis vérifications T-1 à T-11 de CT-6 §9 avec `checkpoint_hash` recalculé pour empreinte attendue à la place de `periodHash` ; `null` : non exécuté, partie absente. | 4 |
| K-8 | (révision 0.3) `anchors.registry` non nul : `fingerprint = keccak256(org_id ‖ journal_id ‖ checkpoint_hash)` recalculée ; `doc_type` égal à la valeur de la table CT-4 §6.4 pour `noortrace/point-de-controle/v0` ; `contract` égal à celui du fichier d'ancres (CT-6 §12) et `chain_id` (identifiant EVM) rapporté sans être comparé, le fichier d'ancres n'en portant pas (CT-6 EX-11.25) ; inclusion de la transaction par les vérifications R- de CT-6 §11 quand `registre.json` et `certificat-commit.json` en portent l'entrée (CT-6, révision 0.2), sinon référence déclarative, signalée ; `null` : non exécuté, partie absente. | 8 |
| K-9 | (révision 0.3) `anchors.ots` non nul : `proof` décodé (base64 canonique), puis vérifications O-1 à O-7 de CT-6 §10 avec `checkpoint_hash` pour empreinte de fichier (fichier horodaté : `P_K ‖ C_K`) ; `null` : non exécuté, partie absente. | 5 |
| AT-1 | (révision 0.4) `attestation-perimetre.json` valide contre `#/$defs/attestation_perimetre` (l'attestation contre `attestation-perimetre-v0.schema.json`, l'événement d'inscription contre `evenement-v0.schema.json`) ; forme canonique JCS v0 de `signed.attestation` calculable (aucun nombre non entier, aucune clé en double, aucun substitut isolé, section 4) ; dates existantes (section 3) : `validity.from`, `validity.until` et `issued_at` de l'attestation, `ts` de l'événement d'inscription et son `approval.at` s'il n'est pas nul (révision 0.5 : une date inexistante de l'inscription relève d'AT-1, non d'AT-6) ; `validity.from ≤ validity.until` ; `validity.until − validity.from` d'au plus 366 jours (366 × 86 400 000 ms) ; `journal_id` distincts dans `journals` et `journal_id` de chaque agent présent dans `journals` ; `agent_id` distincts ; adresses de `signatories` distinctes ; `inscription.policy_document`, s'il existe, en base64 canonique (remplissage exact, réencodage identique) d'au plus 2 097 152 octets. | — (7, sans effet, CT-6) |
| AT-2 | (révision 0.4) `signed.digest` = `D_P` recalculé, `keccak256(P_P ‖ JCS(signed.attestation))` (section 11.2). | — (7, sans effet, CT-6) |
| AT-3 | (révision 0.4) Pour chaque `i`, `signed.signatures[i].signature` fait 65 octets, `s` est dans la moitié basse de l'ordre de secp256k1 et `v` vaut 27 ou 28 ; l'adresse recouvrée de `(M, r, s, v)`, `M = keccak256("\x19Ethereum Signed Message:\n32" ‖ D_P)` avec `D_P` recalculé, est `signed.signatures[i].address` (comme E-9, section 6.3). | — (7, sans effet, CT-6) |
| AT-4 | (révision 0.4) Les adresses de `signed.signatures` sont distinctes, toutes présentes dans `signed.attestation.signatories` et dans `approver_set.members`, en nombre au moins `approver_set.threshold.required` ; `required ≤ size` et `size` = nombre de `members`. | — (7, sans effet, CT-6) |
| AT-5 | (révision 0.4) `signed.attestation.org.org_id` = `org_id` de l'événement prouvé ; son `journal_id` figure dans `journals` ; `validity.from ≤ ts ≤ validity.until` pour l'événement prouvé (instants à la milliseconde, bornes incluses). | — (7, sans effet, CT-6) |
| AT-6 | (révision 0.4) `inscription` non nul : l'événement passe E-1 à E-7 et E-11, et sa signature est valide sous la clé `recorder_key_id` de `cles.json` sur `P_S ‖ C` (section 6.2 ; clé absente d'un `cles.json` exploitable : échec) ; ce `recorder_key_id` est celui de l'événement prouvé, sinon AT-6 n'est pas exécutée (`ancre_absente`) ; `execution.tool = "noortrace.journal.politique"` ; `org_id` et `journal_id` égaux à ceux de l'événement prouvé ; SHA-256 des octets décodés de `policy_document` = `execution.arguments.value.policy_sha256` ; ces octets sont un texte UTF-8 bien formé qui est un objet JSON sans nom de membre en double, dont le membre `perimeter` est un objet dont le membre `attestation_digest` est une chaîne égale à `D_P` recalculé (le reste du document n'est ni lu ni validé) ; `seq` de l'inscription ≤ `seq` de l'événement prouvé et, en cas d'égalité, même `hash` recalculé ; `ts` de l'inscription ≤ `ts` de l'événement prouvé. Aucun hachage ne relie l'inscription à la chaîne de l'événement prouvé : seuls `seq` et `ts`, déclarés, sont comparés. `null` : non exécuté, partie absente. | — (6, sans effet, CT-6) |
| AT-7 | (révision 0.4) AT-6 réussie : `code.policy_version` de l'événement prouvé = `execution.arguments.value.policy_version` de l'inscription ; sinon non exécuté, l'ensemble de politique en vigueur pour l'événement n'étant pas dans le dossier (comme A-4). AT-7 compare des noms de version : un même nom réannoncé avec un autre `policy_sha256` la fait réussir, et sa réussite n'établit pas que l'attestation était en vigueur pour l'événement. | — (6, sans effet, CT-6) |

Les contrôles des parties réservées (4, 5, 8) sont spécifiés par CT-6
(vérifications `T-`, `O-`, `R-` et `N-`) ; CT-5 et CT-4 produisent les
parties.

Révision 0.5 : un vérificateur qui n'exécute pas ces vérifications de CT-6
(bibliothèque ou vérificateur de CT-1 seul) ne rend jamais « valide » un
dossier qui déclare présente une partie réservée : il rapporte la partie
comme non vérifiée, sans raison admise, et le dossier est invalide pour lui
(CT-6 EX-4.2 : une partie présente n'est jamais ignorée). Il en va de même
d'une ancre non nulle de `points-de-controle.json` : K-7 et K-9 ne sont pas
exécutées, sans raison admise ; K-8 recalcule `fingerprint` et compare
`doc_type` (un écart la met en échec) et, sinon, n'est pas exécutée, sans
raison admise, faute du fichier d'ancres et des vérifications R-. Le
vérificateur de CT-6 exécute ces vérifications et rend le verdict de CT-6 ;
le seul effet de cette règle est qu'un vérificateur de CT-1 seul ne dit pas
valide ce qu'il n'a pas vérifié. Précisions (révision 0.5) : la raison
rapportée par un tel vérificateur est `prerequis_en_echec`, seule raison non
admise de la liste fermée de CT-6 §6.2, avec un détail qui dit
« vérification de CT-6 non exécutée par ce vérificateur » ; aucune autre
valeur (`verification_ct6_requise` par exemple) n'est employée. Il ne juge
pas la taille d'une partie réservée : présente, elle est non vérifiée, quelle
que soit sa taille ; le vérificateur de CT-6, lui, fait échouer T-1, O-1, R-1
ou R-3 au-delà de la limite (CT-6 EX-4.11, point 2). Cette règle ne
s'applique pas à un vérificateur conforme à CT-6, qui exécute ces
vérifications ou rend le code 2 (CT-6 EX-4.2).

Les vérifications K-1 à K-9 (révision 0.3) ne s'exécutent que si la partie
`points_de_controle` est déclarée présente. Partie absente avec raison, ou
index à douze parties : les neuf ne sont pas exécutées et ne figurent pas au
rapport (alignement sur CT-6 EX-5.7 ; la partie absente figure dans
`absent_parts` quand elle est déclarée), et le verdict d'un dossier antérieur
à la révision 0.3 ne change pas. K-1 à K-6 sont exécutables avec les seules
pièces du dossier ; K-7, K-8 et K-9 réutilisent les vérifications `T-`, `R-` et
`O-` de CT-6 sur une autre empreinte que `periodHash`, avec les mêmes ancres du
réviseur, et chacune est non exécutée, raison admise, quand son ancre vaut
`null`. Une vérification K-7 réussie fournit à l'énoncé l'instant `upper_bound`
du jeton du point, borne de la fenêtre de réécriture de la section 10.9, quand
les conditions du fragment FK de CT-6 (EX-6.16) sont réunies : contrôles 1, 3
et 6 réussis, K-1 à K-5 réussies, K-6 réussie ou non exécutée pour la raison
`piece_hors_dossier` ; sans K-7 réussie, le fragment ne porte que la clause
Bitcoin (K-9) ou la clause registre (K-8 avec inclusion prouvée), et aucune
date n'est prouvée au point. CT-6 (révision 0.2) fixe la phrase et dans quels
contrôles les K- comptent.

Les vérifications AT-1 à AT-7 (révision 0.4) ne s'exécutent que si la
partie `attestation_perimetre` est déclarée présente. Partie absente avec
raison, ou index à douze ou treize parties : les sept ne sont pas exécutées
et ne figurent pas au rapport, et le verdict d'un dossier antérieur à la
révision 0.4 ne change pas. Toutes sont exécutables avec les seules pièces
du dossier, sans fichier d'ancres : le jeu d'approbateurs d'AT-4 est celui
que la partie déclare, comme celui d'A-3 est celui que `approbations.json`
déclare (section 15), et la clé de l'inscription n'est reliée au journal que
parce qu'elle est celle de l'événement prouvé (AT-6) ; la provenance de
cette clé (dossier, fichier d'ancres ou registre) est celle que CT-6 nomme
pour le contrôle 6. Leur colonne « Contrôle de l'architecture » ne
rattache rien : CT-6 (révision 0.3) les range sous les contrôles 7 (AT-1 à
AT-5) et 6 (AT-6, AT-7) pour la lecture du rapport, sans effet sur leur
statut, et fixe l'énoncé.

### 11.5 Vecteurs de dossiers publiés

Les vecteurs de `spec/vecteurs/ct-1/dossiers/` (index dans
`spec/vecteurs/ct-1/INDEX.md`, produits par `scripts/vecteurs/generer-ct1.mjs`)
publient deux dossiers valides et, pour **chaque** contrôle de la table 11.4,
au moins un dossier qui échoue à ce contrôle. Chaque dossier porte un
`attendu.json` (fichier étranger au dossier, ignoré par le vérificateur) qui
donne le contrôle visé et la liste **exacte** des contrôles en échec : quand une
altération entraîne d'autres échecs (cascade), ils y figurent, et le mode strict
d'un vérificateur exige l'égalité des listes. Les altérations portent de
préférence sur le voisin suivant, dont le hachage n'entre dans aucun autre
calcul du dossier ; une altération de l'événement prouvé ou du voisin précédent
change un hachage dont dépendent C-2 et M-1, d'où les cascades ; « journal
rejoué » désigne une altération faite à la source, chaîne et manifestes
recalculés, de sorte que le dossier est cohérent et que seul le contrôle visé
tombe.

Forme de `attendu.json` (révision 0.5) : `valide` (booléen), `controle`
(contrôle visé, ou `null`), `controles_en_echec` (liste exacte, dans l'ordre
de la table 11.4), `description` ; pour un dossier qui porte la partie
`attestation-perimetre.json`, `perimeter_target`, `perimeter_checks`,
`perimeter_retained` et `warnings`. Une entrée qui doit rendre le code 2
(entrée inutilisable, sans verdict) porte `valide` = `null`, `controle` =
`null`, `controles_en_echec` = `[]`, `exit_code` = 2 et `error_kind`, le type
d'erreur de CT-6 §8 (`dossier_illisible`, `taille_depassee`…) ; aucun autre
nom (`code`, `code_retour`) n'est employé.

Révision 0.5 : les listes exactes de cette table, et celles des dossiers des
révisions 0.3 et 0.4, sont celles que donnent les règles de la section 11.4
(partie inexploitable, partie contraire à son schéma, lectures, exceptions) ;
aucun attendu publié ne change. Les journaux altérés suivent la règle exacte
de la section 7.2.

| Dossier | Visé | En échec | Altération |
|---|---|---|---|
| `valide-seq-7/` | — | aucun | L'appel relayé après approbation (seq 7) : voisins seq 6 et 8, période 1, approbation des comptes Hardhat 1 et 2. A-4 non exécuté : la demande (seq 5) n'est pas un voisin. |
| `valide-seq-6/` | — | aucun | La décision d'approbation (seq 6) : `approbations.json` contient l'événement prouvé ; A-4 exécuté, la demande (seq 5, `retenue`) est le voisin précédent. |
| `invalide-index-seq/` | D-1 | D-1 | `event.seq` de `dossier.json` décalé. |
| `invalide-index-sha256/` | D-2 | D-2 | `sha256` de `chemin.json` dans l'index remplacé. |
| `invalide-hex-majuscules/` | E-1 | E-1 | `code.prompt_version` du voisin suivant en majuscules, voisin rescellé. |
| `invalide-partie-nulle/` | E-1 | E-1 | `evenement.json` réduit au littéral `null`, index recalculé : partie présente, SHA-256 exact, contenu inexploitable. |
| `invalide-echange-sans-reponse/` | E-3 | E-1, E-3 | Journal rejoué : l'échange avec le modèle seq 1 sans `result`, `duration_ms` ni `is_error` ; dossier de seq 1. |
| `invalide-nombre-non-entier/` | E-2 | E-2 | `duration_ms: 530.0` dans `evenement.json`. |
| `invalide-sans-objet-appel/` | E-3 | E-3 | `policy.decision = sans_objet` sur l'appel d'outil du voisin suivant, rescellé. |
| `invalide-redaction-absente/` | E-4 | E-4 | `policy.redaction = null` sur le voisin suivant, dont les arguments sont rédigés, rescellé. |
| `invalide-signature-manquante/` | E-5 | E-5 | Journal rejoué : deux approbateurs, une seule signature. |
| `invalide-reference-en-ligne/` | E-6 | E-6 | Journal rejoué : `length` de la référence en ligne de la décision augmenté de 1. |
| `invalide-hash-faux/` | E-7 | E-7 | `hash` de l'événement réécrit, contenu et signature intacts. |
| `invalide-signature-fausse/` | E-8 | E-8 | `sig` produite par `rec-test-02` alors que `recorder_key_id` vaut `rec-test-01`. |
| `invalide-cles-key-id-double/` | E-8 | E-8 | `cles.json` : seconde entrée `rec-test-01` portant la clé publique de `rec-test-02`. |
| `invalide-cles-autre-journal/` | E-8 | E-8 | `cles.json` : `journal_id` d'un autre journal. |
| `invalide-approbateur-substitue/` | E-9 | E-9 | Journal rejoué : `signatures[1]` du compte Hardhat 3, `approvers[1]` inchangé. |
| `invalide-signature-s-haut/` | E-9 | E-9 | Journal rejoué : `signatures[1]` en forme non canonique (`s` haut, `v` complémenté). |
| `invalide-rotation-contresignature/` | E-10 | E-10 | Journal rejoué : `counter_sig` produite par l'ancienne clé ; dossier de la rotation (seq 9). |
| `invalide-rotation-validite-annoncee/` | E-10 | E-10 | Dossier de la rotation ; `cles.json` annonce `rec-test-02` valide avant le `ts` de la rotation. |
| `invalide-cle-hors-validite/` | E-11 | E-11 | `cles.json` annonce `rec-test-01` valide après le `ts` de l'événement prouvé et de son voisin précédent. |
| `invalide-voisin-incoherent/` | C-1 | C-1 | `seq` du voisin suivant décalé, rescellé. |
| `invalide-ts-voisin/` | C-1 | C-1 | Journal rejoué : `ts` du voisin précédent postérieur à celui de l'événement. |
| `invalide-prev-hash-voisin/` | C-2 | C-2 | `prev_hash` du voisin suivant réécrit, rescellé. |
| `invalide-cle-voisin/` | C-3 | C-3 | Journal rejoué (seq 10 à l'instant de la rotation) ; dossier de la rotation, voisin suivant signé par l'ancienne clé, rescellé. |
| `invalide-feuille-etrangere/` | M-1 | M-1 | Arbre et manifeste (re-signé) bâtis sur une autre feuille à la position de l'événement prouvé. |
| `invalide-chemin-permute/` | M-2 | M-2 | Deux nœuds de `path` échangés. |
| `invalide-chemin-tronque/` | M-2 | M-2 | Dernier nœud de `path` retiré. |
| `invalide-leaf-index-decale/` | M-3 | M-2, M-3 | `leaf_index` + 1 : le chemin lu à cette position ne mène plus à la racine. |
| `invalide-racine-manifeste/` | M-3 | M-3 | Racine d'un arbre à huit feuilles dans le manifeste, re-signé. |
| `invalide-racine-nulle/` | P-4 | M-3, P-1, P-4 | Racine nulle avec `count = 9`, re-signé : schéma (P-1), convention de la période vide (P-4), chemin (M-3). |
| `invalide-periode-deux-heures/` | P-1 | P-1 | `period_end = period_start + 7200` dans le manifeste, re-signé : une période est une heure pleine. |
| `invalide-ts-hors-periode/` | P-2 | P-2 | Dossier de seq 1 horodaté avant `period_start`, voisin suivant, arbre et manifeste recalculés et re-signés. |
| `invalide-periode-tronquee/` | P-3 | P-3 | Manifeste à huit feuilles (`last_seq = 8`) re-signé ; dossier de seq 8 dont le voisin suivant (seq 9) est horodaté dans la période. |
| `invalide-manifeste-cle-perimee/` | P-5 | P-5 | Manifeste re-signé par `rec-test-01`, dont la validité s'arrête avant `generated_at`. |
| `invalide-ticket-approbations/` | A-1 | A-1 | `ticket` de `approbations.json` différent de `approval.ticket`. |
| `invalide-decision-etrangere/` | A-2 | A-2 | `approval.reason` de la décision jointe modifié, décision rescellée : `approval` n'est plus égal clé pour clé. |
| `invalide-seuil-non-atteint/` | A-3 | A-3 | Journal rejoué : un seul approbateur pour un seuil de 2. |
| `invalide-approbateur-double/` | A-3 | E-1, A-3 | Journal rejoué : le compte Hardhat 1 deux fois dans `approvers` (`uniqueItems` du schéma, E-1 ; A-3). |
| `invalide-demande-refusee/` | A-4 | A-4 | Journal rejoué : la demande (seq 5) refusée par la politique ; dossier de la décision (seq 6) qui l'approuve pourtant. |

Les journaux altérés (`journal-supprime`, `journal-modifie`, `journal-insere`,
`journal-insere-sans-cle`, `journal-reordonne`) portent de même un
`attendu.json` avec les diagnostics nommés et la liste exacte des contrôles en
échec de la table 7.2.

Révision 0.3 : les vecteurs de la révision s'ajoutent sans changer les
quarante dossiers ci-dessus (section 17) : famille `points-de-controle/`
(séries complètes des points des trois périodes des vecteurs, hachages,
signatures, preuves de cohérence vers le manifeste), famille
`merkle/coherence.json` (preuves de cohérence entre les arbres publiés de
`merkle/arbres.json`, dont `PROOF(5, D[8])` et `PROOF(8, D[12])`, et cas
refusés : `m = 0`, `m > n`, chemin tronqué, nœud en trop, racines échangées)
et des dossiers portant la partie `points-de-controle.json`, valides et
invalides, au moins un par vérification K-1 à K-6 (K-7 à K-9 relèvent des
vecteurs de CT-6), dont `valide-seq-7-point-de-cloture` (point de clôture,
`tree_size = count`, preuve vide et racines égales, K-6 non exécutée,
`piece_hors_dossier`) et `invalide-k1-double-defaut` (membre hors schéma et
chemin tronqué : seul K-1 en échec, K-2 à K-9 non exécutées). `INDEX.md` les
décrit.

Révision 0.4 : les dossiers de la révision s'ajoutent sans changer aucun dossier
publié. Ils portent la partie `attestation-perimetre.json` (ou la déclarent
absente) et leur `attendu.json` donne, en plus de la liste exacte des contrôles
en échec, le statut et la raison de AT-1 à AT-7 et les avertissements AV-AT- :
`valide-seq-12-attestation-inscrite` (journal rejoué où le seq 12 inscrit
l'attestation, CT-7 §7.5 ; AT-1 à AT-7 réussies),
`valide-seq-7-attestation-sans-inscription`,
`valide-seq-7-attestation-declaree-absente`, au moins un dossier par
vérification AT-1 à AT-7 en échec ou non exécutée pour chacune de ses raisons
(verdict valide, la partie étant signalée : AT-2 dans
`valide-at2-condense-faux`, AT-4 dans `valide-at4-seuil-non-atteint`, AT-6
`ancre_absente` dans `valide-at6-cle-non-ancree`, AT-7 dans
`valide-seq-13-at7-autre-version`, `valide-at7-attestation-remplacee` et,
réussie sur un nom réannoncé, `valide-at7-nom-reannonce`), une attestation non
retenue sans AT- en échec (`invalide-e1-attestation-non-executee`) et
`invalide-d2-attestation-sha256` (D-2 seule en échec). L'`attendu.json` de ces
dossiers porte quatre clés : `perimeter_target`, la vérification AT- que le
dossier exerce (en échec, non exécutée avec sa raison, ou réussie quand le cas
vise un avertissement, AV-AT-2 pour `valide-at4-jeu-different`, ou une limite
que la vérification ne voit pas, AT-7 de `valide-at7-nom-reannonce`), ou
`null` ; `perimeter_checks`, le statut et la raison de AT-1 à AT-7, liste vide
quand la partie est déclarée absente ; `perimeter_retained`, l'attestation
retenue au sens de CT-6 EX-6.19 (booléen), `null` quand la partie est déclarée
absente ; `warnings`, les identifiants AV-AT- dans l'ordre de CT-6 EX-6.15. CT-7
annexe A.7 en donne la liste ; `INDEX.md` les décrit.

Révision 0.5 : vingt-sept dossiers s'ajoutent, un par règle tranchée qu'aucun
vecteur ne fixait, sans changer aucun dossier publié : dix-huit avec la
révision, neuf avec ses compléments (les neuf derniers de la table
ci-dessous, dont une entrée en code 2). `dossiers/` compte ainsi
quatre-vingt-dix-sept dossiers : les quarante de la première table, dix de la
révision 0.3, vingt de la révision 0.4 et ces vingt-sept.

| Dossier | Visé | En échec | Altération |
|---|---|---|---|
| `invalide-a1-autre-raison/` | A-1 | A-1 | Dossier de seq 8 (`mail.send`, `approval` nul) dont l'index déclare `approbations.json` absent avec la raison « approbations non exportées », et non « aucune approbation liée » ; A-2 à A-4 non exécutés, sans raison admise. |
| `invalide-appel-sans-approbation/` | E-3 | E-3 | Journal rejoué : l'appel relayé (seq 7) porte `policy.decision = a_approuver` et `execution.status = executee` avec `approval` nul (section 5.3, règle 1) ; `approbations.json` déclaré absent, « aucune approbation liée ». |
| `invalide-decision-effets/` | E-3 | E-3 | Journal rejoué : la décision (seq 6) déclare l'effet du paiement ; dossier de seq 7 (section 5.3, règle 3 : une décision a des effets vides). |
| `invalide-demande-effets/` | E-3 | E-3 | Journal rejoué : l'appel retenu pour approbation (seq 5) déclare un effet ; dossier de seq 6, A-4 exécuté et réussi. |
| `invalide-index-autre-journal/` | D-1 | D-1 | `journal_id` de `dossier.json` d'un autre journal que celui de `evenement.json`, index conforme à son schéma. |
| `invalide-marque-ordre-octets/` | E-1 | E-1 | `evenement.json` précédé de `EF BB BF`, SHA-256 de l'index reporté : pas un texte JSON (section 3), partie inexploitable ; E-1 échoue, non E-2. |
| `invalide-partie-manquante/` | D-2 | D-2 | `approbations.json` retiré du répertoire, index inchangé : D-2 seule ; A-1 à A-3 non exécutés, A-4 non exécuté pour sa raison admise. |
| `invalide-partie-trop-grande/` | K-1 | K-1 | `points-de-controle.json` de `valide-seq-7-point-de-controle` complété d'espaces jusqu'à 1 048 577 octets, SHA-256 exact : au-delà de sa limite, la partie n'est pas lue et D-2 ne compare pas son SHA-256 ; K-2 à K-9 non exécutés. |
| `invalide-profondeur-129/` | C-1 | C-1 | Comme `valide-profondeur-128` avec 125 tableaux : `voisins.json` de profondeur 129 (section 4, règle 7), inexploitable ; C-2, C-3, P-3 et A-4 non exécutés, sans raison admise. |
| `invalide-raison-blancs/` | D-2 | D-2 | `jeton-rfc3161.der` déclaré absent avec la raison « U+0085 U+FEFF U+3000 », trois blancs (section 3) : pas une chaîne non vide. |
| `invalide-redaction-blancs/` | E-4 | E-4 | `policy.redaction` = « U+00A0 U+FEFF » sur le voisin suivant (seq 8), dont une référence est rédigée, rescellé. |
| `invalide-redaction-vide/` | E-4 | E-4 | `policy.redaction` = chaîne vide sur le voisin suivant, rescellé. |
| `invalide-seq-chaine/` | E-1 | D-1, E-1, E-7, E-8, C-1, C-2, M-1, M-3, P-2, A-2 | `seq` de `evenement.json` écrit `"7"`, SHA-256 de l'index reporté : partie contraire à son schéma mais exploitable ; chaque relation dont un terme est mal typé n'est pas tenue (section 11.4). |
| `invalide-signature-en-trop/` | E-9 | E-5, E-9 | Journal rejoué : deux approbateurs et trois signatures valides ; A-3 réussit. |
| `invalide-substitut-octets/` | E-2 | E-2 | `intent` de `evenement.json` commençant par les octets `ED A0 80` (substitut isolé écrit en octets, sections 3 et 4) ; E-1 non exécuté. |
| `invalide-utf8-voisins/` | C-1 | C-1 | Octet `C3` d'un « é » de `voisins.json` remplacé par `FF` : UTF-8 mal formé, pas un texte JSON ; C-1 échoue, non E-2 ; C-2, C-3, P-3 et A-4 non exécutés. |
| `valide-at1-inscription-date-inexistante/` | — | aucun | `valide-seq-12-attestation-inscrite` dont l'événement d'inscription porte `ts = 2026-11-31T10:05:00.000Z` : AT-1 échoue, AT-2 à AT-7 non exécutées, AV-AT-1 ; le dossier reste valide. |
| `valide-profondeur-128/` | — | aucun | Voisin suivant (seq 8, rescellé) portant en argument 124 tableaux imbriqués : `voisins.json` a la profondeur 128, admise ; A-4 non exécuté comme dans `valide-seq-7`. |
| `illisible-index-non-json/` | — | — (code 2) | `dossier.json` de `valide-seq-7` réduit au texte « { » : entrée inutilisable, code 2, `error_kind = dossier_illisible`, sans verdict. |
| `invalide-approbations-declaree-manquante/` | A-1 | D-2, A-1 | `invalide-a1-autre-raison` dont l'index déclare `approbations.json` présente, sans fichier dans le répertoire (section 11.4, cas (a), exception). |
| `invalide-approval-nombre/` | A-1 | E-1, E-3, E-5, E-7, E-8, E-9, C-2, M-1, A-1, A-2, A-3, A-4 | `approval` = 5 dans `evenement.json`, non rescellé, SHA-256 de l'index reporté. |
| `invalide-demande-non-objet/` | C-1 | E-1, C-1, C-2, C-3, P-3 | `valide-seq-6` dont `voisins.json` porte `previous = "x"` : le voisin n'est pas candidat à la demande, A-4 non exécuté (`piece_hors_dossier`). |
| `invalide-evenement-nul-autres-echecs/` | E-1 | E-1, E-8, P-1, P-5 | `evenement.json` = `null`, manifeste à `period_end = period_start + 7200` non re-signé, `cles.json` à `key_id` en double : les vérifications qui échouent sur les autres parties l'emportent, les autres ne sont pas exécutées. |
| `invalide-k6-voisins-nul-seq-9/` | C-1 | C-1 | Dossier de la rotation (seq 9) avec le point de clôture de la période 1 (`last_seq = 9`), `voisins.json` = `null` : K-6 réussit sur l'événement prouvé (section 10.5). |
| `invalide-outil-nombre/` | E-3 | E-1, E-3, E-7, E-8, C-2, M-1 | `execution.tool` = 5 dans `evenement.json`, non rescellé. |
| `invalide-voisin-absent/` | C-1 | C-1, C-2, C-3, P-3 | `voisins.json` sans membre `previous` : E-1 n'est pas concernée. |
| `invalide-voisin-nombre/` | C-1 | E-1, C-1, C-2, C-3, P-3 | `voisins.json` dont `next` vaut 5. |

## 12. Correspondances d'export

Aucune des trois correspondances n'est implémentée en v0 ; elles sont données
pour que le format ne les rende pas impossibles, et pour que CT-9 puisse écrire
les tests d'interopérabilité. Les noms d'attributs sont ceux des conventions
sémantiques OpenTelemetry GenAI et du projet IETF au moment de la rédaction, tous
deux en cours d'évolution ; une version 1 fixera le nom exact retenu.

### 12.1 OpenTelemetry GenAI

Un événement devient un span. Un appel d'outil est un span `execute_tool` ; un
échange avec le modèle, un span d'inférence.

| Événement NOORTRACE | Attribut ou champ OpenTelemetry | Remarque |
|---|---|---|
| `execution.tool` (outil réel) | `gen_ai.operation.name = "execute_tool"`, `gen_ai.tool.name` | |
| `execution.tool = noortrace.modele.echange` | `gen_ai.operation.name = "chat"` | |
| `code.model` | `gen_ai.request.model` (et `gen_ai.response.model` si connu) ; `gen_ai.provider.name` = partie avant `/` | |
| `delegation.run_id` | `gen_ai.conversation.id` | |
| `delegation.launched_by`, `on_behalf_of` | `enduser.id`, attribut de ressource `noortrace.delegation.*` | Pas d'attribut GenAI dédié : préfixe propre, documenté comme tel. |
| `ts`, `execution.duration_ms` | `start_time`, `end_time` du span | `end = start + duration_ms` |
| `execution.is_error` | `error.type`, statut du span | |
| `execution.arguments`, `execution.result` | `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result` : **non exportés** ; à la place `noortrace.ref.arguments.sha256`, `.length`, `.redacted` | Les contenus restent chez le client. |
| `intent` | `gen_ai.output.messages` (texte de l'assistant), opt-in | Rédaction préalable. |
| `policy.*`, `approval.*`, `effects[]`, `context[]` | attributs `noortrace.policy.*`, `noortrace.approval.*`, événements de span `noortrace.effect`, liens de span vers `context[].sha256` | Pas d'équivalent GenAI. |
| `seq`, `prev_hash`, `hash`, `sig`, `org_id`, `journal_id`, `recorder_key_id` | `noortrace.journal.*` | Le span n'est pas la preuve : la preuve est le dossier. |

### 12.2 Projet IETF « agent audit trail » (draft-sharif-agent-audit-trail)

| Concept du projet | NOORTRACE v0 | Compatibilité |
|---|---|---|
| Enregistrement d'audit par action de l'agent | Événement (section 5) | Même granularité. |
| Chaînage par hachage du précédent | `prev_hash`, premier à zéro | Identique. |
| Canonicalisation JCS avant hachage | JCS v0 (section 4) | Identique, avec la restriction sur les nombres, qui est un sous-ensemble. |
| Hachage SHA-256 | SHA-256 avec préfixe de domaine | Le préfixe est propre à NOORTRACE ; un vérificateur du projet ne retrouverait pas nos hachages sans lui. À négocier : le préfixe sera exposé comme paramètre de profil. |
| Signature de l'enregistreur | Ed25519 (section 6.2) | Algorithme à confirmer dans le projet. |
| Arbre de Merkle RFC 6962 par lot | Section 9 | Identique, sauf la période vide (racine nulle), propre à NOORTRACE. |
| Champs de l'enregistrement | Les huit champs | Correspondance de noms à établir quand le projet se stabilise ; aucune donnée des huit champs n'est sans contrepartie prévue. |

### 12.3 SCITT (RFC 9943), reporté en v1

| Concept SCITT | NOORTRACE | Décision |
|---|---|---|
| Déclaration signée (COSE_Sign1) | Manifeste + `manifeste.sig` | v1 : enveloppe COSE du manifeste, en plus de la forme JSON. |
| Service de transparence | Registre (CT-4) + ancres (CT-5) | Le registre n'est pas un service SCITT ; un pont est envisageable. |
| Reçu (preuve d'inclusion signée) | `chemin.json` + `manifeste.sig` | v1 : reçu COSE sur le même chemin RFC 6962. |
| Identifiant d'émetteur | `org_id`, `recorder_key_id` | |

Reporté parce que v0 vise un vérificateur sans dépendance CBOR/COSE et parce que
les profils de reçus SCITT pour RFC 6962 sont encore en cours de définition.

## 13. Clés et comptes de test, vecteurs

Les vecteurs sont déterministes : horodatages fixes, nonces fixes, aucune
valeur aléatoire à l'exécution. Deux jeux de constantes coexistent et ne doivent
pas être confondus : celles de **l'exemple de référence** de ce document
(annexe A, sections 5 à 11 : journal `journal-principal`, cinq événements,
deux périodes) et celles des **vecteurs publiés** sous `spec/vecteurs/ct-1`
(journal `journal-sinistres`, douze événements, trois périodes). Les clés
d'enregistreur et les comptes d'approbateurs sont les mêmes dans les deux.

Clés et comptes communs :

| Clé | Dérivation | Valeur |
|---|---|---|
| Graine Ed25519 `rec-test-01` | `SHA-256(UTF-8("noortrace/vecteurs/v0/cle-enregistreur/rec-test-01"))` | `0x6215c33a2801ef7f21a894e98924eba8d72e3514f5fe7929ce0b595f5d39fa79` |
| Clé publique `rec-test-01` | RFC 8032 §5.1.5 depuis la graine | `0xe2116fdce7f27ff208971b6c821f9691a4a9a29bc407224eaf0c4b60c1174045` |
| Graine Ed25519 `rec-test-02` | `SHA-256(UTF-8("noortrace/vecteurs/v0/cle-enregistreur/rec-test-02"))` | `0x4aa9b030b0d9dbc1eb4e2619929bb7ace43b6479678c6162ea467c84a6bda5db` |
| Clé publique `rec-test-02` | idem | `0xfd08757fa4798c3c8757bbf5a0db49580cbcb80075ddb30f13f881b0f47aacb3` |
| `org_id` | `keccak256(UTF-8("assureur-demo"))` | `0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab` |

Constantes de l'exemple de référence (annexe A) :

| Grandeur | Dérivation | Valeur |
|---|---|---|
| `journal_id` | `keccak256(UTF-8("journal-principal"))` | `0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b` |
| Nonce période 1 | `SHA-256(UTF-8("noortrace/vecteurs/v0/nonce/periode-1"))` | `0xcfcd0a8277074d0839e4469fdced701c0fdf2855f1001e17d3fada335da05547` |
| Nonce période 2 | `SHA-256(UTF-8("noortrace/vecteurs/v0/nonce/periode-2"))` | `0x2b2b0095b99b60b2b3baae78815fd1590b4c01c6e63304ab0a682e5f6270f86d` |
| Nonce RFC 3161 du jeton de l'exemple de `points-de-controle.json` (révision 0.3, section 11.2) | 64 premiers bits de `SHA-256(UTF-8("noortrace/vecteurs/v0/ct-1/nonce-tsa/point-de-controle/exemple"))`, entier non signé | `0x74a6f4979421411e` (8405674686396055838) ; autorité : clés `tsa-test` et `ac-test` de `spec/vecteurs/ct-6/rfc3161/cles`, numéro de série 1001, `genTime` `20261103135302Z` |
| Attestation de l'exemple de `attestation-perimetre.json` (révision 0.4) | CT-7 §7.1 ; `rules_sha256` = `SHA-256(UTF-8("export fictif des règles de sortie du pare-feu, vecteurs CT-7"))` ; signée par les comptes 1 et 2 | `D_P` = `0x4481a2e47712539c4ca50f2eea3d6062ec11a70d497c153c1a6f707606657cfd` ; `rules_sha256` = `0xf36e414b01b7813795a3220703368246d2904119c701835cfbef527c2bfb23ae` |

Constantes des vecteurs publiés (`spec/vecteurs/ct-1/cles/cles-test.json`, qui
porte aussi les graines, les clés privées PKCS#8 et les comptes) :

| Grandeur | Dérivation | Valeur |
|---|---|---|
| `journal_id` | `keccak256(UTF-8("journal-sinistres"))` | `0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164` |
| Nonce période N (N = 1, 2, 3) | `SHA-256(UTF-8("noortrace/vecteurs/v0/nonce/journal-sinistres/periode-N"))` | période 1 : `0x20043d08510abdc2f2aa983921401083affcadb38760de64856927195c818dd3` ; période 2 : `0xa57b8896278fbd10b1e209de387295d6a5d2137e6f64a1f534b0e60129be9168` ; période 3 : `0x547f937bb769c72eb8faefc6511fbb9c0fd7f7341f0c5b73ffd7bc2214114da0` |
| Feuilles de l'arbre de 1000 (`merkle/arbres.json`) | `SHA-256(UTF-8("noortrace/vecteurs/v0/merkle/feuille/<i>"))`, i = 0 … 999 | feuille 0 : `0x9e341958a7bf201706ec15220c16236b59c0436818eb18061a7f0603f45cf989` |

Approbateurs : les comptes 1 à 3 du mnémonique Hardhat par défaut (`test test
test test test test test test test test test junk`, chemin `m/44'/60'/0'/0/i`),
jeu de trois au seuil de deux. Ces clés sont publiques et ne doivent jamais
porter de valeur.

| Compte | Adresse (minuscules) | Clé privée |
|---|---|---|
| 1 | `0x70997970c51812dc3a010c7d01b50e0d17dc79c8` | `0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d` |
| 2 | `0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc` | `0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a` |
| 3 | `0x90f79bf6eb2c4f870365e785982e1f101e93b906` | `0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6` |

Les signatures secp256k1 sont déterministes (RFC 6979) et les signatures
Ed25519 le sont par construction : deux implémentations conformes produisent
les mêmes octets que l'annexe A. La graine Ed25519 est la clé privée de 32
octets de la RFC 8032 ; en PKCS#8, elle s'écrit `302e020100300506032b657004220420`
suivi de la graine.

Les vecteurs publiés sous `spec/vecteurs/ct-1/` (index : `INDEX.md` de ce
répertoire ; générateur : `scripts/vecteurs/generer-ct1.mjs`, rejoué à
l'identique par `test/journal.test.js`) sont disposés ainsi :

| Répertoire ou fichier | Contenu | Attendu |
|---|---|---|
| `cles/cles-test.json`, `cles/cles.json` | les constantes ci-dessus, les clés de test et le `cles.json` des dossiers | égalité des dérivations |
| `jcs/cas-limites.json` | les cas limites de la section 4 (entrée en texte JSON, forme canonique ou `null` si invalide) | égalité octet par octet, ou refus |
| `journal-valide/` | douze événements, `hash`, `sig`, longueur canonique, `A` et `D_A`, pièces | chaîne valide, égalité |
| `journal-supprime/`, `journal-modifie/`, `journal-insere/`, `journal-insere-sans-cle/`, `journal-reordonne/` | le journal altéré | diagnostics et contrôles de la table 7.2 |
| `merkle/arbres.json` | arbres de 0, 1, 2, 3, 5, 8, 12 et 1000 feuilles, racines, preuves d'inclusion | égalité, preuves acceptées |
| `manifestes/` | trois périodes consécutives (dont une vide), signatures, `anchorFingerprint`, `PeriodMeta`, continuité, un manifeste discontinu | égalité, P-5 |
| `points-de-controle/` (révision 0.3) | séries complètes des points des trois périodes, `checkpointHash`, signatures, preuves de cohérence vers chaque manifeste, chaînage ; séries invalides `invalides/*.json` ; révision 0.5 : `evenements_partiels` de `attendu.json`, la série complète de la période 1 vérifiée avec `evenements/sans-5-a-9.json` (événements 1 à 4 et 10 à 12) et avec `evenements/evenement-5-altere.json` (tous les événements du journal, seq 5 modifié après scellement, `hash` et `sig` inchangés) | égalité, signatures et preuves acceptées, chaînage et monotonie ; règles violées (`rules_failed`) et non évaluées (`rules_not_evaluated`) : sans 5 à 9, `root` et `last_hash` non évaluées (`piece_hors_dossier`), aucune violée ; avec seq 5 altéré, `root` et `last_hash` violées, aucune non évaluée |
| `merkle/coherence.json` (révision 0.3) | preuves de cohérence entre les arbres publiés de `arbres.json` ; cas refusés | égalité, acceptation, refus |
| `dossiers/` | les dossiers de la section 11.5 ; révision 0.4 : les dossiers avec la partie `attestation-perimetre.json` (section 11.5) | `valide` ou liste exacte des contrôles en échec |

Le vérificateur indépendant Go de `spec/vecteurs/ct-1/verificateur-independant`
recalcule tout depuis ce document et confronte chaque valeur ; sa concordance
avec l'implémentation de référence est la condition de publication des vecteurs.
Révision 0.6 : le module rend le code 1 quand une famille de cette table est
absente de la racine qu'il lit, ou quand il n'a recalculé aucune valeur ; un
« tout concorde » rendu sans rien comparer n'est pas une concordance (revue de
sécurité de l'étape 8). Ses cas sont comptés contre l'`INDEX.md` de la racine.
Révision 0.4 : pour AT-3, il PEUT reprendre sans modification la courbe
secp256k1 du vérificateur Go de `spec/vecteurs/ct-3/verificateur-independant`
(`secp256k1.go`, avec l'en-tête « Copié sans modification de … »), le renommage
d'un identifiant propre au module (`modP` en `modPEd25519`) pour éviter le
conflit de noms étant admis ; sa copie de `spec/vecteurs/ct-2` suit la règle de
copie existante de ce module (`ct1_secp256k1.go`).

## 14. Décisions ouvertes de l'architecture closes par CT-1

**Décision 1 — granularité.** Close : un événement par appel d'outil
(`tools/call`), un événement par échange avec le modèle (une requête et sa
réponse), un événement par décision d'approbation, un événement par changement
du journal sur lui-même ; un lot par heure UTC. Justification : l'appel d'outil
est l'unité d'action observable au mandataire et l'unité que la politique
évalue ; une granularité plus fine (par message) n'ajouterait que des événements
sans action, une plus grosse (par exécution d'agent) empêcherait de prouver un
appel sans révéler les autres, ce que le dossier exige. L'heure est la période
du contrat `PeriodRegistry` et le pas d'ancrage qualifié de l'architecture ; un
lot plus court multiplierait le coût d'horodatage sans réduire la fenêtre de
réécriture en dessous de ce que la contresignature interne optionnelle couvre.
Le coût et la latence restent à mesurer en phase 2 (CT-2), mais cette mesure ne
changera pas le format : un événement dont la pièce est volumineuse reste de
taille bornée, puisque les pièces sont des références.

**Décision 5 — version 0 du format d'export.** Close : le format v0 est celui
de ce document, figé par ses trois schémas et ses vecteurs ; `version: 0` dans
l'événement, le manifeste et le dossier. Une modification ultérieure du
format, issue de la revue de la porte 1 ou du prototype, produit une version 1
avec ses propres préfixes de domaine (`…/v1`) ; un vérificateur v1 continue
d'accepter v0. Ce qui est délibérément laissé à v1 : les formats
d'export (section 12), l'enveloppe COSE, les hachages de bord dans le manifeste.

## 15. Ce que cette version ne couvre pas

- **La date.** Sans les contrôles 4 et 5 (CT-5), rien dans un dossier CT-1 ne
  prouve à quel moment un événement a existé ; `ts` est l'horloge de
  l'enregistreur, déclarative.
- **L'ancre et le registre.** Sans le contrôle 8 (CT-6), rien ne prouve que le
  manifeste a été enregistré ni que la clé de l'enregistreur était inscrite ;
  `cles.json` et `approver_set` sont déclaratifs, avec leur source.
- **La légitimité des approbateurs.** Le contrôle 7 établit que les adresses
  nommées ont signé et atteignent le seuil déclaré ; que ces adresses soient
  membres du `CuratorSet` de l'organisation à cet instant relève du contrôle 8.
- **L'inclusion des événements d'approbation.** `approbations.json` prouve leur
  forme et leurs signatures, pas leur inclusion dans une période ; chacun se
  prouve par son propre dossier.
- **Les événements au-delà des voisins.** La chaîne n'est contrôlée que sur
  trois événements ; la période entière est couverte par la racine.
- **Les pièces.** Le dossier ne contient ni arguments, ni résultats, ni
  documents ; il contient leurs références. Le client les joint s'il le décide.
- **Le contenu des effets.** `effects` est ce que l'enregistreur a déclaré voir,
  pas une preuve que le système cible a changé.
- **La sémantique des règles et des tickets** (CT-3), **la sérialisation des
  pièces avant hachage et la rédaction** (CT-2), **la ligne de commande et la
  sortie du vérificateur** (CT-6).
- **Le prompt système.** `code.prompt_version` est l'empreinte du prompt tel
  qu'il est stocké ; si le client le stocke en clair, cette empreinte permet de
  confirmer un prompt deviné (recherche par dictionnaire sur un texte court) et
  circule dans tout dossier. La rédaction du prompt avant stockage, ou son
  remplacement par un identifiant de version nommé, relèvent de CT-2.
- **Les hachages de bord** (`hash` du premier et du dernier événement) dans le
  manifeste : la racine les couvre, et la continuité de chaîne entre deux
  périodes se contrôle sur les événements eux-mêmes ; à reconsidérer en v1 si
  un réviseur demande à contrôler la jonction sans les événements.
- **La compression, le chiffrement et le transport** des dossiers.
- **Les nombres non entiers** dans toute structure hachée.
- **La cadence, la file et les prestataires des points de contrôle**
  (révision 0.3). CT-1 fixe le format du point, sa preuve de cohérence et les
  vérifications K- ; l'intervalle (`checkpoint_interval_s`), la production à
  la clôture et la copie des points relèvent de CT-2 ; les cadences
  d'ancrage, la file d'attente, la reprise et le choix des prestataires
  relèvent de CT-5 ; la vérification de la partie dans les contrôles et
  l'énoncé relèvent de CT-6 (révision 0.2).
- **La série des points.** Le dossier ne porte qu'un point : le chaînage,
  la monotonie et la cadence se contrôlent sur la série, hors du dossier
  (section 10.9).
- **Le périmètre de capture** (révision 0.4). La partie
  `attestation-perimetre.json` prouve, quand AT-1 à AT-4 réussissent, que
  des adresses du jeu déclaré ont signé une déclaration du périmètre, et,
  avec AT-6, qu'un événement signé par la clé de l'événement prouvé
  l'inscrit, de rang et d'instant déclaré au plus ceux de l'événement ; elle
  ne prouve pas que le périmètre est exact, ni que rien n'a contourné la
  capture, ni que le jeu déclaré est celui du registre, ni que l'ensemble de
  politique de l'événement porte l'attestation (AT-7 ne compare que des
  noms). L'appartenance de l'inscription à la chaîne se prouve, comme une
  décision de `approbations.json`, par son propre dossier.
- **La demande d'un appel relayé** (complément du 2026-11-16, décision du
  porteur). Le contrôle 7 prouve que les approbateurs ont signé la demande
  que nomment `request_hash` et `ticket` (section 6.3) ; A-4 ne cherche
  cette demande que parmi les voisins, et rien ne compare son outil, sa
  référence d'arguments ni sa délégation à ceux de l'appel relayé (CT-6
  §7.2). Joindre l'événement de demande au dossier d'un appel relayé et
  faire comparer ces trois éléments par A-4 est à l'ordre du jour de la
  prochaine révision de CT-1 ; ce changement toucherait le schéma du
  dossier (une partie facultative de plus en 11.2), l'exportateur de CT-2,
  les vérificateurs et tous les vecteurs de dossiers.

## 16. Alignement avec le dépôt

Points du dépôt que cette spécification a rendus caducs, avec leur état :

| Emplacement | Avant CT-1 | Attendu par CT-1 | État |
|---|---|---|---|
| `contracts/PeriodRegistry.sol`, commentaire de `PeriodMeta.periodHash` | « keccak256 du manifeste canonique » | « SHA-256 du manifeste canonique préfixé (CT-1 §10.2) ; opaque pour le contrat » | fait |
| `scripts/e2e/dev-roundtrip.mjs`, calcul d'essai | `keccak256(canonical(manifest))`, `version: 1`, manifeste d'essai | `periodHash` de la section 10.2 (`scripts/lib/journal.mjs`), `version: 0`, manifeste conforme au schéma | fait |
| `ARCHITECTURE.md`, exemple d'événement | `sha256:…`, `sig: {alg, key_id, value}`, `arguments_hash` | Forme de la section 5 (`0x…`, `recorder_key_id` + `sig`, références) | fait |
| `ARCHITECTURE.md`, « Modèle d'événement » : le manifeste porte « les hachages de bord » | hachages de bord dans le manifeste | la version 0 n'en porte pas (section 15) : le manifeste porte la racine, `first_seq` et `last_seq` | fait |
| `ARCHITECTURE.md`, « Dossier et vérification » : le dossier contient « les hachages de ses voisins » | hachages des voisins | les voisins complets (`voisins.json`, section 11.2), dont les hachages se recalculent (C-2) | fait |
| `spec/README.md`, disposition des vecteurs | `jcs/`, `evenements/`, `chaines/`, `arbres/` (n = 0, 1, 2, 3, 5, 8) | la disposition publiée (section 13 et `spec/vecteurs/ct-1/INDEX.md`) | fait |

`scripts/lib/noortrace.mjs` ne calcule pas `periodHash` (c'est
`scripts/lib/journal.mjs` qui le fait) ; ses `periodDigest`, `registerDigest`,
`revokeDigest` et `anchorFingerprint` sont conformes à cette spécification tels
quels.

## 17. Révisions

**Version 0.1** (octobre 2026) : première rédaction, soumise à la porte 1.

**Version 0.2** (21 octobre 2026) : révision après la confrontation de
l'implémentation de référence et du vérificateur indépendant Go (section 16) :
constantes de l'exemple distinguées de celles des vecteurs (section 13), tous
les symptômes rapportés (section 7.2), famille `jcs/`, cascades listées dans
les `attendu.json` (section 11.5), renvois textuels à CT-4 et CT-6.

**Version 0.3** (25 octobre 2026). Ajouts seuls ; aucun format v0 (événement,
manifeste, dossier à douze parties, objets `A` et `R`, signatures, six
préfixes de domaine) n'est retiré ni modifié, et les quarante dossiers de la
section 11.5 gardent leur verdict et leur liste exacte de contrôles en échec :

- **Point de contrôle** (sections 10.5, 10.6) : nouveau document, tête signée
  de l'arbre de la période en cours à cadence courte (défaut 60 s, et à la
  clôture), onze clés sous le hachage et la signature dans l'objet, préfixes
  `noortrace/point-de-controle/v0\n` et
  `noortrace/signature-point-de-controle/v0\n`, règles de chaînage et de
  monotonie, dernier point égal au manifeste, point sans événement admis ;
  schéma `point-de-controle-v0.schema.json`.
- **Preuve de cohérence** (section 10.7) : algorithmes de génération et de
  vérification de la RFC 9162 §2.1.4 reproduits, cas de bord fixés,
  obligation d'exécuter l'algorithme ; exemple complet (section 10.8).
- **Partie facultative `points-de-controle.json`** (sections 11.1, 11.2) :
  treizième partie du dossier, index à douze ou treize parties, point couvrant
  l'événement, preuve de cohérence vers le manifeste, ancres embarquées en
  base64 (jeton RFC 3161, référence au registre, preuve OpenTimestamps) ;
  `dossier-v0.schema.json` étendu de façon compatible (`$defs`
  `points_de_controle`, `preuve_coherence`, `ancre_rfc3161_point`,
  `ancre_registre_point`, `ancre_ots_point`, `base64`).
- **Vérifications K-1 à K-9** (section 11.4), portée des ancres d'un point et
  fenêtre de réécriture (section 10.9), convention base64 (section 3), note de
  la section 7.2, termes (section 2), constantes et familles de vecteurs
  (sections 11.5 et 13), limites (section 15).

Alignement de la révision 0.3 avec le dépôt. « fait » : dans cette révision ; « à
faire » : attendu d'une autre révision ou d'une autre spécification, nommée ; aucune
ligne ne change de format.

| Emplacement | Avant | Attendu par la révision 0.3 | État |
|---|---|---|---|
| `spec/schemas/point-de-controle-v0.schema.json` | — | schéma du point (section 10.5), draft 2020-12, mode strict | fait |
| `spec/schemas/dossier-v0.schema.json` | douze parties exactement | index à douze ou treize parties (`oneOf` de deux tuples, mode strict), `$defs` de la partie et de ses ancres ; les 40 dossiers de CT-1 et les 50 de CT-6 restent valides | fait |
| `scripts/lib/journal.mjs` | arbre, inclusion, manifeste, dossier à douze parties | préfixes `P_K`, `P_SK` ; construction, hachage, signature et vérification d'un point ; `preuveCoherence`, `verifierCoherence` (section 10.7) ; partie `points_de_controle` (treizième, facultative) dans `indexDossier` et `verifierDossier` ; K-1 à K-6 (K-7 à K-9 dans `verificateur.mjs`, avec `horodatage.mjs`, `registre.mjs`, `ots.mjs` sur `checkpoint_hash`) ; `choisirPointCouvrant` avec les ancres (section 11.2) ; prérequis de K-2 à K-9 (section 11.4) ; registre de schémas à quatre entrées | fait (avec CT-5 ; précisions de la revue faites) |
| `scripts/vecteurs/generer-ct1.mjs`, `spec/vecteurs/ct-1/INDEX.md` | familles de la section 13 | familles `points-de-controle/` et `merkle/coherence.json`, dossiers avec la partie (section 11.5), dont `valide-seq-7-point-de-cloture` et `invalide-k1-double-defaut` ; deux générations identiques ; les entrées existantes inchangées octet pour octet | fait |
| `test/journal.test.js` | inclusion confrontée aux vecteurs de Certificate Transparency | cohérence confrontée aux mêmes vecteurs publics (section 10.7 : `(1, 1)`, `(1, 8)`, `(6, 8)`, `(2, 5)`, `(6, 7)` et leurs sondes, toute paire `1 ≤ m ≤ n ≤ 64`) ; `PROOF(1..4, D[5])`, `MTH(D[0:3])`, K1 à K6 de la section 10.8 ; exemples annotés `point-de-controle` et `points_de_controle` de ce document validés et recalculés ; rejeu de `merkle/coherence.json` et de `points-de-controle/attendu.json` ; `choisirPointCouvrant` | fait |
| `spec/vecteurs/ct-1/verificateur-independant` | douze parties exactement (`dossier.go`) ; inclusion seule (`merkle.go`) | treizième partie facultative ; point, hachage, signature ; cohérence ; K-1 à K-6 (K-7 à K-9 hors périmètre, comme les contrôles 4, 5 et 8) ; nouvelles familles de vecteurs ; aucune K- au rapport sans la partie (section 11.4, CT-6 EX-5.7) | fait |
| CT-6 (révision 0.2) | huit contrôles sans la partie ; exemples des sections 8.5 et 8.6 (empreinte de `dossier-v0.schema.json`) | vérification de la partie (K-1 à K-9) dans les contrôles, raison de non-exécution, proposition d'énoncé, section 7 ; exemple JSON de la section 8.6 à régénérer, l'empreinte du schéma de dossier ayant changé avec cette révision | fait (CT-6 révision 0.2, 2026-10-25 : §5.4, §7.9, §9.9, §10.9, §11.9, §13.4) ; exemple 8.6 à régénérer avec le code |
| CT-4 §6.4 | une ligne (`noortrace/periode/v0`) | ligne `noortrace/point-de-controle/v0` = `0x72c486c933f8fb8fef2c726539023e8fd80113cc0ca89e3fdf1314d553932178`, ancre d'un point de contrôle (section 11.2) | fait (CT-4 révision 0.3, texte : table de §6.4 et EX-6.6 ; constante des bibliothèques faite ; vecteur `doctypes.json` et `ancrer --point` à faire, CT-5 §9.5) |
| CT-5 | — | production des ancres des points (registre, RFC 3161 au plus toutes les 300 s par défaut, OpenTimestamps), file d'attente et reprise sans bloquer l'agent, conservation, contraintes des prestataires, formule de coût | fait (CT-5 version 0.2, 2026-10-26) ; code et vecteurs faits |
| CT-2 | pas de point de contrôle ; contresignature interne « à la minute » de l'architecture non formatée | production des points (`checkpoint_interval_s`, alignement, clôture), série `points/periode-<period_start>.ndjson`, copie WORM des points avec les segments (§12.6) | fait (CT-2 révision 0.4, 12.10) ; code de l'enregistreur à faire |
| `spec/README.md` | CT-1 version 0.2 ; table des schémas sans le point ; commandes `ajv` sans `-r point-de-controle-v0.schema.json` | CT-1 version 0.3 ; ligne du schéma du point ; `-r spec/schemas/point-de-controle-v0.schema.json` dans toute commande qui charge le schéma de dossier (le schéma de dossier le référence par son `$id`) | fait (index et vecteurs) |
| `README.md`, `README.fr.md`, `ARCHITECTURE.md`, `CHANGELOG.md` | « contresignature interne à la minute en option » ; fenêtre de réécriture « une heure » | point de contrôle formaté par CT-1 0.3 et ancré par CT-5 ; fenêtre bornée au point (section 10.9) ; révision 0.3 au journal des changements | à faire (documents racine) |

**Version 0.4** (26 octobre 2026). Ajouts seuls ; aucun format v0
(événement, manifeste, dossier à douze ou treize parties, objets `A` et
`R`, signatures, huit préfixes de domaine, point de contrôle) n'est retiré
ni modifié, et les quarante dossiers de la section 11.5, comme les dix de la
révision 0.3, gardent leur verdict et leur liste exacte de contrôles en
échec :

- **Partie facultative `attestation-perimetre.json`** (sections 11.1,
  11.2) : quatorzième partie du dossier, déclarée seulement après la
  treizième ; index à douze, treize ou quatorze parties ; l'attestation
  signée de CT-7, le jeu déclaré, l'inscription facultative (événement de
  politique et document de politique en base64) ; préfixe
  `noortrace/attestation-perimetre/v0\n`, condensé Keccak-256 et signature
  EIP-191 reproduits de CT-7 ; `dossier-v0.schema.json` étendu de façon
  compatible (`$defs` `attestation_perimetre`, `base64_document`), et
  nouveau schéma `attestation-perimetre-v0.schema.json`.
- **Vérifications AT-1 à AT-7** (section 11.4) : forme (dont une validité
  d'au plus 366 jours), condensé, signatures, seuil, liaison au dossier,
  inscription (signée par la clé de l'événement prouvé, sinon non exécutée,
  `ancre_absente`), version de politique (comparaison de noms) ; priorité de
  la raison `partie_absente` ; signalées sans rendre le dossier invalide ;
  D-2 inchangée.
- Termes (section 2), convention base64 (section 3), constantes et vecteurs
  (sections 11.5, 13), limites (section 15), préfixe (annexe B).

Alignement de la révision 0.4 avec le dépôt. « fait » : dans cette révision ; « à
faire » : attendu d'une autre révision, nommée ; aucune ligne ne change de format.

| Emplacement | Avant | Attendu par la révision 0.4 | État |
|---|---|---|---|
| `spec/schemas/attestation-perimetre-v0.schema.json` | — | schéma de l'attestation, de l'attestation signée, du jeu déclaré et des cas de `ct-7/attestations`, draft 2020-12, mode strict | fait |
| `spec/schemas/dossier-v0.schema.json` | douze ou treize parties | douze, treize ou quatorze parties (`oneOf` de trois tuples), `$defs/attestation_perimetre` et `$defs/base64_document` ; les 50 dossiers de CT-1 et les 68 de CT-6 restent valides | fait |
| `scripts/lib/journal.mjs` | treize parties | `PARTIE_ATTESTATION_PERIMETRE`, raison « aucune attestation de périmètre », quatorzième partie dans `assemblerDossier`, `reindexerDossier` et `verifierDossier`, AT-1 à AT-7 (par `scripts/lib/securite.mjs`) exclues du verdict ; registre de schémas à cinq entrées | fait (code de l'attestation) |
| `scripts/vecteurs/generer-ct1.mjs`, `spec/vecteurs/ct-1/INDEX.md` | familles de la révision 0.3 | dossiers de la section 11.5 (journal rejoué de CT-7 §7.5) ; entrées existantes inchangées octet pour octet | fait (code de l'attestation) |
| `test/journal.test.js` | — | exemples annotés `attestation_perimetre` validés et recalculés (SHA-256 de 11.1, `D_P` de la section 13) ; rejeu des dossiers nouveaux | fait (code de l'attestation) |
| `spec/vecteurs/ct-1/verificateur-independant` (et sa copie de `ct-2`) | treize parties | quatorzième partie ; AT-1 à AT-7 ; aucune AT- au rapport sans la partie | fait (code de l'attestation) |
| CT-6 | révision 0.2 | rattachement des AT-, raisons, fragment FP, `facts.perimeter`, AV-AT- (révision 0.3) | fait (CT-6 révision 0.3, même livraison) |
| CT-7 | — | attestation de périmètre (section 7), condensé et signature, inscription, vecteurs `ct-7/attestations` | fait (CT-7 version 0.1, même livraison) |
| CT-2 | politique sans `perimeter` | membre `policy.perimeter` et unicité des noms de version de politique (CT-7 PA-8, PA-9) | à faire (proposition de CT-7, révision de CT-2 à décider) |
| `spec/README.md` | CT-1 version 0.3 ; quatre schémas de CT-1 | CT-1 version 0.4 ; ligne du schéma `attestation-perimetre-v0` ; `-r spec/schemas/attestation-perimetre-v0.schema.json` dans toute commande qui charge le schéma de dossier | fait |
| `README.md`, `README.fr.md`, `ARCHITECTURE.md`, `CHANGELOG.md` | dossier à douze ou treize parties | quatorzième partie facultative `attestation-perimetre.json`, déclarative, rapportée « déclarée, non prouvée », sans effet sur le verdict | à faire (alignement des documents racine) |

**Version 0.5** (3 novembre 2026), après le figeage de la conception v1.0 :
passages que le texte ne tranchait pas et contradictions relevés pendant la
construction (bibliothèque noyau écrite depuis le seul texte, implémentation
de référence, binaire de CT-6, vérificateur indépendant), tranchés dans le
texte. Aucun format v0 (événement, manifeste, dossier, objets `A` et `R`,
signatures, préfixes, point de contrôle, attestation) n'est retiré ni
modifié ; aucun identifiant de contrôle n'est ajouté, retiré ni renuméroté ;
les soixante-dix dossiers, les journaux, les séries de points et les
manifestes publiés gardent leur verdict et leurs listes exactes :

- **Parties défectueuses** (section 11.4) : contradiction entre la section
  11.4 (« non exécutés ») et les cascades de la section 11.5 levée en faveur
  des vecteurs ; contrôle porteur de chaque partie ; cinq cas de partie
  inexploitable (fichier manquant ou non ordinaire : D-2 seule ; au-delà de
  la limite : contrôle porteur, SHA-256 non comparé ; pas du JSON ou trop
  profond : contrôle porteur ; sans forme canonique : E-2 ; pas un objet :
  contrôle porteur) ; partie contraire à son schéma exploitable, relations
  évaluées sur les valeurs lues et non tenues pour un terme absent, mal typé
  ou incalculable ; exceptions de `dossier.json`, `cles.json` et
  `points-de-controle.json` ; `dossier.json` à clé en double : E-2 ; table
  des lectures ; statut de E-1 à E-11 sur plusieurs événements ; limites de
  taille de CT-6 EX-4.13 rappelées (sept parties JSON v0 à 16 Mio) ;
  dépendances de K-1 (P-1 non réussie, `evenement.json` inexploitable) et
  liaisons de `tree_size` ; parties réservées présentes et ancres non nulles
  pour un vérificateur de CT-1 seul.
- **Lignes de la table 11.4** : D-1 compare aussi `org_id` et `journal_id` ;
  D-2 et la raison d'absence (chaîne non vide, section 3) ; E-1 (dates,
  identifiants non nuls) ; E-3 renvoie à sa règle exacte (section 5.3) ;
  E-4 (chaîne non vide) ; E-9 (une signature sans approbateur échoue) ; P-1
  (identifiants non nuls, `generated_at`) ; A-1 (raison exacte « aucune
  approbation liée ») ; A-4 (demande reconnue au seul hash ; `voisins.json`
  inexploitable) ; AT-1 (dates de l'inscription).
- **Règle exacte de E-3** (section 5.3) : appel d'outil, échange, décision,
  rotation, changement de politique ; effets vides d'un appel retenu ou
  refusé et d'une décision ; `delegation.launched_by` d'un événement du
  journal sur lui-même.
- **Encodage et forme canonique** (sections 3 et 4) : UTF-8 mal formé et
  marque d'ordre d'octets (pas du JSON), substitut écrit en octets (E-2),
  chaîne non vide, identifiants nuls, profondeur d'au plus 128.
- **Journal** (section 7.2) : analyse des `seq` sur tout le fichier,
  `cles.json` comparé à chaque événement, ordre et types des symptômes.
- **Clé en vigueur d'un point** (section 10.5, règle 5) quand l'événement
  `last_seq` manque ; règles de série `root` et `last_hash` quand des
  événements manquent : non évaluées (`rules_not_evaluated`), jamais
  violées ni remplacées par une valeur par défaut (section 10.5).
- Sections 11.1 (raisons d'absence) et 11.5 (cascades rattachées aux règles
  de 11.4).
- **Compléments du même jour, après l'alignement des quatre implémentations**
  (bibliothèque noyau, référence, binaire de CT-6, vérificateur indépendant)
  sur cette révision et sur CT-6 révision 0.4, qui ont relevé trente-cinq
  passages encore ouverts ; CT-6 (révision 0.4, complétée le même jour) dit
  la même chose : voisin qui n'est pas un objet, ou membre `previous`/`next`
  absent (règle unique, section 11.4) ; `approval` ni nul ni objet et
  `execution.tool` qui n'est pas une chaîne ; règle d'origine de C-2 sur les
  voisins ; « sauf s'il échoue sur ce qu'il lit des autres parties » défini
  et illustré ; A-1 avec `approval` nul et `approbations.json` déclarée
  présente mais absente du répertoire (A-1 et D-2 en échec) ; K-6 jugée sur
  l'événement prouvé quand `last_seq` est le sien, quel que soit
  `voisins.json` ; raison `prerequis_en_echec` d'une vérification de CT-6
  non exécutée par un vérificateur de CT-1 seul, et partie réservée trop
  grande non vérifiée pour lui ; attestation au-delà de 64 Mio : code 2 ;
  profondeur du document de politique (section 4, règle 7) ; journal :
  réordonnancement parmi les `seq` entiers, hash incalculable (`rupture`),
  `ts` qui n'est pas une date (`horodatage`) ; série de points : liste fermée
  des noms de règle, raison `prerequis_en_echec` quand un événement manque
  et un autre ne se hache pas, ordre et unicité des entrées de
  `rules_failed` et `rules_not_evaluated`, règles qui lisent `cles.json` sans
  lui ; forme de `attendu.json` (section 11.5 : `exit_code`, `error_kind`
  pour le code 2) ; famille `points-de-controle/` décrite telle qu'elle est
  publiée (section 13, `evenements_partiels`).

Alignement de la révision 0.5 avec le dépôt. Le texte a d'abord été révisé
seul ; chaque ligne nomme le comportement à changer, que les sections citées
décrivent en entier. L'alignement est fait le 3 novembre 2026, et chaque
ligne dit où il est éprouvé.

| Emplacement | Avant | Attendu par la révision 0.5 | État |
|---|---|---|---|
| `paquets/noyau` | lectures de son `LISEZMOI.md` | D-1 compare `org_id` et `journal_id` ; raison d'absence et `policy.redaction` : chaîne non vide ; A-1 : raison exacte ; décision à effets non vides : E-3 ; `policy_version` d'un événement de politique au plus 128 caractères et `delegation.launched_by` des événements du journal (E-3) ; borne de profondeur 128 par défaut ; relations à terme mal typé ou incalculable en échec (M-1, C-1, E-11 et les autres, au lieu de non exécutées ou réussies) ; `evenement.json` inexploitable : P-1, P-5 (par `cles.json`) et E-2 non exécutées sauf échec ; K-6 avec `voisins.json` inexploitable : sans raison admise ; série de points : `root` et `last_hash` non évaluées (et non violées) pour un événement non fourni, `rules_not_evaluated` au rapport ; ordre des symptômes d'un journal (origine dans le premier temps ; insertions, suppressions, réordonnancements par sorte) | fait (`test/noyau.test.js`, describe « révision 0.5 de CT-1, révision 0.4 de CT-6 », et `test/noyau-vecteurs.test.js` : 305 cas réussis) |
| `scripts/lib/journal.mjs`, `scripts/lib/verificateur.mjs`, `scripts/verify/dossier.mjs` (implémentation de référence) | — | partie au-delà de sa limite : D-2 n'échoue pas ; `dossier.json` à clé en double ou sans forme canonique : E-2, non le code 2 ; `dossier.json` au-delà de 1 Mio : D-1, non le code 2 (côté CT-6, voir sa révision) ; partie manquante : A-1 non exécutée (D-2 seule), sauf `approval` nul et `approbations.json` déclarée présente (A-1 en échec) ; `evenement.json` inexploitable : D-1, E-1 à E-11, P-1 et P-5 (par `cles.json`) non exécutées sauf échec ; marque d'ordre d'octets et UTF-8 mal formé : contrôle porteur, non E-2 ; `cles.json` contraire à la première partie de E-8 : E-11 et P-5 non exécutées ; A-4 et K-6 avec `voisins.json` inexploitable : sans raison admise ; A-4 exécutée quand `approval` n'est pas nul et `approbations.json` absent ou inexploitable ; E-3 : effets d'un appel retenu ou refusé, `approval` non nul avec `refuse`, `result`, `duration_ms`, `is_error` d'un appel, `delegation.launched_by`, `policy_version` non vide et au plus 128, ticket laissé à E-5 ; E-1 sans `valid_from` de l'annonce de rotation ; E-4 : chaîne de blancs refusée ; raisons : U+0085 est un blanc ; relations à terme mal typé ou incalculable en échec (M-3, P-2, A-2 pour un `seq` en chaîne ; C-1 et A-2 pour un `ts` qui n'est pas une date existante) ; `org_id` nul : E-1 ; `verifierChaine` : E-1 à E-11 pour chaque événement, `cles.json` du journal comparé à chaque événement ; `cleEnVigueurPoint` : règle de la section 10.5 quand l'événement `last_seq` manque ; `verifierSeriePointsDeControle` : `root` et `last_hash` évaluées point par point (aujourd'hui sautées pour toute la série dès qu'un événement de la période manque), sans 32 octets nuls à la place d'un événement précédent manquant, et `rules_not_evaluated` au rapport ; profondeur comptée sur les conteneurs (déjà) | fait (`test/journal.test.js`, describe « CT-1 révision 0.5 : règles tranchées » ; `test/verificateur.test.js`, rejeu des quatre-vingt-dix-sept dossiers) |
| `verificateur/` (binaire Go de CT-6) | — | E-3 d'un appel d'outil : politique, statut et approbation (aujourd'hui non contrôlés : un appel `a_approuver` exécuté sans approbation passe), échange avec `approval`, effets vides, `launched_by` ; E-9 sur toutes les signatures ; E-4 : chaîne non vide ; D-1 : `org_id`, `journal_id` ; A-1 : raison exacte « aucune approbation liée » ; A-4 et K-6 avec `voisins.json` inexploitable : sans raison admise ; `evenement.json` inexploitable : D-1 non exécuté ; raisons : U+FEFF est un blanc ; `org_id` nul : E-1 ; enveloppe de `voisins.json` ou de `approbations.json` contraire au schéma : C-2, C-3, P-3, A-2, A-3 exécutées ; substitut écrit en octets : E-2 ; dates de l'inscription : AT-1 ; `attestation-perimetre.json` sans forme canonique (clé en double hors de `signed.attestation`) : AT-1 en échec (aujourd'hui réussie, et l'attestation retenue) ; profondeur comptée sur les conteneurs (aujourd'hui 128 conteneurs refusés si le dernier n'est pas vide) | fait (`go test ./...` dans `verificateur/`, dont `dossier/revision05_test.go` ; son `LISEZMOI.md` renvoie aux règles du texte) |
| `spec/vecteurs/ct-1/verificateur-independant` (et sa copie `ct1_*.go` de `spec/vecteurs/ct-2/verificateur-independant`) | — | partie manquante : D-2 seule ; limites de taille ; profondeur ; marque d'ordre d'octets et UTF-8 mal formé : contrôle porteur ; partie réservée présente : jamais « valide » ; index sans forme canonique : E-2 (un nombre non entier dans l'index est aujourd'hui accepté) ; index illisible : code 2 ; K-1 non exécutée quand P-1 n'a pas réussi ; `chemin.json` contraire au schéma : M-1, M-3 exécutées ; `approver_set` à membre en trop : A-3 exécutée sur ses valeurs ; `cles.json` contraire à la première partie de E-8 : E-11, P-5 non exécutées ; A-4 et K-6 avec `voisins.json` inexploitable : sans raison admise ; E-3 : effets, `policy_version` ; E-4 : chaîne non vide ; raisons : U+FEFF est un blanc ; relations à terme incalculable en échec (C-1, P-2, E-11, A-2 pour un `ts` qui n'est pas une date existante) ; contrôle de chaîne : analyse des `seq` sur tout le fichier, `cles.json` comparé à chaque événement ; clé en vigueur quand l'événement `last_seq` manque ; `ControlerSerie` : `root` et `last_hash` point par point, sans `RacineVide` à la place d'un événement précédent manquant, et règles non évaluées rapportées | fait (`go run . ..` dans les deux modules : « tout concorde ») |
| `scripts/vecteurs/generer-ct1.mjs`, `spec/vecteurs/ct-1` | soixante-dix dossiers | dossiers nouveaux, un par règle tranchée qu'aucun vecteur ne fixe : raison de blancs (D-2), `approval` nul et autre raison (A-1), index d'un autre journal (D-1), `policy.redaction` vide (E-4), décision à effets et appel retenu à effets (E-3), appel `a_approuver` exécuté sans approbation (E-3), `seq` en chaîne (cascade de 11.4), partie manquante (D-2 seule), partie au-delà de sa limite, profondeur 128 et 129, marque d'ordre d'octets, substitut en octets, signature en trop (E-5, E-9), date inexistante de l'inscription (AT-1) ; journal dont `cles.json` est d'une autre organisation ; série dont un point a `last_seq = 0` et une autre clé ; série de la période 1 vérifiée sans les événements 5 à 9 (`root` et `last_hash` dans `rules_not_evaluated`, `piece_hors_dossier`, aucune règle violée) et la même série vérifiée avec tous les événements du journal dont seq 5 est modifié après scellement (`evenements/evenement-5-altere.json` : `root`, `last_hash` violées ; un événement altéré parmi 1 à 4 ne servirait pas, aucun point n'engageant 1 à 4 sans 5) | fait (vingt-sept dossiers, section 11.5 ; `journal-cles-autre-organisation/`, `journal-seq-chaine/`, `journal-ts-inexistant/`, `journal-non-canonique/` ; `points-de-controle/invalides/periode-1-cle-last-seq-0.json`, `periode-1-cle-inconnue.json`, `periode-1-tree-size-trop-grand.json` ; `points-de-controle/evenements/`) |
| CT-6 | EX-4.11 à EX-4.15, EX-5.9 | même règle pour la partie manquante (D-2 seule), la limite (sept parties ; `dossier.json` au-delà de 1 Mio : D-1), l'index à clé en double (E-2) et la profondeur (définition de la section 4) ; K-6 sans raison admise quand `voisins.json` est inexploitable | fait (CT-6 révision 0.4) |
| `spec/README.md`, CT-9 (table de la section 5.2 et ligne TC-1) | CT-1 version 0.4 ; renvoi de TC-1 à la ligne 2160 | CT-1 version 0.5 ; ligne de l'occurrence de « CT-9 » en section 12 après cette révision | fait (`spec/README.md` ; plan de tests, révision 0.3) |
| `paquets/noyau/LISEZMOI.md` | section « Lectures de CT-1 » | lectures devenues règles du texte, renvoyées aux sections de la révision 0.5 | fait (section « Règles de CT-1 révision 0.5 appliquées ») |

**Version 0.6** (14 novembre 2026), textuelle et minimale : suites de la
revue de sécurité interne de l'étape 8. Aucun format v0 n'est retiré ni
modifié ; aucun dossier ni journal publié ne change de verdict ni de liste de
contrôles en échec ; aucun schéma ne change.

- **A-2** (section 11.4) : les décisions de `events` sont jugées une à une
  dans la limite des 1 024 que le schéma admet (CT-6 EX-15.1) ; au-delà, A-1
  échoue par le schéma et A-2 compte et nomme les éléments en trop, qui ne
  sont ni contrôlés ni rapportés un à un ; `events` vide fait échouer A-2
  (« aucun événement de décision »). Motif : un `approbations.json` dans sa
  limite de taille mais à très nombreux événements épuisait la mémoire du
  vérificateur ; la bibliothèque noyau applique la borne, le vérificateur de
  référence et le binaire de CT-6 doivent appliquer la même ; la lecture
  « vide » tranche la discordance entre la référence et le module Go sur un
  `approbations.json` dont `events` est vide (vecteur à publier avec la
  révision).
- **Section 13** : le vérificateur indépendant Go rend le code 1 quand une
  famille est absente ou qu'aucune valeur n'a été recalculée (plancher d'un
  oracle qu'un mutant doit pouvoir tuer ; même règle au plan de tests, TA-66).
- **A-4** (section 11.4, « Autres termes mal typés », et table de 11.4) : un
  `approval` objet dont `request_hash` est absent ou mal typé fait échouer
  E-1 et A-4 ; A-4 n'est pas non exécutée sous la raison admise, qui suppose
  un `request_hash` lu. Motif : la règle générale des relations le donnait
  déjà (un terme absent d'une relation la rend non tenue), mais la
  bibliothèque de référence, le binaire de CT-6 et le module Go lisaient
  « demande non désignée, raison admise » sur le vecteur nouveau
  `invalide-a3-approval-vide` (`approval: {}`), où le noyau rendait A-4 en
  échec ; la phrase ferme cette lecture. Le vecteur, non encore publié, porte
  A-4 en échec ; aucun vecteur publié ne change.

| Emplacement | Avant | Attendu par la révision 0.6 | État |
|---|---|---|---|
| `paquets/noyau` | A-2 sans borne | 1 024 événements jugés un à un, les suivants comptés et nommés ; `events` vide : A-2 en échec | fait (correction de la revue de sécurité de l'étape 8) |
| `scripts/lib/journal.mjs`, `scripts/lib/verificateur.mjs` (implémentation de référence) | A-2 sans borne ; `events` vide : « aucun événement de décision » | même borne que le noyau ; lecture « vide » conservée | borne : à faire (implémentation de référence) ; lecture « vide » : fait |
| `verificateur/` (binaire Go de CT-6) | A-2 sans borne | même borne (CT-6 EX-15.1) | fait (correction de la revue de sécurité de l'étape 8) |
| `spec/vecteurs/ct-1/verificateur-independant` | « tout concorde » possible sans rien comparer | code 1 sans famille ou sans valeur recalculée ; `events` vide : A-2 en échec | fait (revue de sécurité de l'étape 8 : `plancher.go`, A-2 vide et borne des 1 024, règle `root` sur les événements fournis ; `revue_etape8_test.go`) |
| `paquets/noyau` ; `scripts/lib/journal.mjs` (référence et générateur de `ct-1`) ; `verificateur/` ; `spec/vecteurs/ct-1/verificateur-independant` | A-4 : le noyau en échec ; la référence, le binaire et le module non exécutée (« demande non désignée ») pour un `approval` objet sans `request_hash` | A-4 en échec (11.4) | noyau : fait ; référence, binaire et module : à aligner (revue de sécurité de l'étape 8), puis vecteur `invalide-a3-approval-vide` régénéré |
| `spec/README.md` | CT-1 version 0.5 | CT-1 version 0.6 | fait |

**Complément du 2026-11-16**, décision du porteur, sans règle, format ni
vecteur changé : section 15, point « La demande d'un appel relayé », inscrit
à l'ordre du jour de la prochaine révision de CT-1 (CT-6 §7.2, complément du
même jour, qui dit la limite dans l'énoncé).

## Annexe A — Les cinq événements de l'exemple de référence

Période `[1793710800, 1793714400)`, journal `(0xa581…daab, 0x0e27…c64b)`, clé
`rec-test-01` puis `rec-test-02`. Les hachages de l'annexe B s'en déduisent.

Seq 1 — échange avec le modèle (requête rédigée par `pii-v1` : le prompt système
est remplacé ; réponse non rédigée).

<!-- schema: evenement -->
```json
{
  "version": 0,
  "seq": 1,
  "ts": "2026-11-03T13:41:02.004Z",
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "recorder_key_id": "rec-test-01",
  "prev_hash": "0x0000000000000000000000000000000000000000000000000000000000000000",
  "delegation": {
    "launched_by": "u.martin@assureur-demo.example",
    "on_behalf_of": "service-sinistres",
    "scope": "sinistres:lecture,paiement",
    "run_id": "run-2026-11-03-0142"
  },
  "code": {
    "model": "fournisseur/modele@2026-09",
    "prompt_version": "0xb71552443a0b6e9793dd337ab10d057b354013fba35c2c82fdbdfb6df99d6b58",
    "policy_version": "2026-11-01",
    "recorder": "0.1.0"
  },
  "intent": "Régler le sinistre 2026-77812 après validation des pièces",
  "policy": {
    "rule": null,
    "decision": "sans_objet",
    "ticket": null,
    "redaction": "pii-v1"
  },
  "approval": null,
  "execution": {
    "tool": "noortrace.modele.echange",
    "arguments": {
      "sha256": "0xdfa3f1295a71adac1cdb0817911e6285a4c54ac0034fadbcc08a00660023e6ec",
      "length": 164,
      "redacted": true
    },
    "status": "executee",
    "result": {
      "sha256": "0x06d1525814574f7becc8954bd107d8ee8b7e4cd02e76bf5ef32255e26d628da8",
      "length": 286,
      "redacted": false
    },
    "duration_ms": 1843,
    "is_error": false
  },
  "effects": [],
  "context": [],
  "hash": "0x64994cc38adf2e7532b2f02fae0e78086b1970c5ffd36a37dc3c78143cfe8179",
  "sig": "0x6e67bd0e34a2411c8ad4b552951e76f924b6999195c012edddaba3a991fd9b67020e5e9407749537546d016e43422e57389aef716b2e791ae80f2698349cf307"
}
```

Pièces de seq 1 (octets UTF-8) :

| Pièce | Octets | `length` | `sha256` |
|---|---|---|---|
| requête (rédigée) | `{"model":"fournisseur/modele@2026-09","messages":[{"role":"system","content":"[REDIGE:prompt-systeme]"},{"role":"user","content":"Traite le sinistre 2026-77812."}]}` | 164 | `0xdfa3f1295a71adac1cdb0817911e6285a4c54ac0034fadbcc08a00660023e6ec` |
| réponse | `{"content":[{"type":"text","text":"Régler le sinistre 2026-77812 après validation des pièces"},{"type":"tool_use","name":"sap.payments.create","input":{"claim_id":"2026-77812","amount":"7400.00","currency":"CHF","beneficiary_iban":"CH9300762011623852957"}}],"stop_reason":"tool_use"}` | 286 | `0x06d1525814574f7becc8954bd107d8ee8b7e4cd02e76bf5ef32255e26d628da8` |

Seq 2 — appel d'outil retenu pour approbation (`request_hash` des décisions).

<!-- schema: evenement -->
```json
{
  "version": 0,
  "seq": 2,
  "ts": "2026-11-03T13:41:07.218Z",
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "recorder_key_id": "rec-test-01",
  "prev_hash": "0x64994cc38adf2e7532b2f02fae0e78086b1970c5ffd36a37dc3c78143cfe8179",
  "delegation": {
    "launched_by": "u.martin@assureur-demo.example",
    "on_behalf_of": "service-sinistres",
    "scope": "sinistres:lecture,paiement",
    "run_id": "run-2026-11-03-0142"
  },
  "code": {
    "model": "fournisseur/modele@2026-09",
    "prompt_version": "0xb71552443a0b6e9793dd337ab10d057b354013fba35c2c82fdbdfb6df99d6b58",
    "policy_version": "2026-11-01",
    "recorder": "0.1.0"
  },
  "intent": "Régler le sinistre 2026-77812 après validation des pièces",
  "policy": {
    "rule": "paiement > 5000 CHF",
    "decision": "a_approuver",
    "ticket": "apr-1192",
    "redaction": "pii-v1"
  },
  "approval": null,
  "execution": {
    "tool": "sap.payments.create",
    "arguments": {
      "sha256": "0x0fb2fc1e0625e460687315e9861347a2f0ac8680068c84582080b3f46c8faaf9",
      "length": 96,
      "redacted": true
    },
    "status": "retenue",
    "result": null,
    "duration_ms": null,
    "is_error": null
  },
  "effects": [],
  "context": [
    {
      "sha256": "0x2aca5294d591501378fe8629f9713fdf75af93a641fb1ab58c8e231edec823a4",
      "length": 48,
      "redacted": false,
      "kind": "document"
    },
    {
      "sha256": "0x7a184a4b8008ea03571b17038db8e653df769bba34b014c3df866a265af9de21",
      "length": 44,
      "redacted": false,
      "kind": "document"
    }
  ],
  "hash": "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0",
  "sig": "0x772fcce11f32137ee890e69ca3bbde90a1f97f6a5d45442430486daa3ed8268460954eb9e9cd1a675579c0b9004da5d12032946ed3d19ac50d3469cbafafb606"
}
```

Seq 3 — décision d'approbation (comptes Hardhat 1 et 2, seuil 2 sur 3).

<!-- schema: evenement -->
```json
{
  "version": 0,
  "seq": 3,
  "ts": "2026-11-03T13:52:40.511Z",
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "recorder_key_id": "rec-test-01",
  "prev_hash": "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0",
  "delegation": {
    "launched_by": "u.martin@assureur-demo.example",
    "on_behalf_of": "service-sinistres",
    "scope": "sinistres:lecture,paiement",
    "run_id": "run-2026-11-03-0142"
  },
  "code": {
    "model": "fournisseur/modele@2026-09",
    "prompt_version": "0xb71552443a0b6e9793dd337ab10d057b354013fba35c2c82fdbdfb6df99d6b58",
    "policy_version": "2026-11-01",
    "recorder": "0.1.0"
  },
  "intent": null,
  "policy": {
    "rule": null,
    "decision": "sans_objet",
    "ticket": "apr-1192",
    "redaction": null
  },
  "approval": {
    "decision": "approuve",
    "ticket": "apr-1192",
    "request_hash": "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0",
    "threshold": {
      "required": 2,
      "size": 3
    },
    "approvers": [
      "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
      "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
    ],
    "signatures": [
      "0x9b56cadb515c1fc18cc37f5b85bc78be8c916daef1ef9017fb3067f19dbcc8585ae2b338117e554f3ec7faa77bc615c82a17a695a4f76295383d9c931d2648a01b",
      "0xed53b07b60869c24a79d2f3db4729bdbc7ff581b1540e19e188f15ffed99d73f1f69b4e247299dcaecf9d69ad3487c313cd48fc1a7d7874f0a55a27330c074151b"
    ],
    "at": "2026-11-03T13:52:40.511Z",
    "reason": "Pièces validées"
  },
  "execution": {
    "tool": "noortrace.approbation.decision",
    "arguments": {
      "sha256": "0xc9b9e6f3ebf13147b98aa59a238979c3dc629b1b6d2ba3f623ea5f122df2a0bb",
      "length": 287,
      "redacted": false,
      "value": {
        "decision": "approuve",
        "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
        "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
        "request_hash": "0xdd3b7036baeca6426596377870f5982e00ac1e4de7fb344cd1b2c5fa4bbefce0",
        "ticket": "apr-1192"
      }
    },
    "status": "executee",
    "result": null,
    "duration_ms": null,
    "is_error": null
  },
  "effects": [],
  "context": [],
  "hash": "0xadeb42cb3a4557effbf1bf2dd0a973a1e74563cd39fbb747202d6a4a0f5ad832",
  "sig": "0x5ba332ccd1a5eaeebd119c0a353f9ee474338edeb07c11584d00cb7145c222a9f2a3e5a792f2e7d71588aeac7543d5d7f07ea39002db3d8b6f6c425972a23006"
}
```

Seq 4 — appel relayé : section 5.5.

Seq 5 — rotation de clé (dernier événement de la période, signé par
`rec-test-01`, contresigné par `rec-test-02`).

<!-- schema: evenement -->
```json
{
  "version": 0,
  "seq": 5,
  "ts": "2026-11-03T13:59:59.999Z",
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "recorder_key_id": "rec-test-01",
  "prev_hash": "0x471dab56146ae2e4c678120af7faf5eed7b1f8e5db3657226de97614bde4dc00",
  "delegation": {
    "launched_by": "noortrace-enregistreur",
    "on_behalf_of": null,
    "scope": "journal:administration",
    "run_id": null
  },
  "code": {
    "model": null,
    "prompt_version": null,
    "policy_version": "2026-11-01",
    "recorder": "0.1.0"
  },
  "intent": null,
  "policy": {
    "rule": null,
    "decision": "sans_objet",
    "ticket": null,
    "redaction": null
  },
  "approval": null,
  "execution": {
    "tool": "noortrace.journal.rotation-cle",
    "arguments": {
      "sha256": "0xcdf11568d6619b72c7e8e90eb8f30f461b6732ed464694ecd04156161f8c256a",
      "length": 488,
      "redacted": false,
      "value": {
        "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
        "new_key_id": "rec-test-02",
        "new_public_key": "0xfd08757fa4798c3c8757bbf5a0db49580cbcb80075ddb30f13f881b0f47aacb3",
        "old_key_id": "rec-test-01",
        "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
        "valid_from": "2026-11-03T13:59:59.999Z",
        "counter_sig": "0xe107f72204e19597866fb4967e8c30285027f5f87af7fe865a7360c640a8926d1c9c0699e25bb1fe6c6e0fdf161fbbbe5e0edeb8e2fb153234e863ae4598ae04"
      }
    },
    "status": "executee",
    "result": null,
    "duration_ms": null,
    "is_error": null
  },
  "effects": [
    {
      "system": "noortrace",
      "action": "ecriture",
      "object": "cle:rec-test-02",
      "amount": null,
      "currency": null
    }
  ],
  "context": [],
  "hash": "0x506e54e1ec35a6432114fc06947b23c753ce6d5cf4260354b7fdbed011b04f05",
  "sig": "0x25dfd83d35cdb8a803d87531b7a7a8f75176e01327acb12ce06e9ad502cab94213f82b09f7f9b0286f4acd700f1413e4a6b46446464f26da772541cda0627608"
}
```

## Annexe B — Récapitulatif des valeurs

| Grandeur | Valeur |
|---|---|
| `P_H` (événement) | `6e6f6f7274726163652f6576656e656d656e742f76300a` |
| `P_S` (signature d'événement) | `6e6f6f7274726163652f7369676e61747572652d6576656e656d656e742f76300a` |
| `P_M` (manifeste) | `6e6f6f7274726163652f6d616e6966657374652f76300a` |
| `P_SM` (signature de manifeste) | `6e6f6f7274726163652f7369676e61747572652d6d616e6966657374652f76300a` |
| `P_A` (approbation) | `6e6f6f7274726163652f617070726f626174696f6e2f76300a` |
| `P_R` (contresignature de rotation) | `6e6f6f7274726163652f7369676e61747572652d726f746174696f6e2f76300a` |
| hash seq 1 … 5 | `0x6499…8179`, `0xdd3b…fce0`, `0xadeb…d832`, `0x471d…dc00`, `0x506e…4f05` (valeurs complètes en annexe A et section 9.4) |
| racine période 1 | `0x6782bad9bd4717caf61b261a0a7f86fa9263f4b5b76c1d80d4c3bfbe0512ed06` |
| `periodHash` période 1 | `0xa864281e05663ee5b6feaf22b65d0375d0ad41e10018e1e89d39acecddd4c9f1` |
| `periodHash` période 2 (vide) | `0x3ed80e52f0d52f184986da64ba009947998cfd41624899ad5137594c58f9be4b` |
| `anchorFingerprint` période 1 | `0x3200e496c555b46459191c852a7f79b1e0b4156802cac2f2df7b80b0aa9d823b` |
| `D_A` (ticket apr-1192) | `0x59b49949b9e97d7e3fd9d46a3992476dd2cc27c48e25ef77b467816d144f37a7` |
| `P_K` (point de contrôle, révision 0.3) | `6e6f6f7274726163652f706f696e742d64652d636f6e74726f6c652f76300a` |
| `P_SK` (signature de point de contrôle, révision 0.3) | `6e6f6f7274726163652f7369676e61747572652d706f696e742d64652d636f6e74726f6c652f76300a` |
| `checkpointHash` K1 … K6 (section 10.8) | `0xfbc4715789d5bfeec5b3a0b44e26d13236a726950e92e03a2fce8c6f7b4284f4`, `0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff`, `0x3feb86ac4d6d8c054bef224f131f0276d2f1c9c9db2a6ce06adec173378d8867`, `0x804585ae4e9601a9405fdff8d7d01988d5071999e70c6092f4137f0669ac7107`, `0x3c4bd86148138e52a1ef6912c7ab4fa98ffdaf90879900887833e726b5a9e153`, `0xd6e22871885b68962dadee69f9fa2ff3a76949d23550d1682d3564bcc705474d` |
| `docType` `noortrace/point-de-controle/v0` | `0x72c486c933f8fb8fef2c726539023e8fd80113cc0ca89e3fdf1314d553932178` |
| `anchorFingerprint` du point K2 | `0x7f721a4526c614882ff41ac33792c6d05fa7fb6dd98bc1c369d0e277029f4e44` |
| `P_P` (attestation de périmètre, révision 0.4, défini par CT-7) | `6e6f6f7274726163652f6174746573746174696f6e2d706572696d657472652f76300a` |
| `D_P` de l'attestation de l'exemple (section 11.2) | `0x4481a2e47712539c4ca50f2eea3d6062ec11a70d497c153c1a6f707606657cfd` |
| SHA-256 de `attestation-perimetre.json` du dossier de référence | `0x08c7b70e7b757bebc9137210446eabb60032c38f8d7bc2434da2df97cb423072` |

Les huit points de petit ordre de la courbe (encodages canoniques, RFC 8032
§5.1.2), refusés comme clé publique `A` (section 6.2) :

```text
0100000000000000000000000000000000000000000000000000000000000000   (point neutre, ordre 1)
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f   (ordre 2)
0000000000000000000000000000000000000000000000000000000000000000   (ordre 4)
0000000000000000000000000000000000000000000000000000000000000080   (ordre 4)
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a   (ordre 8)
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa   (ordre 8)
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05   (ordre 8)
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85   (ordre 8)
```
