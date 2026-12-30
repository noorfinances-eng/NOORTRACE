# Interfaces du cœur pour les autres parties du démon

Ce document s'adresse aux développeurs qui écrivent, en parallèle ou après le
cœur, les autres parties du démon `noortrace` : frontal MCP (CT-2 §4), frontal
modèle (§5), SDK et ingestion OpenTelemetry (§6), moteur de politique et
service d'approbation (§7.5, CT-3), rédaction (§10), WORM (§12.6, §12.11),
haute disponibilité (§13) et ancrage (CT-5). Avec CT-2 et les vecteurs de
`spec/vecteurs/ct-2`, il suffit : il n'est pas utile de lire le reste du
paquet, sauf `src/coeur.mjs` (la classe `Coeur`), `src/pieces.mjs` et
`src/capture.mjs`.

Le cœur ne parle à aucun hôte : il ne rend jamais lui-même de réponse
JSON-RPC ou HTTP. Il construit, scelle et rend durables les événements, et
lève des erreurs que le frontal traduit (table de 4.4, EX-14.5).

Règles communes :

1. **Ne changez ni les signatures ni les formes ci-dessous** sans adapter le
   cœur et ses tests dans le même changement ; le cœur ne connaît des frontaux
   que ces formes.
2. **Une pièce est écrite avant l'événement qui la cite** (EX-8.9, EX-12.6) :
   `await coeur.ecrirePiece(piece)` rend sa référence. L'écrivain refuse de
   sceller un événement dont une référence sans `value` n'est pas stockée
   (`ErreurConstruction`, EX-7.1). Seule exception (CT-2 révision 0.7,
   EX-14.18) : le rejeu du fichier d'attente au démarrage, voir k).
3. **Rien n'est rendu à l'hôte avant que la promesse du cœur soit résolue**
   (EX-4.19, EX-12.6) : un événement rendu par le cœur est durable (fdatasync
   rendu sur le segment qui le contient, validation groupée d'EX-12.7).
4. **Erreurs.** `ErreurEnregistreur` porte `raison` (`stockage`, `cle`,
   `bail`, `horloge`, `attente`, `approbation`, `bail_non_detenu`,
   `politique`), `code` (`-31010` avant relais ; `-31017` quand un appel a
   déjà été relayé, EX-4.46) et `donnees` (jamais une donnée du client).
   `ErreurConstruction` est un bogue (EX-7.1) : l'appel entre en mode dégradé.
5. **Valeurs en clair** : elles ne quittent jamais la mémoire ; le cœur ne
   reçoit en clair que ce que CT-2 lui demande d'examiner (arguments pour
   `evaluer` et le MAC de relais, EX-7.4, EX-7.22). Les pièces et les valeurs
   des effets sont **rédigées** (EX-7.6).
6. **Pas d'horloge propre** : `ts`, `seq`, `prev_hash` sont fixés par
   l'écrivain (EX-7.8) ; les durées (`duration_ms`) viennent de l'horloge
   monotone du frontal (`coeur.horlogeBrute.monotone()`).

## Démarrage et objets communs

```js
import { Coeur, Piece, pieceJson, pieceTexte, pieceNonJson, pieceNonRedigeable,
         pieceDefinitionOutil, pieceListeAnnoncee, pieceErreurJsonRpc,
         pieceDeclarationSource, ErreurEnregistreur } from "@noortrace/enregistreur";

const coeur = await Coeur.demarrer({
  config,              // document validé (validerConfiguration, EX-15.4 pas 1 à 3)
  secrets,             // Map pointeur JSON → octets (resoudreSecrets, pas 4)
  octetsConfig,        // octets lus (sha256 consigné à `startup`)
  image,               // résultat de controlerImage (section n), ou null : consigné à `startup`
  service,             // ServiceApprobation (client HTTP d'EX-7.14) ou null
  ancrage, worm,       // ComposantAncrage, SupportWorm (sections g et f)
  bail, signataire,    // MagasinBail, Signataire (sections f ; classes A à C)
  redaction,           // Redacteur, ou ses crochets (section e)
  reglesSupplementaires, // règles du pas 3 d'EX-15.4 des parties, rejouées au rechargement (section e)
  minuteurs, supervision,
  octetsLibres,        // (chemin) => Promise<number|null> : mesure de l'espace libre (essais ; défaut fs.statfs)
});
```

**Disque presque plein** (14.2) : `MagasinPieces(repertoire, { minOctetsLibres,
journal, octetsLibres })` porte le contrôle, `await pieces.verifierEspace(supplement?,
chemin?)`, qui lève `ErreurEnregistreur("stockage")` (`donnees.event = "disk_low"`)
sous `storage.min_free_bytes` et consigne `disk_low` (`free_bytes`,
`min_free_bytes`) à l'entrée sous le seuil, une fois jusqu'au retour
au-dessus. Il est appelé avant l'écriture de chaque pièce, par l'écrivain
avant l'ouverture de chaque segment, et par `coeur.tic()` toutes les
`CONTROLE_DISQUE_MS` (10 000) à l'horloge monotone du cœur. Au démarrage, un
disque sous le seuil laisse le démon démarrer en mode dégradé « stockage »,
sans segment ouvert ; les pas 2 à 4 d'EX-9.8 sont faits au tic qui ouvre le
nouveau segment. Un échec d'écriture d'une pièce par `coeur.ecrirePiece`
ferme le segment (`ecrivain.signalerPanneStockage`) : la sortie du mode suit
EX-14.11 au tic. `coeur.tic()` tient aussi `noortrace_pending_oldest_ms`
(§17).

Une **délégation** est l'objet `{ launched_by, on_behalf_of, scope, run_id }`
de CT-1 §5.3, résolu par le frontal selon 7.2 et EX-7.2 (valeurs déclarées
bornées avant d'entrer). Un **code** est `{ model, prompt_version }` ;
`policy_version` et `recorder` sont posés par le cœur (version en vigueur au
pas 3, ou `capture.policy_version` quand un appel en cours finit sous
l'ancienne version, EX-15.5).

Une **capture d'appel** (`appel`) est l'objet :

```js
{
  host: { id, launched_by, on_behalf_of, scope },   // entrée de mcp.hosts ou sdk.hosts
  delegation,                                       // 7.2
  tool_announced, tool_original, server_alias,      // 4.3 ; SDK : "<alias>__<tool>", EX-6.6
  class: "lecture" | "ecriture",                    // EX-14.1
  arguments,                                        // référence de la pièce « arguments » ÉCRITE
  context: [ref…],                                  // EX-7.7 (référence + kind)
  intent: string | référence | null,                // 5.6, EX-5.21 ; SDK : déclaré et rédigé
  code: { model, prompt_version },                  // corrélation 5.6
  policy_version?: string,
}
```

## a) Frontal MCP (§4)

### Signatures

```js
await coeur.ecrirePiece(piece) → référence
await coeur.evaluer(requeteEvaluer) → réponse validée (EX-7.16)
coeur.susceptible(nomAnnonce) → booléen (EX-7.4)
coeur.definirOutils([{ tool_announced, tool_original, server_alias, class, effects }])
await coeur.scellerRefus(appel, reponse) → événement `refusee`
await coeur.scellerRetenue(appel, reponse, argumentsEnClair) → { evenement | null, signal: "en_attente" }
await coeur.preparerRelais(appel, { reponse, argumentsEnClair, upstream_id, timeout_ms }) → relais
await coeur.terminerRelais(relais, { resultat, resultatRedige, argumentsRediges, duration_ms, is_error, sourceNonRedigeable }) → événement `executee`
```

Complément du 2026-11-16 : `src/bornes.mjs` exporte aussi `CHEMIN_PRISE_MAX_OCTETS` (103, CT-2
EX-18.1 et EX-6.10) et `regleCheminPrise(chemin)` (→ règle `chemin_prise_trop_long : …` ou null),
employés par la validation (pas 3), `ecouterPriseUnix`, `lancerAdaptateur` et `noortrace-connecteur`.

Étape 8 : `src/bornes.mjs` exporte `ID_JSONRPC_MAX`, `CHAINE_JOURNAL_MAX`,
`JOURNAL_MEMOIRE_MAX_OCTETS`, `NOEUDS_JSON_MAX`, `CHIFFRES_ENTIER_MAX`, `MESSAGE_PG_MAX_OCTETS`,
`SCRAM_ITERATIONS_MAX`, `REPONSE_ETCD_MAX_OCTETS`, `DELAI_IDENTIFICATION_MS`,
`CONNEXIONS_NON_IDENTIFIEES_MAX`, `SESSIONS_SDK_PAR_CONNEXION_MAX`, `SPANS_PAR_REQUETE_DEFAUT`,
`ELEMENTS_OTLP_PAR_SPAN`, `MEMBRES_JEU_REMISE_MAX`, `REMISE_MAX_OCTETS`, `INDEX_REASSEMBLAGE_MAX`,
`ICAP_ENTETES_MAX_OCTETS`, `ICAP_CHUNK_MAX_OCTETS`, `ICAP_INACTIVITE_MS`, `ICAP_CONNEXIONS_MAX`,
`MIROIR_TRAME_MAX_OCTETS`, `MIROIR_CONNEXIONS_MAX`, `CORRELATION_ATTENTE_MAX_MS`, et les fonctions
`copierChaine(s)`, `chaineBornee(s, max)`, `bornerValeurJournal(v)`, `entierCourt(s)`, `Budget`.
`analyserTexte(texte, { noeudsMax })` lève `ErreurTexteJson` de raison `noeuds`. `JournalExploitation`
prend `octetsEnMemoire` et borne `lignes` en octets (`octetsMemoire`). Prises (`mcp/hote-stdio.mjs`) :
`ServeurConnecteurs` et `ServeurSdk` prennent `identification: { delaiMs, max }` ; exports
`ErreurPriseTenue` (code `prise_tenue_par_autre_compte`), `libererCheminPrise(chemin)`,
`tenirCheminPrise(chemin)`, `controlerProprietairePrise(chemin, attendu)` (raisons `prise_absente`,
`prise_non_prise`, `prise_autre_compte`, `proprietaire_inconnu`), `instantCreationDisponible(dir)`,
`GardeIdentification`, et `verifierPreuveFichier(socket, defi, instant, { lstat })` refuse
`instant_creation_indisponible` ; `ecouterPriseTcp(tcp, { delaiIdentificationMs })` ;
`executerConnecteur({ proprietaire })` et `NOORTRACE_CONNECTEUR_PROPRIETAIRE`. Frontal MCP :
`ConnexionAmont.resoudreAttente(id, issue)` ; lignes `request_id_too_long`, `server_progress_refused`,
`upstream_send_failed`, `upstream_reachable` ; `tool_call_relayed.data` porte `t_recu_ms`, `t_envoi_ms`,
`t_reponse_ms`, `t_fdatasync_ms` (comme `model_exchange_relayed`) ; les événements scellés portent la
propriété non énumérable `t_fdatasync_ms` ; `HORLOGE_SYSTEME.monotone()` rend des millisecondes à trois
décimales.

### Contrat (4.4, pas 1 à 14)

- Pas 1 et 2 : lecture, refus, résolution, pièces de définition et de liste
  (`pieceDefinitionOutil`, `pieceListeAnnoncee`, EX-4.45) : frontal.
  `definirOutils` à chaque changement de la liste agrégée (EX-4.15) : le cœur
  renvoie `charger` (EX-7.15).
- Pas 3 : `coeur.evaluer({ tool_announced, tool_original, server_alias,
  arguments (en clair), class, delegation, intent, code, context })` ; une
  réponse hors d'EX-7.16, une erreur ou l'absence du service lèvent
  `ErreurEnregistreur("approbation")` (consigné) ; le frontal applique la
  matrice de 14.2 (bloquant pour une écriture et pour `susceptible(nom)`,
  passant pour une autre lecture si `policy.failure.approval_service.lecture`
  le dit, `decision: "autorise"`, `rule: null`). Défense en profondeur (TQ-1,
  CT-3 EX-12.5) : une réponse `autorise`/`null` pour une écriture dont l'outil est
  dans les CANDIDATS déclarés par le service au dernier `charger`
  (`coeur.candidats.liste`) et que la politique épinglée ne peut jamais
  autoriser (`peutAutoriserOutil` faux) lève aussi
  `ErreurEnregistreur("approbation")` (raison `autorise_incoherent_politique_epinglee`).
  Politique épinglée (CT-3 §12.3 révision 0.5, CT-2 EX-7.16 révision 0.8) : la
  réponse porte huit membres, dont `policy_version` et `policy_sha256` ; une
  version que le noyau ne détient pas, une empreinte autre que celle qu'il a
  déclarée au `charger` de cette version, ou une version qui n'est ni celle de
  la requête (sans ticket rapproché) ni celle de la `retenue` du ticket lève
  `ErreurEnregistreur("approbation")` (raison `politique_non_epinglee`, ligne
  `approval_response_invalid`) ; en observation, relais marqué `inconnu`. Addendum
  du 14 novembre : neuf membres, `approval_sha256` égal à `condenseApproval` du
  membre `approval` envoyé au `charger` (sinon `politique_non_epinglee`) ; la
  réponse de `charger` est vérifiée de même (sinon `charger` échoué,
  `approval_charger_refuse`) ; et, tant que le `charger` de la version épinglée
  n'a pas réussi ou s'il a été refusé, `coeur.evaluer` lève
  `ErreurEnregistreur("approbation")` (raison `approval_charger_refuse`) sans
  interroger le service (EX-7.15).
- Pas 4 : rédaction (section e), puis `pieceJson(valeurRedigee, { redacted })`
  et `ecrirePiece` **avant** tout relais.
- Pas 5 : `refuse` → `scellerRefus` (sans ticket : `policy.decision:
  "refuse"` ; ticket `refuse`/`expire` : reprise de la `retenue`, EX-7.12),
  puis le résultat `isError: true` d'EX-4.49 (frontal).
- Pas 6 : `nouveau` → `scellerRetenue` (EX-7.17 ; lignes `retenue` et MAC
  durables avant l'ajout au segment, EX-12.23 ; `ouvrir` envoyé sans attendre,
  EX-7.18) ; `evenement: null` quand une `retenue` sans décision est déjà
  durable (renvoi d'`ouvrir`, signal `en_attente`). `en_attente` : aucun
  événement (frontal). Le mode `retenir` (EX-4.50) est du frontal : il garde
  la requête, et passe `{ held: true }` à `traiterRemise` (section d).
- Pas 7 et 8 : `preparerRelais` fait RL-1 à RL-4 pour un ticket `approuve`
  (EX-7.21 ; `ErreurEnregistreur("approbation")`, `donnees.verification`,
  alerte) et inscrit l'intention (deux lignes, fdatasync, EX-12.12) pour une
  écriture ou un appel soumis à approbation. **Le frontal ne relaie qu'après
  la résolution de cette promesse** (EX-4.19). `relais.intention.intent_id`
  est l'identifiant `i-<époque>-<n>` ; `upstream_id` est l'`id` amont
  (`e-` + douze chiffres).
- Pas 9 à 11 : relais, notifications, réponse : frontal (`t_envoi`,
  `t_reponse` monotones, EX-4.48).
- Pas 12 et 13 : `terminerRelais` avec la pièce « résultat » (non écrite :
  le cœur l'écrit avant l'événement), la valeur **rédigée** du résultat et des
  arguments (effets, EX-7.6), `duration_ms` et `is_error`. Le cœur lève
  l'intention (EX-12.13), envoie `consommer` pour le premier relais d'une
  approbation (EX-7.20). Une panne (stockage, clé, bail, horloge) lève
  `ErreurEnregistreur` de `code -31017` : l'événement est gardé en attente et
  scellé à la sortie du mode dégradé à la place d'un événement de reprise
  (EX-4.46, EX-14.10).
- Pas 14 : réponse à l'hôte après la résolution de `terminerRelais`.
- Lecture passante en mode dégradé « stockage » (EX-14.8) :
  `coeur.mettreEnAttente(partiel, pieces, { captured_at })` ; bornes
  d'EX-14.9 (`ErreurEnregistreur("attente")`). Avant le relais (pas 7),
  `coeur.attenteBornee()` rend la borne atteinte (`"pending_max_events"`,
  `"pending_max_bytes"`, `"pending_max_ms"`) ou `null` ; atteinte, le mode
  dégradé `attente` est entré et `pending_limit_reached` (`events`, `limit`)
  consigné. Le frontal MCP, le SDK et le frontal modèle l'interrogent.

### Sections de CT-2 à couvrir

§4 en entier (4.1 à 4.9, EX-4.1 à EX-4.50), §7.2 (délégation, `intent`),
EX-7.2, EX-7.3, EX-7.7, §14.1 à §14.3, EX-17.2 (lignes `tool_*`,
`call_blocked`, `approval_pending`), §19.5.

### Vecteurs qui l'exercent

`spec/vecteurs/ct-2/pieces-mcp/appels/*` (le cœur en rejoue la part de §8 :
pièces de définition, de liste, d'arguments non rédigés, de résultat reçu ;
le reste — lignes rendues, signal d'EX-4.49, formes d'erreur `-31011`,
`-31013`, `-31014`, réécritures de `_meta` — est au frontal) ;
`pieces-mcp/agregation/*` (EX-4.11) ; `evenements/journal-demo/entrees.json`
(appels de seq 3, 5, 7 et corrélation) ; annexe A.

### Mise en œuvre (partie « frontal MCP », `src/mcp/`)

```js
import { FrontalMcp, ServeurConnecteurs, ServeurHttpMcp, demarrerFrontalMcp } from "@noortrace/enregistreur";

const mcp = await demarrerFrontalMcp(coeur, secrets, { redacteur, correlateur });  // cli.mjs, si mcp.enabled
// = new FrontalMcp({ coeur, secrets, redacteur, correlateur }) ; await frontal.demarrer()
//   + new ServeurConnecteurs({ frontal, socket: mcp.socket, tcp: mcp.connector_tcp, jetons })
//   + new ServeurHttpMcp({ frontal, jetons })                     // si mcp.http
await mcp.arreter();                                               // avant coeur.arreter()

const s = frontal.ouvrirSession({ hote, identite: { peer_user | jeton | oauth_subject }, transport: "stdio" | "http", emettre });
const texte = await frontal.recevoir(s, octets, { cadre: "ligne" | "corps", canal: { notifier, annulation } }); // réponse ou null
frontal.chargerListe(alias, tools, { ttlMs, cacheScope, ere });   // dernière liste reçue avec succès (EX-4.18)
```

`bin/noortrace-connecteur --socket <chemin>` (ou `--tcp <hôte:port>`, jeton
dans `NOORTRACE_CONNECTEUR_JETON` ; TLS par `NOORTRACE_CONNECTEUR_TLS_CA`,
mTLS par `NOORTRACE_CONNECTEUR_TLS_CERT` et `NOORTRACE_CONNECTEUR_TLS_KEY`,
chemins de fichiers PEM, LISEZMOI, lecture 135) est le connecteur stdio de
19.5.

Prise TCP authentifiée commune (`src/mcp/prise-tcp.mjs`), employée par la
prise des connecteurs (`mcp.connector_tcp`) et par celle du SDK
(`sdk.tcp_listen`, rubrique c) ; complément de la partie « SDK et OpenTelemetry »
(lectures 113 et 134) :

```js
import { ecouterPriseTcp, identiteCertificat, chaineServeur, erreursPriseTcp, controleConnecteurTcp } from "@noortrace/enregistreur";

const serveur = await ecouterPriseTcp(tcp, {                       // tcp : $defs/tcp_listen
  nom, pointeur, connexions,                                       // messages ; prises à fermer à l'arrêt
  surJeton(c) {}, surMtls(c) {}, surEchecTls(raison) {} });         // TCP nu ou TLS (jeton), mTLS (certificat)
identiteCertificat(c)          // → { cn, empreinte } | { refus: "certificat:absent" | "certificat:<code>" | "certificat:sans_nom_commun" }
chaineServeur(pem)             // → { cert, autorites } : le certificat du démon, puis l'autorité des certificats clients
erreursPriseTcp(tcp, pointeur) // pas 3 d'EX-15.4 : client_auth mtls exige tls
controleConnecteurTcp(config)  // la même règle pour /mcp/connector_tcp, dans les règles de cli.mjs
```

`ServeurConnecteurs` sert `mcp.connector_tcp` en TCP nu ou TLS avec jeton,
et en mTLS : certificat vérifié contre l'autorité qui suit le certificat du
démon dans `tls.cert_file`, rattaché à l'entrée de `mcp.hosts` dont
`match.peer_user` est son nom commun (`identite = { peer_user,
certificat }`) ; refus consignés `auth_failed` (`transport: "stdio"`,
`tls: true`, `reason`). Essais : `test/enregistreur-mcp-tls.test.js`.

Ce que le frontal attend des autres parties, par des crochets facultatifs :

- **rédaction (e)** : le `Redacteur` passé au frontal ou, à défaut, celui
  donné au cœur (`Coeur.demarrer({ redaction })`) : `redigerArguments(valeur,
  { outil, alias, id, host })` et `redigerResultat(...)` (pièce, valeur
  rédigée, `non_redigeable`), `admettreRunId(v)` (EX-7.2). Une erreur JSON-RPC
  du serveur est remise à `redigerResultat` sous sa forme
  `{"noortrace_jsonrpc_error": …}`. Sans rédacteur, les pièces sont écrites
  telles quelles et `redaction_absente` est consigné une fois ;
- **frontal modèle (b)**, corrélation de 5.6 : `correlateur.correler({ host,
  host_group, run_id, tool_announced, arguments, t_recu })` →
  `{ intent, code: { model, prompt_version }, seq }` ou `null` ; une intention
  en référence est une pièce déjà écrite ;
- **moteur de politique (d)** : le mode observation (EX-4.51, 14.6) n'est pas
  appliqué par le frontal ; les autres réponses suivent EX-7.16 et la matrice
  de 14.2 (service indisponible : bloquant pour une écriture et pour
  `coeur.susceptible(nom)`, sinon `policy.failure.approval_service.lecture`).

Changements du cœur faits par cette partie (les plus petits qui complètent le
contrat, avec leurs tests dans `test/enregistreur-mcp-exigences.test.js`) :

```js
coeur.brancherRetention({ retient(ticket) → booléen, decidee(ticket, evenement) })  // mode retenir (EX-4.50)
coeur.brancherSante(() => ["serveur:<alias>", …])                                  // EX-4.18, EX-17.1
```

`held` (`acquitter.held`, EX-7.19 pas 3) est établi au scellement de la
décision, dans le même tour que la réclamation de la requête retenue :
`retient(ticket)` puis `decidee(ticket, evenement)`, appelé aussitôt et non
attendu ; vrai seulement pour une décision `approuve` retenue (relecture adversariale des approbations) ;
le `consommer` du relais attend la fin de l'`acquitter`. Après une
expiration par le noyau seul, `decidee` est appelé sans être attendu ;
`etatSante()` ajoute les raisons du frontal sans faire entrer le cœur en mode
dégradé.

Continuation MRTR (EX-4.21, EX-12.23, EX-7.21 RL-3 ; écart du code relevé à
l'étape 6, corrigé) : un appel qui porte l'approbation d'un ticket garde aussi
son enregistrement de continuation. Le cœur offre `inscrireContinuation(evenement,
sha256)` (ligne `continuation` avec `fdatasync`, avant le pas 14),
`preparerRelais({ …, continuation })` (RL-1 à RL-4 en mode continuation, puis
ligne `continuation_consommee` avant le pas 8) et
`continuationReconstruite(sha256)` (reprise ou bascule, depuis la ligne,
l'événement et la ligne `mac` de la `retenue`) ; un échec d'écriture de ces
lignes met le démon en mode « stockage ». Une ligne `continuation` non
inscrite : aucun enregistrement, `mrtr_continuation_unrecorded` consigné
(`error`, `frontal_mcp`, `seq` de l'événement, `host` ; `data` :
`request_state_sha256`, `reason`, CT-2 0.9, EX-4.21), la ré-émission repasse
par le pas 3. `test/fixtures/enregistreur-coeur/outils.mjs` : `configurationDev`
désactive `mcp.enabled` sauf `{ mcp: true }` (les serveurs de l'exemple de
15.3 sont injoignables depuis les tests) et place `mcp.socket` sous le
répertoire du test.

## b) Frontal modèle (§5)

### Signatures

```js
await coeur.ecrirePiece(pieceRequete)        // avant l'envoi au fournisseur (EX-5.10)
await coeur.ecrirePiece(piecePromptSysteme)  // pieceTexte(texteRedige, { redacted })
await coeur.ecrirePiece(pieceReponse)        // pieceJson, ou pieceNonJson / pieceNonRedigeable (EX-8.7)
await coeur.scellerEchange({ delegation, code: { model, prompt_version }, intent,
  requete, reponse, duration_ms, is_error, context }) → événement `noortrace.modele.echange`
```

Étape 8 : `RegistreCorrelation({ attenteMaxMs })` et ligne `correlation_sans_intention` ;
`MoteurEchanges.sceller` résout l'entrée du registre et rend la place du quota en toute issue (ligne
`exchange_lost` sur une exception) ; `CaptureReponse.decompArretee` ; `ServeurIcap.arreter()` scelle les
REQMOD en attente (`genre: "delai"`, `phase: "arret"`) ; `lireCorpsChunked(lecteur, borneLigne, chunkMax)`
est exporté ; `LecteurOctets.taille` et `tampon` (consolidé) ; `lancerAdaptateur(o)` rend `{ serveur,
perte, perdue(), arreter }` et prend `o.surPerte` ; `AdaptateurMiroir.connexions` est bornée.

### Contrat

- `requete`, `reponse` : références des pièces écrites ; `intent` : chaîne ≤
  4096 ou référence d'une pièce `text/plain` (EX-5.21) ; `prompt_version` =
  `sha256` de la pièce « prompt système » (EX-8.6) ; `context` : `[]` sauf
  `echangeModele` du SDK (pièce de déclaration de source, EX-7.7).
- `policy.decision` est `sans_objet` ; `policy.redaction` est posé par le
  cœur d'après les références (`redacted`, EX-10.20).
- Un échange bloqué (14.2, colonne M) n'arrive jamais au cœur ; un échange
  relayé dont le scellement échoue va en attente (`mettreEnAttente`).

### Sections de CT-2 à couvrir

§5 en entier, EX-8.5 à EX-8.7, §13.5 (échanges en vol), EX-14.12.

### Vecteurs qui l'exercent

`spec/vecteurs/ct-2/pieces-modele/*` (le cœur en rejoue la sérialisation et
la référence de chaque pièce publiée et `prompt_version` ; la dérivation des
pièces depuis la requête et la réponse est au frontal) ;
`evenements/journal-demo` (seq 2, 4, 8).

### Mise en œuvre (partie « frontal modèle », `src/modele/`)

```js
import { demarrerFrontalModele, MoteurEchanges, PasserelleModele, ServeurIcap, RecepteurMiroir,
  lancerAdaptateur, RegistreCorrelation, controleModele, uriPasserelle } from "@noortrace/enregistreur";

const modele = await demarrerFrontalModele(coeur, secrets, { redacteur, chargerJwks });  // cli.mjs, selon model.mode (EX-5.1)
// → { correlateur, passerelle, icap, miroir, arreter } ; desactive : tout à null
// = new RegistreCorrelation({ fenetreMs, monotone, ecrirePiece, origine, journal })
//   + new MoteurEchanges({ coeur, redacteur, registre })          // commun aux trois modes
//   + passerelle : new PasserelleModele({ coeur, secrets, moteur, chargerJwks }) ; await ecouter()  // model.listen, model.tls
//     icap       : new ServeurIcap({ coeur, moteur }) ; await ecouter() ; adresses()              // model.icap.listen, tls_listen
//     miroir     : new RecepteurMiroir({ coeur, moteur }) ; await ecouter()                     // model.mirror.socket
const mcp = await demarrerFrontalMcp(coeur, secrets, { correlateur: modele.correlateur });   // crochet de 5.6
await mcp.arreter(); await modele.arreter();                         // avant coeur.arreter() ; drain de 13.5
validerConfiguration(octets, { reglesSupplementaires: [controleModele] })  // EX-15.4 pas 3 : routes, modes, hôtes, OAuth, ICAP, TLS
uriPasserelle(config)                                                // audience d'un jeton oauth_subject (EX-5.8 point 2)
await lancerAdaptateur({ socket, ecoute: "127.0.0.1:0", sortie })   // bin/noortrace-miroir : copie → couples (EX-5.6)
// ecoute absente : MIROIR_ECOUTE_DEFAUT (127.0.0.1:8410) ; hors de la boucle locale, sources: [cidr…] ou
// tls: { cert, key, ca } exigés (sinon erreur ecoute_non_authentifiee) ; preuve: true quand model.mirror.peer_user est posé
// (sinon erreur preuve_refusee). ecouteLocaleModele(ecoute), copieAuthentifiee({ tls, sources }) : règles d'EX-5.6
```

Moteur d'échanges (`src/modele/echange.mjs`), employé par la passerelle,
le serveur ICAP et le récepteur du miroir :

```js
moteur.controlerQuota(hote, t, { echange })   // EX-4.47 : limit_* du quota atteint (call_blocked) ou null
await moteur.preparer({ route, trouve, hote, entetes, valeur, t_recu, mode, identite })
  // délégation, colonne M (sauf miroir), pièces « prompt système » et « requête » durables (EX-5.10)
  // → { etat } ou { refus: "hote_inconnu" | "degrade", raison }
const capture = moteur.capture(etat, { statut, entetes, notesReponse });  // capture.ecrire(octets) ; capture.terminer({ coupe })
await moteur.sceller(etat, { genre: "reponse" | "delai" | "hote_parti" | "inactivite" | "coupure", … })
  // pièces « réponse » et « intention », événement scellé, ou mis en attente (14.5, EX-14.12), ou perdu (exchange_lost)
```

Le frontal emploie le cœur sans le changer : `coeur.ecrirePiece` (pièces
« prompt système » et « requête » avant l'envoi, « réponse » et
« intention » après), `coeur.scellerEchange`, et, pour une panne après
l'envoi, `partielEchange` (`capture.mjs`) puis `coeur.mettreEnAttente(partiel,
pieces, { captured_at })` ; il lit `coeur.degrade`, `coeur.bailDetenu` et
`coeur.intervention` pour la colonne M de 14.2. Il rédige par
`redigerPiece` du rédacteur (section e) : `genre: "texte"` portée
`prompt_systeme` (pièce et chaînes porteuses en `inline`), `genre: "json"`
portée `requete` avec `origine` (requête reçue), portée `reponse`
(`avecValeur`), `genre: "octets"` pour un corps non JSON ou un flux brut ;
`admettreRunId`, `admettreNomPrompt`, `admettreValeurLigne` (segment de
modèle, EX-5.36).

Registre de corrélation, offert au frontal MCP (section a) et au SDK
(section c) :

```js
const e = registre.inscrire({ host, host_group, run_id, format, formeClair, interpose: true | false });  // false : echangeModele
registre.completer(e, { formeRedigee, code: { model, prompt_version } });   // quand la réponse rédigée est calculée
registre.sceller(e, seq);                                                   // après scellement
await registre.correler({ host, host_group, run_id, tool_announced, arguments, t_recu })
  // → { intent, code: { model, prompt_version }, seq | "inscription:<n>", declaree } ou null
```

`host` est l'entrée de connexion d'hôte de l'appel (`tool_name_template`,
`tool_name_sanitize`) ; `t_recu` et les instants d'inscription viennent de
`coeur.horlogeBrute.monotone()`. Pour le SDK (EX-5.22, 6.2), `tool_announced`
est le nom court déclaré ; seuls `code.model` et `code.prompt_version` du
résultat s'appliquent. Fonctions de dérivation réutilisables par le SDK
(EX-6.8) : `piecesRequete`, `pieceReponse`, `consoliderMorceauxGemini`,
`modeleDe`, `intentionDe`, `intentionBornee`, `appelsDemandes`.

Aucun changement du cœur n'a été nécessaire ; `src/cli.mjs` démarre le
frontal modèle après le cœur (un échec : `demarrage_refuse : frontal_modele`,
code 2, les fils de rédaction fermés pour que le processus sorte), remet son
registre au frontal MCP, l'arrête avant le cœur, et ajoute `controleModele`
aux règles du pas 3 d'EX-15.4. Le jeton OAuth de la passerelle est vérifié
par `verifierJwt` du frontal MCP avec `mcp.http.oauth` (LISEZMOI, lecture
72) ; les quotas emploient `QuotasHote` du frontal MCP (lecture 73).

## c) SDK et ingestion OpenTelemetry (§6)

### Signatures

```js
// debutAppel : pas 2 à 8
const reponse = await coeur.evaluer(...);                       // EX-6.7
await coeur.scellerRefus(appel, reponse);                       // refuse
await coeur.scellerRetenue(appel, reponse, argumentsEnClair);   // nouveau
const relais = await coeur.preparerRelais(appel, { reponse, argumentsEnClair,
  upstream_id: call, effetsDeclares });                         // autorise
// finAppel : pas 12 et 13
await coeur.terminerRelais(relais, { resultat, resultatRedige, argumentsRediges,
  duration_ms, is_error, effetsDeclares });
// ingestion OpenTelemetry : événement partiel construit selon EX-6.36
await coeur.scellerPartiel(partiel);
```

Étape 8 : `FrontalSdk` exporte `LIGNES_CONNEXION_PAR_SECONDE` et consigne `request_id_too_long`,
`host_lines_dropped` ; `IngestionOtel.compterRecus(etat, n)` et `IngestionOtel.liberer(etat)` (appelés par
`ServeurOtel` pendant la lecture du corps et à la fin de la requête) ; `decoderJson` et `decoderProtobuf`
prennent `bornes.elementsMax` (raison `elements`) ; refus `413` `elements_par_requete`. SDK JavaScript :
`new ClientNoortrace({ proprietaire })`, `NOORTRACE_SDK_PROPRIETAIRE`, `adresseDeBouclage(hote)`,
`controlerProprietairePrise(chemin, attendu)` (`src/connexion.mjs`) ; une prise TCP hors de la boucle locale
sans mTLS est refusée à la construction. SDK Python : `ClientNoortrace(..., proprietaire=)`,
`ClientNoortraceAsync(..., proprietaire=)`, `Adresse.proprietaire`, `controler_proprietaire_prise`,
`est_adresse_de_bouclage` (`_commun.py`).

### Contrat

- `appel.tool_announced` vaut `<alias>__<tool>` (EX-6.6) ; `effetsDeclares`
  sont des effets de la forme de CT-1 §5.3, déjà soumis aux détecteurs de la
  portée `arguments` (EX-6.6) : ils remplacent le gabarit (EX-7.6) et entrent
  dans la ligne contexte d'intention (EX-12.12).
- `finAppel` ne rend `{ seq, hash }` qu'après la résolution de
  `terminerRelais` (EX-6.3).
- `fermer` d'une session avec un `debutAppel` d'écriture sans `finAppel` :
  rien à faire ; la relecture du journal d'intention produit l'événement de
  reprise au prochain démarrage (EX-12.15). Une reprise à chaud, sans
  redémarrage, est à ajouter au cœur par cette partie (même construction :
  `partielReprise` de `src/reprise.mjs`).
- OpenTelemetry : aucun appel à `evaluer`, aucune intention ; les pièces sont
  écrites puis `scellerPartiel` ; la réponse `200` après la résolution de tous
  les événements du lot (EX-6.38).

### Sections de CT-2 à couvrir

§6 en entier (EX-6.1 à EX-6.41), EX-7.7 (déclaration de source), EX-12.15.

### Vecteurs qui l'exercent

`spec/vecteurs/ct-2/otel/*` (non rejoués par le cœur) ;
`pieces-modele/gemini-sdk-*`.

### Mise en œuvre (partie « SDK et OpenTelemetry », `src/sdk/`, `src/otel/`, `paquets/sdk-js/`)

```js
import { FrontalSdk, ServeurSdk, demarrerSdk, controleSdk, classeSdk,
         IngestionOtel, ServeurOtel, demarrerOtel, controleOtel, RegistreRecouvrement, TableDoublons,
         decoderJson, decoderProtobuf, normaliser, classer, projeterSpan, partielSpan } from "@noortrace/enregistreur";

const sdk = await demarrerSdk(coeur, secrets, { correlateur });     // cli.mjs, si sdk.enabled ; sdk.socket (0660), sdk.tcp_listen (jeton, TLS, mTLS)
// = new FrontalSdk({ coeur, redacteur, correlateur }) + new ServeurSdk({ frontal, socket, tcp, jetons })
const cx = frontal.ouvrirConnexion({ hote, identite });            // identité du pair (prise Unix), jeton (TCP) ou certificat client (mTLS)
const ligne = await frontal.recevoir(cx, octets);                  // une ligne JSON-RPC → la réponse, ou null
await frontal.fermerConnexion(cx);                                 // connexion perdue : sessions closes, reprise à chaud
const otel = await demarrerOtel(coeur, secrets);                   // cli.mjs, si otel.enabled ; otel.listen (TLS avec otel.tls)
// = new IngestionOtel({ config, journal, metriques, redacteur, jetons, monotone, ecrirePiece, sceller, panne, octetsLibres, version, recouvrement })
//   + new ServeurOtel({ ingestion, config, journal })
await otel.arreter(); await sdk.arreter();                         // avant coeur.arreter()
validerConfiguration(octets, { reglesSupplementaires: [controleSdk, controleOtel] })   // EX-15.4 pas 3, EX-6.24
```

SDK de langage JavaScript : paquet `noortrace-sdk` (`paquets/sdk-js/`, son
`INTERFACES.md`) ; il ne parle qu'à la prise du point d'entrée.

Prise TCP en mTLS (`client_auth: "mtls"`, LISEZMOI, lecture 113 ; serveur
commun avec la prise des connecteurs, `src/mcp/prise-tcp.mjs`, rubrique a) :
`tls.cert_file` porte le certificat du démon suivi de l'autorité des
certificats clients (`chaineServeur` les sépare) ; le certificat client est
exigé et vérifié à la poignée de main, puis rattaché à l'entrée de
`sdk.hosts` dont `match.peer_user` égale son nom commun (`identite = {
peer_user, transport: "mtls", certificat: <empreinte SHA-256> }`) ; refus
consignés `auth_failed` (`transport: "tls"`, `reason: "certificat:<code>"`
ou `"hote_inconnu"`).

Le point d'entrée SDK suit le frontal MCP pas pour pas, sans relayer : pas
1 (lecture stricte de la ligne, quotas d'EX-4.47 sauf pour `finAppel` et
`fermer`, validation d'EX-6.6), délégation de la session (7.2), corrélation
par le registre de 5.6 (`code.model`, `code.prompt_version` seulement ;
`intent` déclaré, rédigé par la portée `arguments`, borné par EX-5.21), pas 3
par `coeur.politique.evaluerAppel` (EX-6.7, matrice de 14.2, mode
observation), pas 4 (`redigerArguments`, EX-10.23), refus, retenue (jamais de
requête retenue), `preparerRelais` (RL-1 à RL-4, intention durable avant la
réponse de `debutAppel`), `terminerRelais` pour `finAppel`, `scellerEchange`
pour `echangeModele` (dérivation de `src/modele/extraction.mjs` et
consolidation de `src/modele/flux.mjs`, EX-6.8 ; échange déclaré inscrit au
registre de corrélation, `interpose: false`). L'ingestion OpenTelemetry n'appelle
ni `evaluer` ni `preparerRelais` : pièces écrites (`ecrirePiece`), puis
`scellerPartiel(partiel, { priorite: "basse" })`, span par span, réponse `200`
quand tous sont durables.

Changements du cœur faits par cette partie (les plus petits qui complètent le
contrat, avec leurs tests dans `test/enregistreur-sdk-exigences.test.js` et
`test/enregistreur-otel-exigences.test.js`) :

```js
await coeur.reprendreRelais(relais)              // reprise à chaud (EX-12.15, EX-6.13) : même construction que la reprise au démarrage
coeur._partielReprise(entree, piece)             // construction commune aux deux reprises (EX-12.14 pas 2, lecture 117)
coeur.mettreEnAttente(partiel, pieces, { captured_at, intent_id, host, genre })   // host, genre : en mémoire, pour le recouvrement (lecture 125)
coeur.ecouterScellements(({ genre, host, appel, evenement }) => …)   // registre de recouvrement (EX-6.34)
await coeur.scellerPartiel(partiel, { priorite: "basse" })           // EX-6.28 : après les événements des autres frontaux en file
await coeur.scellerEchange({ …, host })                              // `host` : id de la connexion d'hôte (recouvrement)
```

- `preparerRelais` garde dans sa poignée l'événement partiel inscrit dans la
  ligne contexte d'intention (`partielIntention`), que `reprendreRelais`
  reprend : événement de reprise `executee`, `is_error: true`, pièce
  `noortrace_reprise`, levée de l'intention, `intent_recovered`
  (`session_closed: true`), `consommer` pour un ticket approuvé (EX-6.7) ;
  à l'arrêt du démon, rien n'est repris à chaud : la relecture du journal
  d'intention le fait au démarrage (EX-12.15).
- La reprise à chaud et la reprise au démarrage passent par la même
  construction (`_partielReprise`) : classe et origine tirées du nom
  d'outil de l'intention et de la configuration, jamais de la session
  (EX-12.15, lecture 117) ; `_origine` reconnaît le préfixe `<alias>__`
  d'une entrée de `sdk.hosts` avant la règle des serveurs d'outils, et
  `_classe` rend alors `ecriture` (aucune classe configurée, la déclarée
  n'est pas dans le journal d'intention).
- `terminerRelais`, `reprendreRelais` et `scellerEchange` appellent les
  écouteurs de `ecouterScellements` après la durabilité, sans les attendre ;
  `viderAttente` aussi, pour un événement mis en attente avec `host`
  (lecture 125) ; `_reprendreAttente` (démarrage) non, le registre de
  recouvrement n'étant pas reconstruit au redémarrage (EX-6.34).
- `scellerEchange` devient `async` (même contrat) ; le moteur d'échanges du
  frontal modèle (`src/modele/echange.mjs`) lui passe `host: hote.id`, et
  passe `host` et `genre: "echange"` à `mettreEnAttente` ; le frontal MCP
  (`src/mcp/frontal.mjs`, `_mettreEnAttente`) passe `host` et `genre:
  "appel"` à `mettreEnAttente` : seuls changements de modules d'autres parties,
  une ligne chacun.
- `src/cli.mjs` démarre le point d'entrée SDK et l'ingestion après le
  frontal MCP (échec : `demarrage_refuse : sdk` ou `: otel`, code 2), les
  arrête avant le frontal MCP, ajoute `controleSdk` et `controleOtel` aux
  règles du pas 3 d'EX-15.4, et, sans frontal modèle, crée un registre de
  corrélation propre aux échanges déclarés par le SDK, remis aussi au
  frontal MCP (EX-5.22).
- `test/fixtures/enregistreur-coeur/outils.mjs` : `configurationDev` place
  `otel.listen` sur un port libre (`127.0.0.1:0`) et, avec `{ sdk: { hosts } }`,
  active le SDK (prise sous le répertoire du test) et `policy.sdk`.

Ce que le SDK Python et les adaptateurs de cadres (6.4, 6.6 ;
`paquets/sdk-python`) trouvent prêt : le protocole de 6.2 servi tel quel ; `noortrace-sdk/adaptateurs`
(`FileEchanges`, file bornée d'EX-6.11 (3)) pour les points d'observation des
adaptateurs JavaScript ; la classe configurée d'un outil du SDK, que le
schéma v0 ne porte pas (`classeConfigureeSdk` rend `null`, `classeSdk`
applique la règle de la table de 6.2 dès qu'une source existera ; LISEZMOI,
lecture 111). L'exportateur officiel OTLP/HTTP du SDK OpenTelemetry
JavaScript (`@opentelemetry/exporter-trace-otlp-http` 0.223.0, dépendance
d'essai de la racine) est accepté par l'ingestion (parcours de bout en
bout).

## d) Moteur de politique et service d'approbation (§7.5, CT-3)

### Signatures

```js
// côté démon (fait par cette partie)
await coeur.evaluer(requete)                 // EX-7.4, EX-7.16 (validerReponseEvaluer : huit membres, politique épinglée, combinaisons)
validerReponseEvaluer(r, { decisionScellee, observation, versionRequete, politique, versionRetenue })
//   → { valide: true, combinaison } | { valide: false, raison, detail? } ; raison `politique_non_epinglee` pour une version
//   non détenue (politique(version) nulle), une empreinte autre que celle de l'ensemble (EX-8.11), un approval_sha256
//   autre que condenseApproval(politique(version).approval) (addendum), ou une version qui n'est ni versionRequete
//   (ticket nul ou nouveau) ni versionRetenue(ticket) (ticket rapproché)
condenseApproval(approval) → hex 32 octets | null   // SHA-256 du JCS de approval sans service (CT-3 §12.2 addendum, EX-7.15, EX-7.16)
coeur.chargerEtat → { version, statut: "en_cours" | "reussi" | "refuse", code } | null  // EX-7.15 : rien n'est évalué hors statut reussi
await coeur.traiterRemises({ wait_ms })      // message decisions + EX-7.19 pour chaque remise
await coeur.traiterRemise(remise, { held? })  // SG-1 à SG-7 (verifierRemise), décision, acquitter ; held imposé, sinon établi au scellement
await coeur.expirerTickets()                 // EX-9.4, message expiration (réessayé jusqu'à une réponse)
// relecture adversariale des approbations : remise et expiration d'un même ticket sérialisées (SG-3 revérifiée sous verrou) ;
// ouvrir, charger, consommer, expiration réessayés jusqu'au succès (délai croissant ≤ 5 s) ;
// consommer : CONCURRENCE_CONSOMMER (4) envois à la fois, au redémarrage seulement si approval.at + E court
ecrivain.signalerPanneStockage(cause)        // panne hors écrivain (fichiers des approbations) : segment fermé, mode « stockage »
coeur.approbations.rouvrir()                 // fichiers des approbations rouverts après un échec d'écriture (fait avant la ligne suivante)
ligneRemise(remise) → ligne | null            // ligne `remise` d'EX-12.23, null si le message ne la forme pas (SG-1)
E_MAX_MS                                      // 86 400 000 : borne de E quand la politique d'une version est introuvable
// interface du service (à implémenter par le vrai service, CT-3 §12)
class ServiceApprobation {
  charger(r); evaluer(r); ouvrir(r); decisions(r); acquitter(r); consommer(r); expiration(r)
}
new ClientServiceApprobation({ url, socket, jeton, timeout_ms, peer_user, tailleMax })  // EX-7.14, EX-18.8
```

Étape 8 : `defautFormeCharger(reponse)` (`coeur.mjs`) ; `coeur.remisesRefusees` ;
`coeur._ticketsEnAttenteEtIntentions()` (RL-3) ; un événement mis en attente par `terminerRelais` porte
`ticketRelais` et le ticket reste dans `relaisEnCours` jusqu'à `viderAttente` ; `PAUSE_REFUS_MIN_MS`,
`PAUSE_REFUS_MAX_MS` (`politique/moteur.mjs`) ; `ClientServiceApprobation` rend le code `hors_forme` pour un
code d'erreur hors de CT-3 §12.8 ; `relireSerie(chemin, { tronquer })` et `points.defaut` ;
`relireSegmentParTranches(octets, options, { tranche, ceder })`, `TRANCHE_RELECTURE` (`segments.mjs`) ;
`preleverFichierDemande` rend `raison` (`proprietaire`) ; `controlerRepertoireTemporaire(st, euid)`
(`export-dossier.mjs`) ; `regleDsnProduction(octets)`, `JETON_STATIQUE_MIN_OCTETS` (`configuration.mjs`).

### Contrat

- Les sept méthodes rendent l'objet de réponse de CT-3 §12, ou lèvent
  `ErreurServiceApprobation(code, data)` (`code` de CT-3 §12.8, ou
  `indisponible`, `reponse_illisible` — `data.raison: "trop_grande"` au-delà
  de `tailleMax`, 16 Mio par défaut —, ou `pair_non_verifie` : sur la prise
  Unix, propriétaire de la prise différent de `peer_user`, ou répertoire de
  la prise (ou un parent) d'un autre propriétaire que le compte 0,
  `peer_user` et le démon, inscriptible par le groupe sans bit collant, ou,
  pour le répertoire de la prise, inscriptible par les autres, EX-18.8,
  `data.raison` ; vérifié avant chaque message, LISEZMOI lecture 150). Un 401, et un 5xx `requete_invalide`, donnent `indisponible`
  (`data.statut`, `data.code`) ; le délai `timeout_ms` borne la durée totale
  de l'échange (relecture adversariale des approbations).
- Le moteur de politique (`src/politique/`, « Mise en œuvre » ci-dessous) décide, d'après la classe, la liste
  des candidats (`coeur.susceptible`), la matrice de 14.2 et le mode
  d'attente, ce que le frontal rend ; il ajoute le mode observation
  (EX-7.23 : `validerReponseEvaluer(r, { observation: true })` est prêt ;
  EX-14.13 à EX-14.17 : marque de `policy.rule` à poser dans la capture).
- La boucle `decisions` tourne avec `minuteurs: true` ; `expirerTickets` est
  appelé à chaque `tic` du cœur, hors mode dégradé, après les événements en
  attente (EX-9.4, EX-9.8).
- Fichiers des approbations (EX-12.23) : écrits par le cœur
  (`coeur.approbations`), relus au démarrage ; le jeu d'une décision pour
  l'exportateur : `coeur.approbations.jeuDecision(evenement)`.
- La validation de `policy.approval.rules` (EX-15.4 pas 3, CT-3 EX-4.2,
  EX-8.2) s'ajoute par `validerConfiguration(octets, { reglesSupplementaires:
  [f] })`, `f(config) → { erreurs, avertissements }`.

### Sections de CT-2 à couvrir

EX-7.4, EX-7.14 à EX-7.23, EX-9.4, EX-12.23, §14.2 (lignes « service
d'approbation »), §14.6, EX-15.4 pas 3 et 6, EX-15.8, EX-18.8 ; CT-3 §7 à
§12.

### Vecteurs qui l'exercent

`spec/vecteurs/ct-3/*` (non rejoués par le cœur) ;
`pieces-mcp/appels/approbation-*` ; `evenements/journal-demo` (seq 5 à 7).

### Mise en œuvre (partie moteur de politique)

Module `src/politique/` (exporté par `@noortrace/enregistreur`) :

```js
import { MoteurPolitique, controlePolitiqueApprobation, validerPolitiqueApprobation,
         regleObservation, REGLE_EVALUATION_IMPOSSIBLE } from "@noortrace/enregistreur";

coeur.politique                         // MoteurPolitique, créé par le constructeur du cœur
await coeur.politique.evaluerAppel(requeteEvaluer, { nom, classe, alias, host, request_id })
  // → { reponse, evaluee, defaut, observation: null | { would, bloquerait } }
coeur.politique.mode                    // "erreur" | "retenir" | "observation" (version en vigueur)
coeur.politique.classeEffective(reponse, classe)      // EX-14.1 (aucun appel soumis en observation)
await coeur.politique.intentionEvaluer(intent)        // membre intent d'EX-7.4 : chaîne, ou texte d'une référence, ou null
coeur.politique.bloquantSansService(nom, classe)      // ligne « service indisponible » de 14.2
coeur.politique.consignerBlocageEvite({ would, raison, alias, nom, classe, seq, host, request_id })
coeur.politique.consignerPerte(raison, nombre, contexte)   // event_lost (EX-14.16)
coeur.politique.instantCapture()        // captured_at, horloge en mode dégradé comprise (EX-14.16)
coeur.politique.ticketsOuverts(), refusEntreeObservation(politique, { depuisMode })   // EX-15.8
coeur.politique.demarrerBoucle({ wait_ms }), arreter()     // boucle decisions (EX-7.19)
validerPolitiqueApprobation(doc, { environment, expire_after_ms }) → [{ code, pointer }]  // CT-3 EX-4.2, EX-8.2
validerConfiguration(octets, { reglesSupplementaires: [controleRedaction, controlePolitiqueApprobation] })
```

- **Pas 3 de 4.4** : `evaluerAppel` appelle `coeur.evaluer` ; hors observation,
  il rend la réponse validée, ou, pour une indisponibilité du service (pas de
  réponse dans `policy.approval.timeout_ms`, erreur de CT-3 §12.8, réponse hors
  d'EX-7.16), la réponse par défaut d'une lecture passante (`autorise`, `rule:
  null`, `approval_default_applied`) si l'outil n'est ni une écriture ni
  susceptible d'approbation et que `policy.failure.approval_service.lecture`
  vaut `passant` ; sinon il lève `ErreurEnregistreur("approbation")`
  (`-31010`). Le frontal MCP applique ensuite les pas 5 et 6 comme avant
  (refus, retenue, signal, rétention).
- **Intention** : le frontal remet à `evaluerAppel` l'intention corrélée telle
  quelle (chaîne, référence de pièce ou `null`) ; le moteur forme le membre
  `intent` d'EX-7.4 (`$defs/requete_evaluer` : chaîne d'au plus 4 096
  caractères ou `null`) : le texte de la pièce pour une référence, `null`
  au-delà de la borne (`intent_not_sent`). Les autres frontaux (SDK) passent
  de même par le moteur.
- **Mode observation** (EX-4.51, EX-7.23, EX-14.13 à EX-14.17) : la réponse
  appliquée est `autorise`, sans ticket, `rule` marquée ` [observation <x>]`
  (ou `evaluation impossible [observation inconnu]`) ; jamais d'exception pour
  le service. Le frontal ne bloque plus pour une panne (stockage, clé, bail
  quand l'instance a été active, horloge, attente), le budget de rédaction ni
  un quota d'hôte : l'appel est relayé, l'événement mis en attente (ou perdu
  au-delà des bornes, `event_lost`) ; une panne après relais rend la réponse
  reçue, jamais `-31017`. Chaque blocage évité donne `observation_would_block`
  (composant `politique`, `seq` de l'événement ou `null`) ; métriques
  `noortrace_observation_mode`, `noortrace_observation_marks_total`,
  `noortrace_observation_would_block_total`, `noortrace_events_lost_total`.
  `-31010 bail_non_detenu`, `-32602` et les autres refus d'EX-14.17 restent.
- **Boucle `decisions`** : démarrée par `Coeur.demarrer({ minuteurs: true })` ;
  relance dès la réponse, délai `wait_ms + timeout_ms`, indisponibilité
  consignée une fois (`approval_service_unavailable`, puis
  `approval_service_available`), nouvel essai à délai croissant (200 ms à
  5 s) ; une réponse vide rendue en moins de 100 ms est relancée après 100 ms.
- **Tic** : `expirerTickets` hors mode dégradé (inchangé) ;
  en mode dégradé, `approval_expired_deferred` une fois par ticket échu.

Changements du cœur faits par cette partie (les plus petits qui complètent le
contrat, avec leurs tests dans `test/enregistreur-politique-exigences.test.js`) :

- `coeur.politique` (constructeur) ; `_armerMinuteurs` démarre la boucle du
  moteur au lieu de la boucle en ligne, `arreter` l'arrête ;
- `coeur.evaluer` borne l'attente du service à `policy.approval.timeout_ms`
  (EX-7.4 : un service muet est une indisponibilité, quel que soit le canal),
  valide avec `{ observation: true }` sous une version en mode observation
  (EX-7.23) et n'y refait pas `evaluer` après `politique_inconnue` (le `charger`
  part sans être attendu, EX-14.15) ;
- `Coeur.demarrer` refuse (`ErreurEnregistreur("politique")`, code 2) d'entrer en
  mode observation avec un ticket ouvert ; `recharger` le refuse
  (`config_reload_rejected`, raison `tickets_ouverts`) et met à jour la jauge
  du mode (EX-15.8) ;
- `tic` vide la file d'attente quand « attente » est la seule raison du mode
  dégradé (elle ne se levait jamais : la file n'était vidée qu'hors de tout mode
  dégradé) et consigne les expirations différées ;
- `tic` constate la sortie du mode dégradé « horloge » (`_sortirHorloge`,
  EX-7.9, EX-7.13, EX-14.11) : elle n'était constatée qu'au scellement
  suivant, qu'aucun appel bloqué ne pouvait produire.

Changements du frontal MCP (`src/mcp/frontal.mjs`), pour brancher le moteur
et la rétention : pas 3 par `coeur.politique.evaluerAppel`, intention remise
telle quelle (le frontal envoyait `null` pour une référence) ; branches du mode
observation ci-dessus ; une ré-émission `en_attente` que le mode `retenir`
retient écrit ses pièces (arguments, contexte) avant d'être retenue, puisque
son relais ou son `refusee` les cite ; l'annulation par l'hôte d'une requête
retenue (`notifications/cancelled`) met fin à la rétention sans réponse
(EX-4.50 : la première ré-émission reconnue qui suit est retenue) ; lignes
`approval_held` et `approval_hold_cancelled`.

`src/cli.mjs` ajoute `controlePolitiqueApprobation` aux règles du pas 3
(démarrage, rechargement, `validate-config`).

## e) Rédaction (§10)

### Où elle s'insère

Avant toute pièce : le frontal remet au rédacteur (`Redacteur`,
`src/redaction.mjs`) la valeur analysée (ou les octets reçus) et la portée
(`arguments`, `resultat`, `requete`, `reponse`, `prompt_systeme`,
`contexte`) ; il reçoit la pièce rédigée de §8, déjà sérialisée et hachée
dans un fil de calcul (`pieceJson`, `pieceTexte`, `pieceNonJson` ou
`pieceNonRedigeable`, EX-8.7), le drapeau `redacted` d'EX-10.16 et, s'il la
demande, la valeur rédigée (gabarits d'effets, intention). Il l'écrit par
`coeur.ecrirePiece`. Le cœur ne rédige rien et ne voit jamais une pièce non
rédigée ; il pose `policy.redaction` (EX-10.20) d'après les références.

### Crochets du cœur

```js
const redaction = Redacteur.depuisConfiguration(config, secrets);   // fils de calcul (EX-3.6), coffre (EX-10.22)
Coeur.demarrer({ ..., redaction, reglesSupplementaires: [controleRedaction] });
// crochets lus par le cœur sur `redaction` (tous facultatifs) :
//   lier(coeur)                                → journal d'exploitation et métriques du cœur
//   redigerMotif(motif) → motif rédigé ou null  // EX-10.24 ; une promesse est attendue
//   executerExtract(motif, texte) → chaîne ou null       // EX-7.6 pas 3 sous EX-10.23, fil appelant
//   evaluerEffets(p) → Promise<{ effets, omis }>          // EX-7.6 entier dans un fil de calcul (EX-3.6)
//   verifierPolitique(politique, politiquesParVersion) → raison ou null   // EX-10.21
//   recharger(config, secrets)                 → après le scellement de l'événement de politique (EX-15.5)
validerConfiguration(octets, { reglesSupplementaires: [controleRedaction] })  // EX-10.6, EX-10.23 op. 4, EX-7.6, EX-10.22
controleSecretsRedaction(config, secrets) → erreurs                          // pas 4 : clé du coffre, 32 octets
```

Changements du cœur faits par cette partie (les plus petits qui complètent le
contrat) : `redigerMotif` est attendu (`await`), ce qui laisse le motif
d'une décision se rédiger dans un fil de calcul ; `terminerRelais` emploie
`redaction.evaluerEffets` s'il existe (l'exécution des `extract` sort du fil
de l'écrivain, EX-3.6), sinon `evaluerEffets` avec `executerExtract` ;
`recharger` passe `reglesSupplementaires` (option de `Coeur.demarrer`) à
`validerConfiguration`, puis appelle `redaction.recharger` ; l'annonce d'une
politique appelle `redaction.verifierPolitique` et lève
`ErreurEnregistreur("politique")` sur refus ; le constructeur appelle
`redaction.lier(coeur)`. Dans `evaluerEffets`, un exécuteur qui lève une
erreur marquée `budget: true` fait omettre l'effet (`budget_redaction`) et,
pour une écriture restée sans effet, déclarer l'effet par défaut (EX-10.23
point 2).

### Rédacteur offert aux frontaux

```js
const r = await redaction.redigerPiece(demande, { id, seq, host });  // EX-10.14, EX-10.16, EX-8.7, EX-10.23 op. 1
// demande :
//   { genre: "json",  portee, outil?, alias?, valeur, origine?, media_type?, content_type?, avecValeur? }
//   { genre: "texte", portee, outil?, alias?, texte, origine? }          // prompt système, intention : text/plain
//   { genre: "octets", portee, outil?, alias?, octets, content_type?, codage_inconnu? }   // corps non JSON (8.3)
//   { genre: "contexte", outil?, alias?, octets, media_type? }           // document de declarerContexte (8.2)
// r : { piece (Piece, référence calculée), valeur? (rédigée), redacted, non_redigeable, comptes }
redaction.redigerArguments(valeur, { outil, alias, id })   // portée arguments, avec la valeur rédigée
redaction.redigerResultat(valeur, { outil, alias, id })    // portée resultat, avec la valeur rédigée
redaction.redigerPromptSysteme(texte)                      // portée prompt_systeme ; prompt_version = r.piece.sha256
redaction.bloquerArgumentsNonRedigeables(r, { classe, susceptible })   // EX-10.23 op. 1 : -31010, raison redaction
await redaction.admettreRunId(v); await redaction.admettreNomPrompt(v); await redaction.admettreValeurLigne(v)
await redaction.redigerEffetsDeclares(effets, { outil, alias })        // EX-6.6
JETON_PROMPT_SYSTEME   // "[REDIGE:prompt-systeme]" (EX-8.5, EX-10.7)
```

- `origine` est la valeur (ou le texte) que la comparaison d'EX-10.16
  emploie quand elle diffère de l'entrée : la requête reçue quand le frontal
  a remplacé le prompt par `JETON_PROMPT_SYSTEME` (mode `reference`, EX-8.5,
  qui compte alors comme une rédaction), le texte d'intention qu'aurait donné
  la réponse en clair (EX-5.21, EX-10.18). Les chaînes porteuses du prompt
  propres à chaque format (EX-8.5, mode `inline`) sont désignées par le
  frontal modèle, qui les rédige par `genre: "texte"`, portée
  `prompt_systeme`, avant la portée `requete`.
- Le rédacteur consigne `redaction_applied` (portée, règles, comptes, l'`id`
  de l'appel avant scellement), `redaction_path_unresolved`,
  `redaction_budget_exceeded` et compte `noortrace_redactions_total`,
  `noortrace_redaction_budget_exceeded_total` ; le frontal consigne
  `delegation_refused` et le refus `-31010` qu'il rend.
- Avec le coffre activé, chaque pièce rédigée a son homologue chiffré avant
  que la promesse soit résolue ; `CoffreOriginaux.dechiffrer` exige deux
  personnes et consigne l'accès (CT-7 EX-3.11).

### Sections de CT-2 à couvrir

§10 en entier (EX-10.1 à EX-10.24), EX-7.2 (détecteurs sur `run_id`), EX-8.5,
EX-8.6, EX-8.7, EX-3.6 (fils de calcul).

### Vecteurs qui l'exercent

`spec/vecteurs/ct-2/redaction/*` (le cœur en rejoue la sérialisation de §8
des pièces publiées ; le rédacteur, politiques, motifs et cas entiers) ;
`pieces-mcp/appels/*` (arguments et résultats rédigés) ;
`evenements/journal-demo` (arguments de seq 3, 5, 7 ; prompt système,
requête en mode `reference` et réponse hors flux de seq 2). Rejoués par
`test/enregistreur-redaction.test.js` et, pour l'inventaire,
`test/enregistreur-coeur-vecteurs.test.js`.

## f) WORM (§12.6, §12.11) et haute disponibilité (§13)

### Signatures

```js
class SupportWorm { async copier({ cle, chemin, nature }) → { version_id } }
cleObjetWorm(prefix, cheminRelatif)          // EX-12.16

class MagasinBail {
  get type(); async acquerir() → epoch; valide(); async verifierApresEcriture(); async liberer()
}
```

### Contrat

- L'écrivain appelle `copier` (sans attendre ni bloquer, EX-12.16) pour chaque
  segment fermé (`nature: "segment"`), à chaque clôture pour le manifeste,
  sa signature et la série des points (`manifeste`, `signature`, `points`).
  Le registre des copies (EX-12.29), le contrôle du verrou (EX-12.33), le
  relevé (EX-17.6), le gel (12.11) et `copy_pieces` sont à la partie WORM ; une
  copie en échec est consignée (`worm_copy_failed`).
- `acquerir` rend une époque strictement croissante (EX-13.4) ; l'écrivain
  vérifie `valide()` avant chaque fdatasync et chaque signature (EX-13.6) et
  appelle `verifierApresEcriture()` après chaque fdatasync (EX-13.10 (2)) ;
  un bail perdu met le cœur en mode dégradé « bail » : il ne reprend
  qu'après un redémarrage (relecture d'EX-12.10, EX-13.6). Cette partie fournit le
  magasin `file` d'un seul hôte (`MagasinBailFichier` : `flock(2)` pris et
  tenu par un auxiliaire `flock(1)` d'util-linux qui vit tant que le démon
  vit ; `new MagasinBailFichier(chemin, { programme })` ; LISEZMOI, lecture
  148 ; depuis l'étape 7, `flock --close` exécute directement Node.js,
  `SCRIPT_AUXILIAIRE`, sans `/bin/sh` ni `cat`, lecture 235) ; `postgresql`,
  `etcd`, l'attente du bail (`lease_standby`), la bascule (13.4) et
  `lease.fencing` sont à la partie de haute disponibilité.

### Sections de CT-2 à couvrir

§12.6 (EX-12.16 à EX-12.18, EX-12.29 à EX-12.33), §12.11 (EX-12.34 à
EX-12.41), §13 en entier, EX-17.5 à EX-17.7.

### Vecteurs qui l'exercent

`spec/vecteurs/ct-2/worm/*` (non rejoués par le cœur) ;
`evenements/journal-demo/segment.ndjson` (clé de copie de l'exemple
d'EX-12.29).

### Mise en œuvre (partie WORM et haute disponibilité, `src/worm/`, `src/ha/`)

```js
import { supportWormDepuisConfiguration, magasinBailDepuisConfiguration, principalCtl,
         ServiceCopiesWorm, SupervisionWorm, OutilGel, operationsSupport } from "@noortrace/enregistreur";

const worm = supportWormDepuisConfiguration(config, secrets);   // ServiceCopiesWorm (SupportWorm), ou null sans support
const coeur = await Coeur.demarrer({ config, secrets, worm, attendreBail: true, surAttente, ... });
// bail : magasinBailDepuisConfiguration(config, secrets) (file, postgresql, etcd), créé par le cœur s'il n'est pas fourni
await coeur.demarrage;           // avec attendreBail : la promesse se résout à la prise du bail
await principalCtl(["worm", "gel", "poser", ...]);   // bin/noortrace-ctl ; aussi demander-levee, lever, reprendre, etat, liste (étape 8), et worm releve
await principalCtl(["worm", "reconstruire", "--configuration", f, "--vers", rep]);   // EX-12.17, chemin B de CT-8 ; et worm restaurer <clé> --version <id>
await reconstruireJournal({ config, operations, destination, registre, clePublique });  // synthèse { fichiers, last_seq, last_hash, epoque_max, perdus, ... } ou ErreurRestauration
// clePublique(keyId) : clé initiale du journal (défaut : signataire de classe D de la configuration ;
// noortrace-ctl worm reconstruire --cles <cles.json>) ; les autres clés viennent des rotations de la chaîne
await principalAttributs(["--racine", storageRoot, "--intervalle-s", "60"]);       // bin/noortrace-attributs (compte 0, CAP_LINUX_IMMUTABLE) ; et « sonde »
```

Fonctions sans réseau (rejouées contre `spec/vecteurs/ct-2/worm/`) :
`requeteOperation`, `requeteS3*`, `requeteAzure*`, `requeteGcs*`,
`encoderComposant`, `contentMd5`, `formeRequete` (EX-12.39) ;
`controlerVerrou`, `lireEcheance`, `echeanceMinimale` (EX-12.33) ;
`calculerPerimetre`, `octetsListeObjets` (EX-12.35) ; `verifierGarde`,
`empreinteEnregistrement`, `etatGel`, `versionsALever` (EX-12.37, EX-12.38,
EX-12.40, EX-17.7).

Supports (`operationsSupport(worm, identifiants)`) : `s3-object-lock`
complet (couche d'accès SigV4 écrite sur `node:crypto`, style « path »
avec `endpoint`, « virtual-hosted » sans) : copie, état d'une version,
liste paginée des versions, lecture, écriture conditionnelle, gel,
configuration de verrouillage ; `azure-immutable-blob` et
`gcs-object-retention` : seules les opérations que CT-2 0.5 fixe (gel et
état d'une version, EX-12.39), avec un jeton porteur ; la copie, la liste
des versions, la lecture et l'écriture d'un objet lèvent `ErreurNonFixe`
(LISEZMOI, lecture 84). Identifiants d'une référence de secret : JSON
`{ "access_key_id", "secret_access_key", "session_token"? }` (S3) ou
`{ "bearer_token" }` (Azure, GCS).

Contrôles périodiques : `SupervisionWorm` ne fait plus que ceux propres au
support (SHA-256 des copies de l'heure, balayage, rétention du support,
registre des gels, relevé) ; manifeste, signature, continuité, signataire et
relecture quotidienne des segments fermés sont faits par le cœur, avec ou
sans WORM (`coeur.controles`, rubrique h).

Étape 8 (revue de sécurité interne) : `lecture-gels.mjs` exporte
`classerVersionsGels(versions, prefixeGels)`, `versionOriginale(versions)`,
`validerEnregistrementGel(o)`, `decoderEnregistrementGel(corps)`,
`lireEnregistrementsGel(operations, enregistrements)` et
`lireListeObjetsGel(operations, objects, versionsListe, f)` : lecture du
registre des gels par toutes les versions, version originale, schéma
`worm-v0` (`IDS.worm`, embarqué dans `schemas/`) ; `lireRegistreGels` rend
aussi `inattendues` et `raison` ; `releverVerrouillage` lève « relevé
partiel » quand un état n'a pas pu être lu (après avoir tout parcouru) ;
`verifierGarde`, `prefixeValide`, `etatGel` sont totales (toute entrée est
classée, rien ne lève) et un gel à suite invalide dès le rang 1 est actif ;
`SupervisionWorm` consigne toute exception (`integrity_check`, `message`),
retente une lecture quotidienne ou un relevé en échec une heure plus tard et
tient `noortrace_worm_last_audit_age_s` dès le premier tour ;
`AccesS3.envoyer(r, { maxOctets })` et `AccesBearer.envoyer(r, { maxOctets })`
lèvent `ErreurReponse` (non réessayée) au-delà de la borne
(`LIMITE_REPONSE_OCTETS`, `LIMITE_OBJET_OCTETS`) ; `listerVersions` lève sur
une pagination sans progression (`LIMITE_PAGES_LISTE`,
`LIMITE_VERSIONS_LISTE`) ; `OutilGel.liste()` ; `OutilGel.lireObjets(objects,
gel_id)` ; `memeEmplacement(a, b)` (`worm/configuration.mjs`) ;
`passageAttributs(racine, { scelles })`, `lireScelles(racine)`,
`ecrireScelles(racine, scelles)` et `r.remplaces` ; `Metriques.declarer(nom,
type, combinaisons)` (sans combinaison : famille déclarée sans série) et
`declarerCompteursDemon(metriques, config)`, qui déclare aussi chaque
métrique de `METRIQUES_DEMON` (tables de CT-2 §17.2 et de CT-5 EX-8.15) ;
`Metriques.exposer(sauf)` et `exposerMetriquesDemon(metriques, texteAncrage)`
(une ligne `# TYPE` par nom quand le composant d'ancrage déclare les
siennes) ; `new ControleurHorloge(horloge, reglages, degrade, journal,
metriques)` (`noortrace_clock_skew_ms`, EX-7.10) ;
`FrontalMcp.marquerInjoignable(alias)` et `RELECTURE_INJOIGNABLE_MIN_MS`
(EX-4.18 : relais qui ne joint pas le serveur, relecture à l'expiration du
`ttlMs`) ;
`effacerSecrets(map)` (`secrets.mjs`) ; `analyserAuditTransit(texte, o)` et
`TENTATIVES_MAX` (`rapprochement.mjs`) ; `rapprocher` rend en plus
`lots_indetermines`, `lectures_cle`, `justifiees_par_journal_exploitation`,
`signatures_verifiees`, `anomalies` ; `VARIABLES_AUXILIAIRE_ADMISES`
(`fabrique.mjs`) ; `principalCtl(argv, { operations })` prend des opérations
du support fournies (essais sans réseau).

Contrat tenu envers l'écrivain : `ServiceCopiesWorm.copier({ cle, chemin,
nature })` ne rejette jamais ; il consigne lui-même `worm_copy_failed` et
rend `{ version_id: null }` en échec ; les copies sont sérialisées. Il refuse
toute clé hors des sous-préfixes copiés et sous `<prefix>gels/` (EX-12.32),
et un segment d'époque inférieure au dernier scellé (EX-13.5 (2)). Crochets
lus par le cœur sur `o.worm` : `lier(coeur)` (constructeur), `armer()`
(`_armerMinuteurs` : contrôles d'EX-17.5 à EX-17.7, balayage des copies
manquantes), `arreter()`.

Contrat tenu envers le cœur par les magasins réseau (`MagasinBailReseau`) :
`acquerir()` rend une époque strictement croissante ou lève
`ErreurEnregistreur("bail_non_detenu")` (détenu ailleurs) ou `("bail")`
(magasin injoignable au-delà de `acquire_wait_ms`) ; `valide()` sur
l'horloge monotone (`t_renew + ttl_ms − renew_ms`) ; fil de
renouvellement ; une perte (renouvellement refusé, bail échu) consigne
`lease_lost`, met `noortrace_lease_epoch` à 0 et le cœur en mode dégradé
« bail » ; `verifierApresEcriture()` lit le magasin (EX-13.10 (2)) ; crochet
`lier(coeur)`.

Changements du cœur faits par cette partie (les plus petits qui complètent le
contrat, avec leurs tests dans `test/enregistreur-ha-exigences.test.js` et
`test/enregistreur-worm-exigences.test.js`) :

- `Coeur.demarrer` : le magasin vient de `magasinBailDepuisConfiguration`
  (au lieu de « non fourni par cette partie ») et reçoit `lier(coeur)` ; avant
  toute acquisition, la ligne de contrôle de la clé du MAC de relais est
  comparée à celle du dernier fichier `mac-*` (13.4 pas 1) : différence →
  `relay_mac_key_mismatch`, pas de bail (refus, code 2 ; ou attente) ;
  option `attendreBail` : un bail détenu ailleurs donne une instance
  passive (`coeur.passif`, `lease_standby`, `noortrace_lease_epoch` 0,
  supervision servie : `/healthz` `standby`, `/readyz` 503), nouvel essai
  toutes les `renew_ms`, `surAttente(coeur)` appelé une fois ; la promesse
  se résout dès l'état passif, la fin du démarrage est
  `coeur.demarrage` ; l'instance reste passive après la prise du bail
  jusqu'à la fin de la reprise (intentions, attente, événement de
  politique, EX-9.8), puis passe en service (13.4 pas 7) ; sans l'option,
  refus comme avant ;
- en instance passive : `_bloquerSiIntervention` et `evaluer` lèvent
  `ErreurEnregistreur("bail_non_detenu")` (`-31010`, 14.2), `_charger`
  n'envoie rien (le service n'est joint qu'après la prise du bail, 13.4
  pas 6) ;
- `lease_acquired` porte `fencing` (moyen de `lease.fencing`, exécuté par
  l'orchestrateur, EX-13.10 (1)) ; après la relecture, la taille des
  fichiers d'époque inférieure est consignée (`lease_predecessor_files`) et
  `tic` contrôle leur croissance (`journal_fork`, EX-13.10 (3)) ;
- EX-13.5 (1) : l'écrivain refuse d'ouvrir un segment ou son fichier
  d'intention, et le cœur son fichier d'attente (l'événement reste alors en
  mémoire), si une époque supérieure est présente dans les noms des
  fichiers du répertoire du journal, tous sous-répertoires à époque compris
  (`verifierEpoqueOuverture`, `epoqueMaxJournal`) ; avant chaque écriture
  (événement, intention, levée, point, clôture, fichier d'attente),
  `Ecrivain.verifierEcriture(sorte)` (ajouté par une correction) exige
  le bail valide et aucune époque supérieure présente (`GardeEpoque`) ;
  sinon `lease_lost` (`cause: "epoque_superieure_presente"`), mode dégradé
  « bail », erreur de raison `bail`, et rien n'est écrit ;
- à la reprise d'un fichier d'attente, une ligne dont l'intention est déjà
  levée par un autre événement (reprise) n'est pas scellée
  (`pending_superseded`, EX-4.46) ;
- EX-17.2 : `instanceExploitation(config)` rend `recorder.instance_id` avec
  `postgresql` ou `etcd`, sinon null ; `JournalExploitation` (option
  `instance_id`) et `JournalOutil` de `noortrace-ctl` l'ajoutent à `data`
  de chaque ligne ;
- `etatSante()` porte `passive` ; `_armerMinuteurs` et `arreter` appellent
  `o.worm.armer()` et `o.worm.arreter()` ;
- EX-12.18 : à la reprise des intentions, un fichier d'intention dont tout
  est levé et que le système refuse de supprimer (`EPERM` : attribut `a`
  posé par le compagnon) est gardé et consigné (`intention_file_kept`,
  composant `stockage`) au lieu d'arrêter le démarrage (test
  `test/enregistreur-worm-attributs.test.js`).

Reconstruction (EX-12.17) : `reconstruireJournal` et `restaurerVersion`
(`src/worm/restauration.mjs`) n'écrivent que dans un répertoire neuf
(`<vers>/<org>/<journal>/`, rempli dans un répertoire provisoire renommé à
la fin, supprimé en cas d'échec) ; incidents rendus par `ErreurRestauration`
(`incidents[].kind` : `copie_absente`, `copie_alteree`,
`versions_multiples`, `segment_absent`, `entete_invalide`,
`epoque_decroissante`, `version_non_inscrite`, `lecture_impossible`,
`destination_existante`, `destination_originale`, `cle_refusee`,
`cle_inconnue` ; `raison` précise `copie_alteree` : `signature`,
`hash_different`, `chainage`, `chaine`, `manifeste_recalcule`,
`signature_manifeste`, `continuite`, `serie_points`, `sha256_piece`,
`fin_incomplete`… ; `copie_absente` : `signature_absente`, `serie_absente`)
; le répertoire reconstruit est vérifié en entier par
`verifierRepertoireJournal` (`src/verification.mjs` : signatures avec les
clés de la chaîne, manifestes et leurs signatures, séries, pièces ; LISEZMOI,
lecture 149) ; codes de `noortrace-ctl` : 0 fait, 1 incident, 2 usage ou
destination, 4 support.
Le démon n'a pas d'interface avec la reconstruction : il démarre sur le
répertoire reconstruit et prend une époque plus grande que toutes celles des
noms (13.4).

Compagnon des attributs (EX-12.18, CT-8 EX-3.9) : `passageAttributs(racine)`
et `principalAttributs(argv)` (`src/worm/attributs.mjs`,
`bin/noortrace-attributs`) ; le compagnon ne lit ni la configuration ni une
interface du démon : il déduit le segment courant (le dernier dans l'ordre
des noms, 12.1) et le journal d'intention courant (la plus grande époque)
des seuls noms de fichiers ; le démon ne lui expose rien et ne lui signale
rien (aucun texte ne le prescrit). Événements sur la sortie d'erreur
(NDJSON, composant `stockage`) : `attribute_set`, `attribute_failed`,
`attribute_refused` ; état du dernier passage sous `TMPDIR` pour la sonde.

`src/cli.mjs` : `supportWormDepuisConfiguration`, `attendreBail: true`
(les frontaux s'ouvrent pendant l'attente et rendent `-31010
bail_non_detenu`), règle `controleWorm` au pas 3 d'EX-15.4 (avertissement
si `worm.credentials` est la même référence qu'un autre secret) ; dans
`lancer()`, un échec de la fin du démarrage après l'attente rend le code
2, et un bail perdu (mode dégradé « bail ») relance le démon dans le même
processus, qui relit le journal et redevient passif tant qu'une autre
instance détient le bail (13.4 pas 8, EX-13.6). `package.json` : `bin`
`noortrace-ctl` et `noortrace-attributs`.

## g) Ancrage (CT-5)

### Signature

```js
class ComposantAncrage {
  remettrePoint({ point, checkpointHash, fingerprint, chemin })
  remettreCloture({ manifeste, signature, periodHash, fingerprint, periodMeta,
                    cheminManifeste, cheminSignature, cheminSerie })
}
```

### Contrat

- `remettrePoint` est appelé après l'écriture et la synchronisation de chaque
  point dans `points/periode-<period_start>.ndjson` (EX-12.26, EX-12.27), y
  compris le point de clôture ; `fingerprint = keccak256(org_id ‖ journal_id
  ‖ checkpointHash)`.
- `remettreCloture` est appelé après l'écriture du manifeste et de sa
  signature ; `fingerprint = keccak256(org_id ‖ journal_id ‖ periodHash)` et
  `periodMeta` sont ceux de CT-1 §10.4.
- Le cœur n'attend jamais le résultat (14.2, « Ancrage » et « Registre ») ;
  une erreur est consignée (`anchor_pending`) ; le composant réessaie.
- La cadence (`checkpoint_interval_s`) est dans la configuration et vérifiée
  au démarrage (EX-12.24).

### Sections de CT-2 à couvrir

§12.10 (EX-12.24 à EX-12.28), §14.2 (lignes « Ancrage »), EX-11.13,
EX-11.19 ; CT-5 §8.

### Vecteurs qui l'exercent

`spec/vecteurs/ct-5/*` ; `spec/vecteurs/ct-1/points-de-controle/` (forme des
séries).

### Mise en œuvre (`src/ancrage-demon.mjs`)

Le composant de CT-5 (`@noortrace/ancrage`, dépendance d'espace de travail,
aligné sur CT-5 révision 0.5 et CT-6 révision 0.5) est branché ; la rubrique
F.3 d'`INTERFACES.md` du composant dit ce que l'enregistreur lui fournit,
membre par membre. Signatures :

```js
import { preparerAncrage, BranchementAncrage, ErreurBranchementAncrage,
         resoudreSecretsAncrage, cleChaineDepuisConfiguration, instanceDepuisManifeste,
         FICHIER_INSTANCE_REGISTRE, REPERTOIRE_REGISTRE, CLASSES_CLE_CHAINE_SERVIES } from "@noortrace/enregistreur";

const ancrage = await preparerAncrage({ config, secrets, env, horloge, aleatoire, clients });
// null quand anchoring.ancrage est null ; lève ErreurBranchementAncrage : raison classe_cle_chaine (classe A),
// cle_chaine (secret non résolu, enveloppe illisible, KMS injoignable, adresse différente, signature d'essai fausse)
const cle = await cleChaineDepuisConfiguration(config, secrets, { env, membre: "chain_key" | "next_chain_key" }); // SignataireChaine | null
ancrage.cleChainePour(keyId)         // clé de chaîne d'un document signé par keyId (EX-11.19 point 3)
await ancrage.rotationCleChaine()    // JS-5 : révocation puis inscription relayées, bascule ; { accepte, raison?, ancienne, nouvelle, registry }
await ancrage.inscrireCleSuivante(clePubliqueHex)   // EX-11.16 pas 1 ; { accepte, issue | raison }
await ancrage.apresRotation({ anciennesCles })      // EX-11.16 pas 3 ; { revocation }
await ancrage.basculerSiInscrite(motif)             // bascule si le registre montre la rotation faite
const coeur = await Coeur.demarrer({ config, secrets, ancrage, horloge, ... });   // lier(coeur) après l'écrivain : anchoring_attached
ancrage.etat()                       // état du composant (demarre, arrete, …) + { attached, reason, document, registry }
ancrage.metriques()                  // texte Prometheus d'EX-8.15, concaténé à /metrics par le cœur
await ancrage.recharger()            // à noortrace-ctl reload, après la politique
ancrage.retirerQualification(id)     // EX-5.9
await coeur.exporterDossier(seq, destination)   // par l'exportateur du composant quand il est démarré
await coeur.reexportsDus()           // EX-10.5
await coeur.commandeAncrage({ commande: "etat" | "metriques" | "retirer-qualification" | "retablir-qualification", id })
```

- **Démarrage** (`cli.mjs`, avant `Coeur.demarrer`) : document `ancrage-v0`
  lu en JSON strict ; secrets des pointeurs `/rfc3161/providers/<i>/auth/secret`
  et `/opentimestamps/headers_source/auth` résolus par `resoudreSecret`
  (`env`, `file`, `vault`) ; clés de chaîne de `anchoring.registry.chain_key`
  et `next_chain_key` construites par `src/cle-chaine.mjs` (rubrique
  « Clé de chaîne » ci-dessous) ; manifeste d'instance lu dans
  `instance-registre.json` à côté du document (`instanceDepuisManifeste` :
  adresses des contrats et, complément du 2026-11-16, bloc de déploiement du
  `RecorderRegistry`, `deploiements.recorder_registry.block_number`, d'où
  le relais d'inscription du composant lit les `RecorderRegistered`, CT-4
  OP-8 ; absent quand le manifeste ne le donne pas).
  Une classe A refuse le démarrage du démon
  (`demarrage_refuse : ancrage : classe_cle_chaine`, code 2), une clé
  illisible ou d'une autre adresse aussi (`… : cle_chaine`) ; tout autre
  défaut laisse le démon démarrer, `anchoring_not_started` nomme la raison
  (`document_illisible`, `configuration_invalide` et ses règles d'AN-1,
  `secret_non_resolu` et son pointeur, `instance_registre_absente`,
  `rpc_url_absente`, `demarrage_impossible`) et chaque remise donne
  `anchor_pending`. Profil du composant : `production` si
  `recorder.environment` l'est, `developpement` sinon.
- **Contexte** : `org_id`, `journal_id`, époque du bail, `storage.root`,
  `clePublique` (signataire pour la clé courante, index des clés des
  segments pour les autres), `lireSerie` (série relue, lecture seule),
  `lireHashesPeriode` (hashes des événements de la période depuis les
  segments, triés par `seq` ; `BranchementAncrage.segmentsLus`, `Map` de
  chemin → taille, `mtimeMs` et bornes `ts` des événements du segment : un
  segment inchangé dont les bornes sont hors de la période n'est pas relu ;
  `segmentsRelus` compte les relectures), `listerPeriodes` (manifestes et signatures), `listerPoints`,
  `cleChaine` (accesseur relu à chaque envoi), `cleChainePour(keyId)`,
  `clesChaine()` (étape 7), `instance`, `signaturesCloture` (demande signée
  `<journal>/registre/demande-cloture-<period_hash>.json`, forme
  `demande_signature` de CT-4 vérifiée par `verifierDemande`, sinon `null`
  → `period_close_delegated`). Envois et captures du registre sous
  `<journal>/registre/`.
- **Horloge** : celle du cœur étendue de `programmer` (`setTimeout`, ou la
  minuterie de l'horloge injectée par `principal(argv, { horloge })`) ;
  **aléa** : `crypto.randomBytes` ; **journal** : `JournalExploitation` du
  cœur, composant `ancrage` ; **métriques** : `/metrics` de la supervision
  concatène `ancrage.metriques()`.
- **Cycle dans le cœur** : `lier` après `ecrivain.demarrer` (jamais
  bloquant : une exception est consignée `anchoring_not_started`
  `exception`) ; `recharger` après la politique dans `Coeur.recharger` ;
  `arreter` après `ecrivain.fermer()` (`anchoring_stopped` avant `shutdown`) ;
  `anchoring.ancrage` `null` : `preparerAncrage` rend `null` et rien ne
  change.
- **Export** (`dossier.mjs`) : `assemblerBase` (sept parties de CT-1,
  hashes, indice de feuille, série, manifeste, raisons) puis
  `exportateur.exporterDossier(base, { destination, generated_at })` du
  branchement quand le composant est démarré (treize parties, ancres du
  point couvrant, `entetes-bitcoin.json` à côté, `dossier_exported`) ; sans
  ancrage, l'export de CT-1 §11 du cœur. Le branchement garde, pour
  `reexportsDus`, le résumé du dernier dossier de chaque événement
  (`BranchementAncrage.produits`, `Map` de clé `<hash>:<seq>`, le plus
  récent par `generated_at` ; `dossiersProduits` en rend les valeurs) : la
  mémoire gardée croît avec le nombre d'événements exportés, non avec le
  nombre d'exports, et aucun résumé ne retient le texte
  d'`acquisitions.ndjson` (épreuves de l'étape 5).
- **Copie WORM** (`worm/copies.mjs`, `fichiersACopier`) : `ancres/` et la
  file sous `queue.path` par la règle des fichiers fermés (lecture 93) ;
  `registre/` de même.
- **`noortrace-ctl ancrage etat | metriques | retirer-qualification <id> | retablir-qualification <id>`**
  (`ctl-demon.mjs`) : fichier de demande `{ demande: "ancrage", commande, id }`
  et SIGURG, réponse au journal (`anchoring_state`, `anchoring_metrics`,
  `provider_qualification_withdrawn`, `provider_qualification_restored`
  (complément du 2026-11-16), refus `anchoring_ctl_refused`) ;
  `metriques` lit aussi `/metrics`.
- **Lignes du journal d'exploitation ajoutées** : `anchoring_attached`,
  `anchoring_not_started`, `anchoring_state`, `anchoring_metrics`,
  `anchoring_ctl_refused`, `period_close_request_refused`,
  `dossier_exported` (et celles du composant, CT-5 EX-8.15, composant
  `ancrage`).
- **Essais** : `test/enregistreur-ancrage-parcours.test.js` (TE-12 hors
  réseau public sur un démon réel ; variante sur le réseau de développement,
  en attente quand il n'est pas debout), `test/enregistreur-ancrage-exigences.test.js`
  (`anchoring.ancrage` nul, EX-4.8, TA-41, EX-11.19, EX-4.12, TA-62, AN-43,
  TM-16, export et réexport, TI-17) ; fixtures
  `test/fixtures/enregistreur-ancrage/` (`demon.mjs` : démon réel enfant à
  horloge réglable ; `outils.mjs`).
- **Restes** : clé de chaîne de classe A (lecture 236) ; clé
  `anchoring.registry.instance` à inscrire dans CT-2 (lecture 199).

### Clé de chaîne et rotation au registre (étape 7 ; `src/cle-chaine.mjs`)

```js
import { chargerCleChaine, ErreurCleChaine, SignataireChaineKms, SignataireChaineEnveloppe,
         CLASSES_CLE_CHAINE_SERVIES /* ["B", "C", "D"] */, MOTIF_SERVICE_KMS, regionServiceKms } from "./cle-chaine.mjs";

const cle = await chargerCleChaine(ck /* { class, address, secret, service_url } */, {
  secret,            // Uint8Array résolu au pas 4 (enveloppe en C, ARN en B, clé en D)
  org_id, journal_id, env, delaiMs, ca, membre,       // membre : "chain_key" | "next_chain_key" (messages)
});                  // lève ErreurCleChaine { raison: "classe_cle_chaine" | "cle_chaine" }
cle.classe           // "B" | "C" | "D"
cle.adresse()        // adresse dérivée, égale à ck.address
await cle.signerCondense(hash32)   // { r, s, v } : s bas, v ∈ {27, 28}
cle.localisation()   // { service: "aws-kms", key_arn, region } | { service: "fichier" } (aucun secret)
cle.effacer()        // classes C et D : clé effacée de la mémoire (arrêt du démon)
```

- **B** : `SignataireChaineKms` ; `GetPublicKey` exige `ECC_SECG_P256K1`,
  `SIGN_VERIFY`, `ECDSA_SHA_256` ; `Sign` `MessageType: DIGEST` ; DER →
  `signatureDepuisDer` du composant.
- **C** : `SignataireChaineEnveloppe.dechiffrer` ; `Decrypt`
  (`SYMMETRIC_DEFAULT`, contexte `{ org_id, journal_id, key_id: adresse }`),
  32 octets exigés, texte clair effacé dès la clé construite.
- **D** : `SignataireChaineFichier` du composant (effaçable).
- **Contrôle commun** : adresse dérivée = `address`, condensé d'essai
  aléatoire signé et recouvert ; sinon `cle_chaine`.
- **Rotation** (`Coeur.rotationUrgence`) : avec `anchoring.registry.enabled`
  et le composant branché sur le registre (`ancrage.registreBranche`),
  `next_chain_key` seule → `ancrage.rotationCleChaine()` (JS-5) ;
  `signer.rotation.next_key_id` et `next_chain_key` → pas 1
  (`inscrireCleSuivante`), événement de rotation, pas 3 (`apresRotation`).
  Demandes lues sous `<journal>/registre/demande-<operation>-<adresse>.json`,
  relayées par `Envoyeur.inscrire` et `Envoyeur.revoquer` du composant
  (rubrique D d'`INTERFACES.md` du composant), expéditeur `next_chain_key`.
  Refus (`key_rotation_emergency_refused`, `raison`) :
  `registre_non_branche`, `cle_chaine_suivante_absente`,
  `inscription_demande_absente`, `inscription_demande_invalide`,
  `revocation_demande_absente`, `revocation_demande_invalide`,
  `inscription_refusee` (avec `code`), `revocation_refusee`.
- **Lignes ajoutées** (composant `ancrage`) : `chain_key_loaded`,
  `chain_key_switched` (`old_chain_key`, `new_chain_key`, `reason` :
  `rotation_cle_chaine`, `rotation_urgence`, `demarrage`),
  `chain_key_registration_relayed`, `chain_key_revocation_relayed`
  (`operation`, `chain_key`, `issue` : `incluse` | `deja_faite` |
  `refusee`, `sender`, `block_number`, `transaction_hash`, `code`),
  `chain_key_revocation_pending`, `chain_key_registry_unreadable` ;
  `key_rotation_emergency` porte `registry: { inscription, revocation }`
  et, pour JS-5, `chain_key_only`, `old_chain_key`, `new_chain_key` (sans
  `seq`). `ancrage.etat()` ajoute `chain_key`, `chain_key_class`,
  `next_chain_key`, et, complément du 2026-12-29 (noorchain 2.1 ; CT-2
  EX-11.13, CT-4 EX-8.15), `chain_key_pq_binding` et
  `next_chain_key_pq_binding` : pour une clé de chaîne qui a une clé
  ML-DSA-65 (`pq_key` ou `pq_seed`), les données d'appel de `bind(who,
  pqPub, secpSig, pqSig)` au registre natif, signées par les deux clés là où
  elles sont gardées, calculées au branchement de l'ancrage ; `null` sans
  clé ML-DSA-65, sans instance du registre, ou quand la signature a échoué
  (ligne `registry_pq_binding_unavailable`, niveau `warning`, sans arrêt).
  L'exploitant du registre les relaie avant d'approvisionner la clé : un
  nœud qui exige l'enveloppe refuse un versement vers un compte sans clé
  inscrite.
- **Essais** : `test/enregistreur-cle-chaine-etape7.test.js`,
  `test/enregistreur-cle-chaine-etape7-reseau.test.js` ; fixtures
  `test/fixtures/enregistreur-cle-chaine/outils.mjs` (clés d'essai dérivées
  de la mnémonique publique, demandes signées au seuil) ; le nœud factice
  `test/fixtures/ancrage-registre/noeud-factice.mjs` exécute désormais
  `registerRecorder` et `revokeRecorder`.

## h) Corrections de la relecture adversariale du cœur (stockage, bail, WORM, haute disponibilité)

Changements du cœur (tests : `test/enregistreur-coeur-reprise.test.js`,
`-config`, `-approbations`, `-journal`, `test/enregistreur-worm-restauration.test.js` ;
lectures 144 à 156 du LISEZMOI) :

```js
coeur.accepterHorloge()          // noortrace-ctl clock --accept (SIGUSR2) → { accepte } | { accepte: false, raison: "hors_mode_horloge" | "recul" }
coeur.controles                  // SupervisionIntegrite (src/controles.mjs) : armer(), arreter(), tic(), horaire(t), quotidien(t)
await verifierRepertoireJournal(rep, { org_id, journal_id, clePublique, dernierOuvert, signatureAbsenteAdmise })
  // → { incidents, evenements, lastSeq, lastHash, cles } (src/verification.mjs)
await principalCtlDemon(["reload" | "clock", "--accept", "--configuration", f])  // bin/noortrace-ctl, codes 0, 1, 2, 4
// Journal neuf (CT-2 EX-11.16, CT-8 §11.4 chemin C ; src/ctl-journal.mjs, complément du 2026-11-16) :
await principalCtlJournal(["successeur", "--configuration", f, "--demande", d], { stdout, stderr, racineProc })  // codes 0, 1, 2
await principalCtlJournal(["verifier-successeur", "--journal", rep, "--journal-exploitation", ops, "--demande", d], io)
await finDuJournal(rep)          // → { org_id, journal_id, last_seq, last_hash, tronque } ; RefusSuccession sinon
await verifierSuccession({ journal, journalExploitation, demande, note })  // → { valide, checks, fin, lien }
cheminNoteExploitant(demande)    // <demande sans .json>.note-exploitant.json
```

- Écrivain : au démarrage, fichiers `.tmp-*` supprimés, manifeste sans
  signature signé sur ses octets s'il est celui que donne la chaîne (puis
  remise à l'ancrage et copies WORM refaites) ; erreur de `write` ou de
  `fdatasync` : segment tronqué à la longueur du dernier `fdatasync` rendu,
  opérations non couvertes refusées, segment suivant ouvert après la
  troncature ; intention et contexte en une seule écriture, retirées si leur
  `fdatasync` échoue ; au tic, rien n'est clos ni pointé en mode « horloge »
  ou quand le contrôle de saut d'EX-7.13 échoue
  (`ControleurHorloge.controlerAvance(lu)`).
- `relireJournal` rend `manifestesSansSignature` ; `relireSegment` tient une
  ligne de clé inconnue pour une corruption (`cle_inconnue`).
- `Coeur.demarrer` : vérification complète avant d'écrire d'un journal
  reconstruit (segments, aucun `intentions/`) ; arrêt du démarrage après
  `intention_corrompue` ou `intention_irreconstructible` (rien de plus
  n'est écrit) ; reprise de l'attente idempotente (une ligne dont
  l'événement est déjà dans la chaîne n'est pas scellée de nouveau,
  `pending_already_sealed`).
- `creerRepertoire` synchronise le parent de chaque répertoire créé ;
  `nettoyerTemporaires(rep)` ; `PREFIXE_TEMPORAIRE`.
- Règles du pas 3 (`reglesHorsSchema`) : serveurs stdio en production
  (EX-3.5) ; canal du service d'approbation (EX-18.8, CT-3 EX-12.2 : erreur
  dans tous les environnements, lecture 150) ; `controleWorm` compare
  l'emplacement des références de secrets, sans `encoding`.
- `src/cli.mjs` : `peer_user` remis au client du service ; SIGUSR2 →
  `coeur.accepterHorloge()`.

## i) Corrections de la relecture adversariale des frontaux (MCP, modèle et SDK)

Changement du cœur (le plus petit qui permet EX-9.7 ; test :
`test/enregistreur-mcp-exigences.test.js`, cas EX-9.7 ; lecture 158) :

```js
const desabonner = journal.abonner((ligne) => {}); // JournalExploitation : appelé de façon synchrone pour chaque ligne consignée, erreurs ignorées
```

Contrats complétés des frontaux (tests : `test/enregistreur-mcp-exigences.test.js`,
`-modele-exigences`, `-modele-miroir`, `-sdk-exigences`, blocs « relecture adversariale des frontaux » ;
lectures 157 à 164 et 173) :

```js
// Frontal MCP (rubrique a)
await frontal.recevoir(s, octets, { cadre, canal, compte: true }); // compte : octets déjà comptés par le transport
canal.statutHttp                    // posé par le frontal pour ses propres erreurs : 404 (méthode inconnue), 400 (meta_requis)
frontal.compterRecus(hote, n)       // octets reçus, comptés par le transport dès leur lecture (4.4 pas 1, EX-4.47)
frontal.compterCapture(hote, ms)    // temps d'analyse d'un transport
frontal.refusAvantAnalyse(hote)     // → texte -31013 (id null) si quota d'octets ou de temps atteint, sinon null
cleIdJson(texte, noeud)             // clé d'un id JSON-RPC par valeur (annulation)

// Prises locales (src/mcp/hote-stdio.mjs), employées aussi par sdk/prise.mjs et modele/miroir.mjs
await ecouterPriseUnix(serveur, chemin, 0o660)   // mode posé dès la création (EX-18.1) ; chemin de plus de 103 octets : erreur code chemin_prise_trop_long, avant toute liaison
preparerRepertoirePrise(socket)                   // crée (1770) ou refuse un répertoire où un pair renommerait la preuve d'un autre
controlerRepertoirePrise(dir)                     // → raison | null
verifierPreuveFichier(socket, defi, instantDefi)  // → { utilisateur } | { refus, detail? }
PREFIXE_JOURNAL                                   // '{"noortrace_journal":' : ligne du démon vers la sortie d'erreur du connecteur

// Streamable HTTP (src/mcp/hote-http.mjs)
chargeurJwksHttps(uri, { requete, delaiMs, tailleMax })  // une lecture en vol, 10 s et 1 Mio par défaut
decoderEnteteParametre(valeur)                           // sentinelle =?base64?…?= décodée, ou null

// SDK (rubrique c)
await frontal.recevoir(cx, octets, { compte: true }); frontal.compterRecus(hote, n)
```

`subscriptions/listen` d'un hôte moderne (lecture 173) : filtre sous
`params.notifications`, premier message `notifications/subscriptions/acknowledged`
(`{ notifications: { toolsListChanged }, _meta: { "io.modelcontextprotocol/subscriptionId": <id> } }`),
puis `notifications/tools/list_changed` marquées du même id ; en HTTP, le
transport passe la requête au frontal avec son `canal` (flux SSE).

Client `noortrace-sdk` (`paquets/sdk-js/src/index.mjs`) : `_connexionVive()`
fait une seule tentative ; `_ouvrirSession` compte les reprises, au plus
`1 + reprises` connexions en tout (EX-6.13).

Protocole de la prise des connecteurs : après `{"noortrace_identite":"acceptee"}`,
le démon peut envoyer des lignes `{"noortrace_journal":<ligne>}` que le
connecteur écrit sur sa sortie d'erreur (EX-9.7). Les échecs de jeton du
Streamable HTTP, de la prise TCP des connecteurs et de la passerelle sont
limités par `LimiteurEchecs` (`reason: "jeton_limite"`, EX-18.3).

## j) Signataires des classes A, B et C (§11)

Partie « signataires » (`src/signataires/`). Chaque backend étend `Signataire`
(`clePublique`, `signer`, `sante`, `clesConnues`, `effacer`, EX-11.18) et
ajoute `localisation(keyId)` (identifiant non secret chez le backend,
consigné) ; l'enveloppe commune `SignataireVerifie` (borne, délai, seconde
tentative, vérification d'EX-11.6) est inchangée.

```js
import { signataireDepuisConfiguration, SignatairePkcs11, SignataireTransit, SignataireAwsKms,
         SignataireCloudKms, SignataireEnveloppe, desceller, ErreurSignataire } from "@noortrace/enregistreur";

const backend = await signataireDepuisConfiguration(config, secrets, { env, ca });   // classes A à D selon signer.backend.type
// A : pkcs11 (auxiliaire python3 -I -S src/signataires/pkcs11-auxiliaire.py, PIN par stdin)
// B : vault-transit, openbao-transit (X-Vault-Token), aws-kms (SigV4, AWS_*), gcp-kms (compte de service)
// C : envelope + wrap aws-kms | gcp-kms | azure-keyvault | tpm2 (graine de 32 octets en mémoire, effacée à l'arrêt)
```

Changements du cœur (les plus petits qui branchent la partie ; tests :
`test/enregistreur-signataires-exigences.test.js`, `-parcours`) :

- `Coeur.demarrer` construit le backend par `signataireDepuisConfiguration`
  (option `env` : environnement du démon, que `cli.mjs` passe) ; une erreur
  du backend au pas 5 est une `ErreurEnregistreur("cle")`
  (`demarrage_refuse : cle : …`, code 2) ;
- après la clé publique, comparaison avec la clé qu'annonce la chaîne pour
  la clé courante (`signer_key_mismatch`, refus), signature de test, puis
  ligne `signer_ready` { `class`, `backend`, `key_id`, `backend_key`,
  `pkcs11` } (EX-11.8, lecture 183) ;
- `tic()` : `health()` toutes les `signer.health_interval_ms` (échec →
  `signer_unavailable` et mode dégradé « clé », EX-11.18, 14.2) ; rotation
  planifiée (`planned_every_days` écoulés depuis l'entrée en vigueur de la
  clé courante, clé `next_key_id` détenue : `tournerCle`, sinon
  `key_rotation_unavailable` une fois ; EX-11.15, lecture 184).

Compléments (reprise de la partie) :

```js
import { lireSecretsVault, IdentiteAws, JetonMetadonneesGoogle, rapprocher, principalRapprochement } from "@noortrace/enregistreur";

const lus = await lireSecretsVault(config, { env, ca });          // références { vault } (15.2), avant le pas 4
const s = resoudreSecrets(config, { env, vault: lus.valeurs });   // resoudreSecret lit contexte.vault pour { vault }
await coeur.rotationUrgence();   // → { accepte, raison?, evenement? } ; noortrace-ctl cle rotation-urgence (SIGURG + demande écrite)
```

- `cli.mjs` lit les références `{ vault }` avant `resoudreSecrets` ;
  `coeur.recharger` aussi ; `lancer()` traite SIGURG (demande
  `<ops_log.path>.rotation-urgence` exigée, lecture 194) ;
- `SignataireVerifie` consigne `signer_test_signature` et ajoute `key_id`,
  `tentatives` à `signer_unavailable` (rapprochement, lecture 195) ;
- `ClientKms` prend son identité d'`IdentiteAws` (variables, ou IMDSv2) ;
  `ClientCloudKms` de `JetonGoogle` (fichier de compte de service) ou de
  `JetonMetadonneesGoogle` (lecture 193).

## k) CT-2 révision 0.7 : pièces d'événements en attente perdues (EX-14.18, EX-8.9, EX-14.10)

```js
import { pieceAttentePiecesPerdues, TEXTE_ATTENTE, partielPiecesPerdues } from "@noortrace/enregistreur";

// Pièce « résultat » (« réponse » d'un échange de modèle) de remplacement, JCS intégral,
// redacted: false, sans media_type :
// {"missing_pieces":[{"length","sha256"}…],"noortrace_attente":TEXTE_ATTENTE,"pending_id","result":<référence d'origine>}
const piece = pieceAttentePiecesPerdues({ pending_id, manquantes /* références manquantes */, resultat /* execution.result d'origine */ });
// Événement partiel scellé : is_error vrai, result remplacé, autres références gardées,
// policy.redaction recalculé (EX-10.16).
const partiel = partielPiecesPerdues(partielDeLaLigne, piece, coeur.nomRedaction);
await ecrivain.sceller(partiel, { captureA, piecesPerdues: new Set(manquantes.map((r) => r.sha256)) });
```

- `pieceAttentePerdue(pendingId)` (pièce à deux membres des versions 0.1 à
  0.6) est **retirée** : aucune autre forme n'est produite.
- `ecrivain.sceller` prend l'option `piecesPerdues` (`Set` de `sha256`) :
  les seules références dispensées de la vérification d'EX-8.9. Le cœur ne
  la passe qu'au rejeu du fichier d'attente (`_reprendreAttente`, démarrage
  et bascule) ; tout autre scellement d'un événement dont une pièce manque
  reste refusé (`ErreurConstruction`, « pièce non stockée avant le
  scellement (EX-8.9) »), y compris la reprise d'une intention (EX-12.14).
- Journal d'exploitation : `pending_pieces_lost` (`noyau`, `error`, `seq`
  nul ; `data` : `events`, `seqs`, `pieces`), une ligne par rejeu ; aucun
  `sha256` dans la ligne.
- `coeur.viderAttente()` (sortie d'un mode dégradé sans redémarrage,
  EX-14.10) écrit les pièces de chaque événement avant de le sceller ; un
  échec d'écriture laisse l'événement et les suivants dans `coeur.attente`,
  dans l'ordre de `captured_at`.
- Essais : `test/enregistreur-coeur-pieces-perdues.test.js`.

## l) CT-2 révision 0.8 : export du dossier et demandes du démon (§15.7, EX-15.9 à EX-15.14)

État : **fait (étape 6)** : commande, demandes du démon, export, lignes du
journal d'exploitation, restes supprimés à l'acquisition du bail,
`dossier_reexport_due` ; la validation d'`exports_dir` (copie embarquée du
schéma, pas 3 d'EX-15.4) l'était déjà. Lectures 217 à 229 du `LISEZMOI.md`.
Règles : CT-2 §15.7 et
la table de §22 (lignes `ctl-demon.mjs`, `cli.mjs`, `journal-exploitation.mjs`,
`configuration.mjs`, `coeur.mjs`) ; CT-1 §11 ; CT-5 §10 (EX-10.5) ; CT-7
EX-3.16.

### Commande

```text
noortrace-ctl dossier exporter (--seq <n> | --dernier | --ticket <ticket_id>) --vers <répertoire>
                               [--configuration <fichier>] [--delai-ms <n>]
```

- `bin/noortrace-ctl` route `dossier` et `ancrage` (aujourd'hui envoyé à
  l'outil WORM) vers `principalCtlDemon`, comme `reload`, `clock` et `cle`.
- Domaines d'EX-15.9 (options en arguments distincts, jamais
  `--option=valeur` ; `--seq` de 1 à 2^53 − 1 sans zéro de tête ; `--ticket`
  au motif `^apr-[0-9a-z]+(-[0-9a-z]+)*$`, 5 à 128 caractères ; `--vers`
  envoyé en chemin absolu normalisé, 4 096 octets au plus, composants de 1 à
  255 octets, aucun composant qui commence par le préfixe réservé
  `.noortrace-partiel-` (CT-2 0.9, EX-15.9 ; LISEZMOI lecture 230) ; `--delai-ms` de 0
  à 86 400 000, défaut 120 000, compté depuis le pas 3) ; tout écart :
  code 2, aucune demande, aucun signal.
- Transport d'EX-15.10 : démon cherché par `/proc/<pid>/cmdline` (`noortrace
  … --config <fichier>`, chemin réel, filtré par `--configuration`) ; taille
  de `supervision.ops_log.path` notée ; demande écrite par création exclusive
  (`O_CREAT | O_EXCL`, `0600`) dans `<supervision.ops_log.path>.rotation-urgence`,
  objet `{ "demande": "dossier", "selection", "seq", "ticket", "destination",
  "request_id", "pid", "at" }` et LF, `request_id` de 32 chiffres
  hexadécimaux tirés de 16 octets ; fichier occupé : attente dans le délai,
  puis code 4 ; `SIGURG` ; échec du signal : demande supprimée si elle porte
  encore son `request_id`, code 4 ; réponse = première ligne
  `dossier_exported` ou `dossier_export_refused` de ce `request_id` écrite
  après la taille notée (journal tourné compris).
- Sortie : une ligne `{ "pid", "configuration", "event", "data" }` ; refus :
  en plus, sur la sortie d'erreur, le message de la table d'EX-15.12 précédé
  de « noortrace-ctl dossier exporter : » ; codes 0 (`dossier_exported`), 1
  (`dossier_export_refused`), 2 (usage, configuration illisible, démon
  ambigu), 4 (aucun démon, fichier occupé, signal impossible, pas de réponse
  dans le délai).

### Demandes du démon (SIGURG)

Le démon lit puis supprime le fichier de demande et exécute l'action que
nomme `demande`, elle seule : `rotation-urgence` (EX-11.16), `ancrage`
(`commande` `etat`, `metriques`, `retirer-qualification` ou `retablir-qualification`, `id`),
`dossier` (export). Refus sans rien exécuter, dans cet ordre : objet JSON
illisible (`ctl_request_refused`, `demande_illisible`) ; `demande` inconnue
(`ctl_request_refused`, `demande_inconnue`, valeur tronquée à 64
caractères) ; demande `dossier` hors de son domaine (`dossier_export_refused`,
`demande_invalide`, `member` = premier membre fautif dans l'ordre du pas 3,
puis les autres par octets croissants) ; demande périmée, quelle que soit
`demande` (`at` plus de 600 s avant la lecture, ou avant le démarrage ; pour
`rotation-urgence` et `ancrage`, `at` absent ou hors forme la rend périmée) :
`dossier_export_refused` ou `ctl_request_refused`, `demande_perimee`.
`SIGURG` sans fichier : `key_rotation_emergency_ignored` (`sans_demande`).
Au démarrage, avant tout signal, un fichier resté en place est supprimé sans
être exécuté (`ctl_request_refused`, `demande_perimee`). Révision 0.9
(EX-15.15) : un fichier de demande que le démon ne peut pas supprimer n'est
pas exécuté (`ctl_request_not_removed`, `error`, `noyau`, `data` : `path`,
`code`) ; une erreur imprévue d'un export donne la ligne de réponse
`dossier_export_refused`, `ecriture_impossible`, détail `erreur_interne`
suivi du nom de l'erreur (jamais son message), répertoire temporaire
supprimé ; d'une demande `rotation-urgence` ou `ancrage`, hors des refus que
son action prévoit, ou avant que l'action soit connue, `ctl_request_failed`
(`error`, `noyau`, `seq` nul, `request_id` celui de la demande quand il est
lisible, `null` sinon, `data` : `demande`, `detail`) ; `noortrace-ctl cle
rotation-urgence` et `ancrage` écrivent un `request_id` (32 chiffres
hexadécimaux) dans leur demande, et ces commandes comme `dossier exporter`
rendent le code 1 dès qu'elles lisent `ctl_request_failed` de leur
`request_id` (CT-2 0.9). Ce changement
précède la livraison de la commande : sans lui, une demande `dossier`
ferait tourner la clé (`cli.mjs` l'interprète aujourd'hui comme
`rotation-urgence`).

### Export (démon)

- Événement (EX-15.11) : `seq` ; `dernier` (plus grand `seq` d'une période
  close) ; `ticket` (premier `executee` dont `execution.tool` n'est pas
  `noortrace.approbation.decision` et dont `approval.ticket` est le ticket et
  `approval.decision` `approuve`, jamais une continuation MRTR) ; refus
  `evenement_inconnu`, `aucune_periode_close`, `ticket_inconnu`,
  `ticket_non_decide`, `ticket_sans_appel_execute` (avec la `decision`
  scellée) ; période non close : `periode_non_close` ; par ticket,
  `approbations.json` écrit avec l'`approver_set` de la décision (EX-12.23),
  sinon `approbations_introuvables`.
- Destination (EX-15.12) : répertoire des exports `exports_dir`, défaut
  `/var/lib/noortrace-exports`, lu au démarrage ; refus dans l'ordre de la
  table : `bail_non_detenu`, `exports_indisponible` (en production :
  propriétaire, `mode & 0007`, `mode & 0020`, bit setgid ; détail `droits`),
  `destination_hors_exports` (lexical, puis chemin réel du parent),
  `parent_absent`, `destination_existante`, `destination_non_vide`, raisons
  de l'événement, `periode_non_close`, `approbations_introuvables`,
  `lecture_impossible`, `ecriture_impossible` ; `demande_invalide` et
  `demande_perimee` avant tous.
- Écriture (EX-15.13) : `dossier.json`, les parties présentes et, avec le
  composant d'ancrage, `entetes-bitcoin.json`, rien d'autre ; répertoire
  temporaire `.noortrace-partiel-<request_id>` en `0700` dans le parent,
  groupe vérifié en production (détail `groupe`), `fsync` de chaque fichier,
  passage en `0750`, chemin réel du parent revérifié, `rename(2)`, `fsync`
  du parent, puis `dossier_exported` ; `fsync` du parent en échec après le
  renommage (révision 0.9) : `ecriture_impossible`, détail
  `synchronisation_parent <code> <parent>`, dossier laissé en place, aucune
  ligne `dossier_exported`, message « le dossier est en place sous
  <destination>, mais sa durabilité n'est pas assurée : l'exporter de
  nouveau vers une autre destination » ; fichiers en `0640` ; aucune
  réécriture d'un dossier écrit ; restes `.noortrace-partiel-<32 hex>`
  supprimés à l'acquisition du bail (`dossier_export_partial_removed`) ;
  `dossier_reexport_due` à chaque ancre qui rend à réexporter un dossier
  exporté depuis le démarrage (`reexportsDus`) ; export hors des fils
  d'entrée-sortie des frontaux, admis en mode dégradé.
- Journal d'exploitation (EX-15.14) : `dossier_exported` (`component`
  `ancrage` ou `noyau`, `seq`, `request_id`, `data` : `selection`, `ticket`,
  `seq`, `hash`, `period_start`, `destination`, `generated_at`,
  `dossier_sha256`, `parts_present`, `files`, `bitcoin_headers`,
  `checkpoint_rank`, `checkpoint_tree_size`, `defects`) ;
  `dossier_export_refused` (`data` : `raison`, `selection`, `seq`, `ticket`,
  `destination`, `exports_dir`, `period_start`, `decision`, `member`, `at`,
  `detail`) ; `ctl_request_refused` (`raison`, `demande`, `at`) ; ces trois
  lignes écrites quel que soit `supervision.ops_log.level`.

### Signatures internes

Module nouveau `src/demandes-demon.mjs` (lecture et refus des demandes) et
`src/export-dossier.mjs` (export), appelés par le traitement de `SIGURG` de
`cli.mjs` :

```js
import { lireDemande, DEMANDES_CONNUES } from "./demandes-demon.mjs";
// lireDemande(octets, { maintenant, demarrage, exports_dir }) → { action: "rotation-urgence" | "ancrage" | "dossier", demande }
//   | { refus: { event, component, seq, request_id, data } }   (EX-15.10, pas 5, refus 1 à 4)
//   `octets` null : fichier illisible ; `demarrage` : `coeur.instantDemarrage` ; `exports_dir` repris dans
//   `data` de `dossier_export_refused` ; `request_id` : celui de la demande, ou null hors domaine
import { exporterDemande } from "./export-dossier.mjs";
// exporterDemande(coeur, demande) → { event: "dossier_exported" | "dossier_export_refused", component, seq, request_id, data }
//   (EX-15.11 à EX-15.14) ; la ligne est écrite par l'appelant, quel que soit le niveau du journal
import { supprimerRestesExports } from "./export-dossier.mjs";
// supprimerRestesExports(coeur) → chemins supprimés ; appelé par le cœur juste après `lease_acquired`
import { installerDemandes, traiterDemande } from "./cli.mjs";
// installerDemandes(coeur) : fichier resté au démarrage, puis SIGURG (appelé par `superviserProcessus`)
```

`BranchementAncrage.exporterDossier(base, { destination, generated_at,
destinationFinale })` écrit dans `destination` (le répertoire temporaire,
désigné par son descripteur) et garde un résumé qui nomme
`destinationFinale` ; `BranchementAncrage.etatReexports()` rend `{ dus,
etats }` et `signalerReexports()` écrit les lignes `dossier_reexport_due`
(planifié après chaque ligne du composant). Option du cœur pour les essais
seulement, jamais posée par le démon : `o.pointArretExport({ etape,
request_id, temporaire })`, attendue avant la seconde vérification du parent
(EX-15.13 point 2) ; `o.essaiSynchronisationParent({ request_id,
destination })`, appelée avant la synchronisation du parent après le
renommage, dont une exception est tenue pour un échec de `fsync`.

`Coeur.exporterDossier(seq, destination)` garde sa signature : c'est la voie
des essais et des parcours (destination quelconque créée au besoin, sans les
refus d'EX-15.12), qui consigne `dossier_exported` sans `request_id`, de
`selection` `seq`. `exporterDemande` choisit l'événement, applique les refus dans
leur ordre et l'écriture atomique, et délègue l'assemblage au branchement
d'ancrage quand le composant est démarré (`BranchementAncrage.exporterDossier`
de `src/ancrage-demon.mjs`, qui écrit alors dans le répertoire temporaire
fourni, n'écrit plus lui-même de ligne `dossier_exported`, et garde pour
`reexportsDus` un résumé qui nomme la destination, jamais le répertoire
temporaire). `paquets/ancrage/src/exportateur.mjs` ne change que si
l'écriture dans le répertoire temporaire l'exige.

### Essais

`test/enregistreur-demandes-demon.test.js`,
`test/enregistreur-export-dossier.test.js` et
`test/enregistreur-export-ancrage.test.js` (faits) : TE-18, TA-99 (mutant qui ne vérifie
plus le chemin réel du parent : le dossier est écrit hors du volume), chaque
refus et son message, demandes inconnue, illisible, hors domaine et périmée
sans effet, demandes `rotation-urgence` et `ancrage` exécutées ; le dossier
exporté d'un appel approuvé passe `noortrace-verifier` et la référence
JavaScript (boîte noire) avec `--exiger 7`.

## m) Étape 7 : `noortrace-ctl sonde`, `etat`, `close-period --now` ; bail sans interpréteur

État : **fait (étape 7)**. Exigences de construction de CT-8 (§4.4,
EX-10.14, IR-8 ; PD-2), fixées par CT-2 0.10 (§15.8, EX-15.16 à EX-15.18) ;
lectures 232 à 235 du `LISEZMOI.md`.

### Commandes

```text
noortrace-ctl sonde --url <url>
noortrace-ctl etat [--configuration <fichier>] [--delai-ms <n>]
noortrace-ctl close-period --now [--configuration <fichier>] [--delai-ms <n>]
```

- `bin/noortrace-ctl` charge chaque module à la demande : `sonde` →
  `src/ctl-sante.mjs` seul (`principalSonde`) ; `etat`, `close-period` →
  `principalCtlDemon` (`src/ctl-demon.mjs`, qui délègue `etat` à
  `principalEtat` de `src/ctl-sante.mjs`) ; le reste → l'outil WORM.
- `sonde` : codes 0 (réponse 200) et 1 (tout le reste), jamais 2 ; URL
  `http:` de boucle locale littérale ; 2 500 ms (`DELAI_SONDE_MS`).
- `etat` : une ligne `{ pid, configuration, health_listen, status, reasons,
  since, healthz, readyz, lease_epoch }` par démon ; codes 0, 1, 2, 4
  (`DELAI_ETAT_DEFAUT_MS` = 5 000).
- `close-period --now` : sortie `{ pid, configuration, event, data }` comme
  `dossier exporter` ; codes 0, 1, 2, 4 (`DELAI_CLOTURE_DEFAUT_MS` =
  30 000) ; refus de la commande en production sans demande ni signal.

### Demande du démon

`DEMANDES_CONNUES` ajoute `cloture-anticipee` (`{ demande, request_id, pid,
at }` ; périmée comme `rotation-urgence`). `traiterDemande` appelle
`coeur.clotureAnticipee({ request_id })` ; une erreur imprévue donne
`ctl_request_failed`.

### Cœur et écrivain

- `Coeur#clotureAnticipee({ request_id })` →
  `{ accepte, raison?, periode? }` ; lignes `period_closed_early` et
  `period_close_refused` (dans `LIGNES_SANS_FILTRE`).
- `Coeur#journalClos` (lecture) : vrai après la clôture anticipée, et après
  un redémarrage sur un journal ainsi clos ; `_bloquerSiIntervention` lève
  `ErreurEnregistreur("journal_clos")` (`-31010`).
- `Ecrivain#cloreMaintenant()` (file de l'écrivain) ; `Ecrivain#clos` ;
  `_ecrireEvenement` et `_ecrireIntention` lèvent `journal_clos`.
- `relireJournal` rend `journalClos` (dernier manifeste à `generated_at` <
  `period_end`).
- Frontaux : `_etatPanne` (MCP, SDK) rend `{ bloque: "journal_clos" }`, qui
  bloque aussi en mode observation ; `blocage()` du frontal modèle rend
  `journal_clos` ; `panneIngestion` (OTLP) aussi.

### Bail

`SCRIPT_AUXILIAIRE` (exporté par `src/bail.mjs`) : programme que `flock(1)`
exécute, verrou pris. L'enfant `flock` du démon et sa ligne de commande
(`flock --exclusive --nonblock --close --conflict-exit-code 75 <chemin>
<node> -e <script>`) restent ce que les essais de TE-11 et TA-19 tuent.

### Essais

`test/enregistreur-ctl-etape7.test.js`.

## n) Étape 8 : image attendue et empreinte du code (CT-7 EX-3.14, proposition PA-4)

État : **fait dans le démon (étape 8)** ; CT-2 n'a pas encore adopté PA-4, et
ni les fichiers Compose de référence ni la note de version ne portent encore
ce que cette section attend d'eux (LISEZMOI, « À corriger dans CT-2 »).

### Commandes

```text
noortrace --config <fichier> [--image-attendue <fichier>]
noortrace empreinte
```

`noortrace empreinte` imprime une ligne JSON `{ "code_sha256": "0x<64
hex>", "entries": <nombre de lignes du manifeste hors binaire> }` et rend 0 ;
un argument en trop : usage, code 2 ; répertoire d'installation ou binaire
illisible : message sur stderr, code 1. `--image-attendue` : une fois au
plus, avec une valeur qui ne commence pas par `--` (sinon usage, code 2).
La ligne de commande du démon ne porte que `--config <fichier>` et
`--image-attendue <fichier>`, dans un ordre libre : tout autre argument rend
l'usage et le code 2 (avant l'étape 8, il était ignoré).

### Fichier de l'image attendue

JSON strict (clés uniques), 4096 octets au plus, exactement trois membres :

| Membre | Forme | Sens |
|---|---|---|
| `version` | `0` | version de la forme |
| `image` | `^[a-z0-9][a-z0-9._/:-]{0,255}@sha256:[0-9a-f]{64}$` | référence de l'image publiée, condensé compris ; consignée, jamais vérifiée par le démon |
| `code_sha256` | `^0x[0-9a-f]{64}$` | empreinte du code que cette image contient, comparée à celle que le démon calcule |

### Signatures (`src/empreinte-image.mjs`, exportées par l'index)

```js
racineInstallation(paquet = PAQUET_EN_COURS)   // → chemin réel du répertoire d'installation
empreinteCode({ racine?, executable? })        // → { code_sha256, racine, entrees, manifeste }
lireImageAttendue(chemin)                      // → { image, code_sha256 }
controlerImage({ fichier, racine?, executable? })
// → { image_expected, expected_code_sha256, code_sha256, image_match }
```

Les trois dernières lèvent `ErreurImageAttendue` (`regle` :
`fichier_illisible`, `forme_invalide`, `empreinte_impossible`), que le démon
traduit par `demarrage_refuse : image_attendue : <regle> : <message>`, code 2,
avant de résoudre un secret et sans rien écrire au journal d'exploitation.

Manifeste (texte UTF-8, une ligne JSON par entrée, LF final) : `["node",
<SHA-256 du binaire>]`, puis pour tout le répertoire d'installation, triées
par les octets UTF-8 du chemin relatif : `["f", <chemin>, <SHA-256>]`,
`["l", <chemin>, <cible du lien, non suivi>]`, `["x", <chemin>]`.
`code_sha256` est le SHA-256 de ce texte ; chaque SHA-256 s'écrit `0x` suivi
de 64 chiffres hexadécimaux minuscules. Ni répertoires, ni droits, ni dates.

### Journal d'exploitation

- `startup` (`data`) : trois membres ajoutés, toujours présents :
  `image_expected` (membre `image` du fichier), `code_sha256` (empreinte
  calculée), `image_match` (booléen) ; tous trois `null` sans
  `--image-attendue`.
- `image_mismatch` (niveau `error`, composant `noyau`), écrite juste après
  `startup` quand `image_match` n'est pas vrai : `image_expected`,
  `expected_code_sha256`, `code_sha256`. Le démon démarre et sert.

Aucune métrique n'est ajoutée ; l'extracteur des journaux de CT-8 §10.3
compte la ligne comme toute autre (`noortrace_journal_lignes_total`), et
aucune règle d'alerte de référence ne la lit encore.

### Limites

Le démon ne peut pas connaître le condensé de l'image : `image` est une
valeur déclarée. La comparaison ne couvre que le répertoire d'installation et
le binaire Node.js ; un fichier de l'image hors de ce répertoire n'est vu que
par la comparaison du condensé de l'image, faite par l'orchestrateur (CT-7
EX-3.14, CT-8 EX-3.15). Un code modifié pour mentir sur sa propre empreinte
n'est pas détecté (risque accepté RA-22 de CT-7). Sans l'option, rien n'est
calculé.

### Essais

`test/enregistreur-empreinte-image.test.js` ; arbres d'installation d'essai :
`test/fixtures/enregistreur-adversarial/image.mjs`.
