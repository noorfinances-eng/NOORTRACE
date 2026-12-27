# NOORTRACE — architecture cible

Version 0.14, 2 novembre 2026. Document de conception, pas d'implémentation.
La conception est figée en version 1.0 depuis le 2 novembre 2026 : toute
modification de `spec/` est consignée dans `spec/figeage/`.
Les spécifications normatives sont dans `spec/` : CT-1 pour les formats, CT-2
pour l'enregistreur, CT-3 pour les approbations, CT-4 pour le registre, CT-5
pour l'ancrage, CT-6 pour le vérificateur, CT-7 pour la sécurité et la
conformité, CT-8 pour le déploiement et l'exploitation, CT-9 pour le plan de
tests.

## Principe

Un journal n'a de valeur probatoire que si trois acteurs ne peuvent pas le réécrire :
l'agent, l'opérateur de l'agent, et le fournisseur du journal. NOORTRACE sépare donc
trois rôles.

| Rôle | Qui | Ce qu'il peut faire | Ce qu'il ne peut pas faire |
|---|---|---|---|
| Enregistreur | Composant déployé chez le client | Capturer, chaîner, signer les événements | Être lu ou modifié par l'agent, quand le client applique les cinq mesures de CT-2 §4.9 |
| Registre et approbations | NOORTRACE, sur NOORCHAIN | Enregistrer les lots d'empreintes et les décisions humaines | Modifier un événement déjà chaîné |
| Ancre de confiance | Prestataire qualifié et registre public | Horodater les empreintes des manifestes de période | Rien d'autre : il ne voit que des empreintes |

## Flux

1. **Capture.** L'enregistreur s'insère entre l'agent et ses outils, comme serveur
   MCP mandataire, et entre l'agent et son modèle, comme passerelle d'API. Un SDK
   dans le processus de l'agent ne sert que lorsque ni l'un ni l'autre n'est
   possible. Chaque appel d'outil et chaque échange avec le modèle produit un
   événement.
2. **Chaînage.** Chaque événement porte l'empreinte du précédent et une signature
   de l'enregistreur. Le journal est en ajout seul, sur un volume séparé de celui
   de l'agent, conformément aux recommandations du PFPDT sur la journalisation.
3. **Approbation.** Les actions marquées sensibles par la politique du client sont
   suspendues jusqu'à décision d'un approbateur humain. La décision, son auteur, son
   instant et son motif deviennent des événements du même journal. Les jeux
   d'approbateurs, repris des contrats de curateurs de NOORCHAIN, fournissent ce
   mécanisme : bornés, tracés, contestables.
4. **Ancrage.** Toutes les minutes, l'enregistreur signe un point de contrôle
   qui engage la tête de son journal ; chaque point qui engage un nouvel
   événement est ancré au registre, et toutes les cinq minutes au plus un point
   est contresigné par une autorité d'horodatage (CT-5). Toutes les heures,
   l'empreinte du manifeste de la période, qui engage la racine de Merkle de ses
   événements, est horodatée selon la RFC 3161 par le prestataire que le client
   raccorde, puis ancrée sur un registre public gratuit. L'horodatage n'est
   qualifié ZertES et eIDAS que si ce prestataire l'est : aucun prestataire
   qualifié n'est sous contrat avec NOORTRACE à ce jour. Seules ces empreintes
   quittent le client.
5. **Dossier de preuve.** À la demande, pour un incident, une revue ou une requête
   du régulateur, le client exporte les événements concernés, les preuves d'inclusion
   et les jetons d'horodatage.
6. **Vérification.** Un vérificateur en ligne de commande, publié en source ouverte,
   recalcule la chaîne, contrôle les preuves d'inclusion, valide les jetons
   d'horodatage et la preuve d'ancrage public contre les ancres de confiance que
   le réviseur fournit lui-même. Il fonctionne hors ligne et sans accès à
   NOORTRACE (CT-6).

Le détail de chaque étape est dans la section « Chaîne de traitement ».

## Modèle d'événement

Huit champs, alignés sur le schéma proposé par le papier Agent Flight Recorder
([arXiv 2609.01931](https://arxiv.org/pdf/2609.01931)) :

| Champ | Contenu |
|---|---|
| Intention | Ce que l'agent déclare vouloir faire et pourquoi |
| Évaluation de politique | Règle appliquée, résultat : autorisé, à approuver, refusé |
| Approbation humaine | Décision, approbateur, instant, motif, le cas échéant |
| Exécution | Outil appelé, paramètres, réponse, durée |
| Effets | Ressources lues, écrites, supprimées, envoyées |
| Provenance du contexte | Documents, données et mémoire utilisés |
| Provenance du code | Version du modèle, du prompt système, de la politique, de l'enregistreur |
| Provenance de la délégation | Qui a lancé l'agent, pour le compte de qui, avec quels droits |

Format d'export : spans OpenTelemetry GenAI pour l'interopérabilité, reçus SCITT
(RFC 9943) pour les preuves d'inclusion, compatibilité visée avec le projet IETF
« agent audit trail ». Aucun format propriétaire.

La forme normative des événements, du manifeste et du dossier, avec ses vecteurs de
test et deux implémentations indépendantes, est la spécification CT-1 :
`spec/CT-1-evenements-et-formats.md`.

## Chaîne de traitement

### Capture : où l'enregistreur se place

Un agent n'agit que de deux façons observables : il échange avec un modèle, et il
appelle des outils. La capture se fait aux deux frontières, hors du processus de
l'agent. L'étude « LLM Agents Can Easily Tamper With Their Own Traces »
([arXiv 2609.30266](https://arxiv.org/abs/2609.30266)) montre que, dans tous les
harnais testés sauf un, l'agent peut effacer ses propres traces : une capture dans le
processus de l'agent n'a pas de valeur probatoire. Chaque chemin est décrit octet
par octet dans `spec/CT-2-enregistreur.md`.

- **Frontière des outils : un serveur MCP mandataire.** Les agents d'entreprise
  appellent leurs outils par le protocole MCP, qui est du JSON-RPC 2.0. Chaque action
  est un message `tools/call` portant le nom de l'outil et ses arguments ; la réponse
  porte le contenu et un drapeau d'erreur. L'enregistreur est lui-même un serveur
  MCP : l'hôte de l'agent est configuré pour ne parler qu'à lui, et lui seul se
  connecte aux vrais serveurs du client, ERP, CRM, messagerie, fichiers, bases de
  données, dont il agrège les outils et relaie les appels. Transports stdio et HTTP.
  Le pare-feu du client n'autorise que le mandataire à joindre les serveurs d'outils,
  donc l'agent ne peut pas le contourner. La définition de chaque outil, telle que
  l'hôte l'a reçue, est empreintée et citée dans le contexte de l'appel (CT-2,
  EX-4.45) : un serveur qui change la description d'un outil après coup ne peut pas
  effacer ce que l'agent a lu.
- **Frontière du modèle : une passerelle d'API.** L'hôte adresse ses requêtes au
  modèle à l'enregistreur, par l'URL de base de son SDK (`ANTHROPIC_BASE_URL`,
  `OPENAI_BASE_URL`), et l'enregistreur les relaie au fournisseur. Changer une
  variable d'environnement suffit, les flux SSE sont relayés sans tampon, et la
  passerelle est sur le chemin, donc elle peut bloquer. Le pare-feu de sortie
  n'autorise qu'elle à joindre les fournisseurs. Quand l'hôte ne sait pas changer
  d'URL de base, le mandataire HTTPS du client, qui intercepte déjà TLS, soumet
  requêtes et réponses à l'enregistreur par ICAP (RFC 3507). Une copie passive du
  trafic déchiffré donne une preuve en lecture seule, qui ne peut rien bloquer.
  L'enregistreur lit les messages envoyés, le texte produit, les blocs d'appel
  d'outil, le modèle et le prompt système, après rédaction. L'intention de
  l'événement est le texte de l'assistant qui précède l'appel d'outil, quand il
  existe. Formats de la version 0 : API Messages d'Anthropic, Chat Completions et
  Responses d'OpenAI, `generateContent` et `streamGenerateContent` de Gemini
  (CT-2 §5, révision 0.5).
- **Cas restant : un SDK.** Pour un agent sans MCP et avec modèle local, une
  bibliothèque enveloppe l'exécution des outils. Elle tourne dans le processus de
  l'agent, donc elle est plus faible ; elle n'est acceptée que combinée à un
  pare-feu de sortie (CT-2 §6). Elle existe en Python et en TypeScript, avec des
  adaptateurs pour LangChain et LangGraph, CrewAI, LlamaIndex, le SDK Agents
  d'OpenAI et LiteLLM ; une règle écrite évite de capturer deux fois ce que la
  passerelle ou le mandataire voient déjà.
- **Traces OpenTelemetry.** Un agent déjà instrumenté selon les conventions
  GenAI d'OpenTelemetry peut envoyer ses traces OTLP à l'enregistreur, qui en
  tire des événements après rédaction. Comme le SDK, ce chemin est déclaratif :
  l'agent dit ce qu'il a fait, et l'événement le marque (CT-2, révision 0.5).

### Journal : comment un événement est écrit

Chaque appel vu par le mandataire devient un événement JSON à huit champs, dans la
forme normative de `spec/CT-1-evenements-et-formats.md`. Exemple abrégé pour un
paiement de sinistre approuvé, l'événement 4 de l'exemple de référence de la
spécification, valeurs complètes dans celle-ci :

```json
{
  "version": 0,
  "seq": 4,
  "ts": "2026-11-03T13:52:41.090Z",
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
  "recorder_key_id": "rec-test-01",
  "prev_hash": "0xadeb42cb3a4557effbf1bf2dd0a973a1e74563cd39fbb747202d6a4a0f5ad832",
  "delegation": {"launched_by": "u.martin@assureur-demo.example", "on_behalf_of": "service-sinistres", "scope": "sinistres:lecture,paiement", "run_id": "run-2026-11-03-0142"},
  "code": {"model": "fournisseur/modele@2026-09", "prompt_version": "0xb715…6b58", "policy_version": "2026-11-01", "recorder": "0.1.0"},
  "intent": "Régler le sinistre 2026-77812 après validation des pièces",
  "policy": {"rule": "paiement > 5000 CHF", "decision": "a_approuver", "ticket": "apr-1192", "redaction": "pii-v1"},
  "approval": {"decision": "approuve", "ticket": "apr-1192", "request_hash": "0xdd3b…fce0", "threshold": {"required": 2, "size": 3}, "approvers": ["0x7099…79c8", "0x3c44…93bc"], "signatures": ["0x9b56…a01b", "0xed53…151b"], "at": "2026-11-03T13:52:40.511Z", "reason": "Pièces validées"},
  "execution": {"tool": "sap.payments.create", "arguments": {"sha256": "0x0fb2…aaf9", "length": 96, "redacted": true}, "status": "executee", "result": {"sha256": "0x8bbf…9624", "length": 85, "redacted": false}, "duration_ms": 412, "is_error": false},
  "effects": [{"system": "SAP", "action": "ecriture", "object": "PAY-2026-55120", "amount": "7400.00", "currency": "CHF"}],
  "context": [{"kind": "document", "sha256": "0x…", "length": 48213, "redacted": false}],
  "hash": "0x…",
  "sig": "0x…"
}
```

Mécanique :

- L'événement est mis en forme canonique JCS (RFC 8785), puis haché en SHA-256. Le
  champ `prev_hash` reprend le hachage de l'événement précédent et `seq` est
  strictement croissant. Toute suppression, insertion ou modification casse la chaîne.
- L'enregistreur signe chaque événement en Ed25519, avec une clé qui ne réside
  jamais dans le processus de l'agent. Le client choisit une classe de garde selon
  ce qu'il possède : A, matériel qui signe en Ed25519 ; B, service de signature ;
  C, graine chiffrée par un KMS ou scellée par un TPM ; D, fichier, en
  développement seulement (CT-2 §11). Chaque signature est vérifiée avant
  écriture. Sa clé publique est enregistrée dans le registre au moment de
  l'onboarding, sous une clé de chaîne secp256k1 propre à l'enregistreur, qui
  signe les ancres et relaie les clôtures de période (CT-2 EX-11.19) ; une rotation de clé est elle-même un événement signé par
  l'ancienne clé et la nouvelle.
- Les arguments et résultats complets sont stockés à côté, chez le client, sous
  leur empreinte ; seuls leurs hachages entrent dans l'événement. La rédaction se
  fait avant hachage, selon une politique versionnée dont l'exemple `pii-v1` est
  publié (CT-2 §10) : ni le clair ni son hachage n'entrent dans le journal, et la
  règle appliquée est nommée dans l'événement.
- Le journal est en ajout seul : segments NDJSON d'événements complets, écrits et
  synchronisés sur disque avant toute réponse à l'agent, sans base locale en
  version 0 (CT-2 §12). Un seul écrivain par journal, sous un bail à jeton de
  clôture (CT-2 §13). Il ne quitte jamais le périmètre du client.
- Toutes les heures, l'enregistreur construit un arbre de Merkle sur les événements
  de l'heure, selon le schéma de RFC 6962, et obtient une racine R de 32 octets. Un
  manifeste de période, qui porte R, le premier et le dernier `seq`, le nombre
  d'événements, l'empreinte du manifeste précédent et un nonce, est signé par
  l'enregistreur. R est la seule donnée qui sort.

### Approbation : avant l'action, pas après

La politique est évaluée sur chaque `tools/call` avant relais. Une règle est un outil
plus des prédicats sur ses arguments, par exemple `sap.payments.create` et
`montant > 5000 CHF`. Trois sorties : autorisé et journalisé, à approuver, refusé.
Chaque règle a un niveau (CT-3 §5) : `automatique`, la règle décide seule ;
`fenetre`, une première demande approuvée au seuil autorise ensuite, sans nouvelle
approbation, les demandes de la même portée pendant une durée et un nombre
d'appels bornés ; `revue`, chaque appel est approuvé au seuil. Une fenêtre de
contestation peut retarder la remise d'une approbation pour laisser un membre du
jeu s'y opposer. Ces niveaux se projettent sur les trois sorties, sans valeur
nouvelle.

Quand la sortie est « à approuver » :

1. Le mandataire ne transmet pas l'appel. Il crée un ticket, le journalise, et
   notifie les approbateurs du client dans la console reprise du hub.
2. Chaque approbateur signe sa décision avec sa clé, en EIP-191, dans son
   portefeuille ; la console reprise du hub ne garde aucune clé (CT-3 §13).
   L'approbateur est une personne nommée, authentifiée par le système
   d'identité du client et liée à son adresse par l'annuaire des approbateurs,
   où l'adresse est inscrite par preuve de possession (CT-3 §13.4, §13.5). Il
   signe par l'un des parcours de CT-3 §13.9 : portefeuille de navigateur,
   portefeuille matériel par lui, portefeuille mobile si l'organisation l'ouvre,
   fichier de clé chiffré ; avant la signature, la console recalcule l'objet
   signé et son condensé `D_A`, et refuse de faire signer si le service a
   calculé autre chose (CT-3 §9.6). Le
   seuil, par exemple deux sur trois, est celui du jeu d'approbateurs du client
   dans le contrat CuratorSet : jeu épinglé par la politique, lu à l'ouverture du
   ticket et reconfirmé avant la décision ; un seuil abaissé pendant l'attente ne
   réduit pas les signatures exigées (CT-3 §8).
3. La décision signée devient un événement du journal, puis l'appel est relayé ou
   refusé. Délai écoulé sans décision : refus, journalisé.

MCP n'a pas d'état « en attente » pour un appel d'outil. Le mandataire répond
aussitôt par un résultat d'erreur d'outil (`isError`) qui porte le numéro de
ticket et son état (mode `erreur`, par défaut, CT-3 §11 ; CT-2 EX-4.49) ; l'agent
ré-émet l'appel, qui n'est relayé qu'après la décision signée au seuil, et une
seule fois. Le mode `retenir`, qui garde la requête ouverte, n'est admis que sous
le délai de tous les hôtes raccordés. L'approbation se signe dans la console, hors
de l'hôte MCP.

### Ancrage : trois ancres indépendantes pour une période

Chaque heure, l'empreinte du manifeste de la période reçoit trois ancres. Cette
empreinte, `periodHash`, est le SHA-256 du manifeste canonique préfixé (CT-1
§10.2) ; le manifeste porte la racine R, les bornes de la période, l'empreinte
du manifeste précédent et la clé de l'enregistreur. Ancrer `periodHash` engage
donc R et tout ce qui la situe ; ancrer R seule n'engagerait que R (CT-6 §16).

1. **Registre.** Une transaction vers l'instance dédiée de noorcore appelle la
   fonction `anchor` du contrat AttestationRegistry avec l'empreinte
   keccak256(orgId ‖ journalId ‖ periodHash), un type de lot, l'adresse de
   l'enregistreur et sa signature. Le contrat émet l'événement
   `Anchored` ; `lookup` rend l'enregistrement à quiconque interroge le RPC d'un
   validateur, et la méthode `noor_getCommitCertificate` rend le certificat de commit
   du bloc, signé par un quorum des validateurs, que le dossier emporte et que le
   vérificateur contrôle hors ligne. Le mode suiveur de noorcore est un relais RPC :
   il ne réplique ni blocs ni état, et ne donne pas de copie indépendante. La
   clôture de période signée par les approbateurs passe par `submitPeriod` du
   contrat PeriodRegistry, dérivé de PoSSRegistry sans le hachage des paiements, avec
   continuité par journal : chaque période commence où la précédente finit, en temps
   et en numéro de séquence. Les clés d'enregistreur sont inscrites par organisation
   dans RecorderRegistry, sous signatures des approbateurs au seuil. L'ancre du
   registre est incluse avant la clôture de la période et avant la requête
   RFC 3161 (CT-4 EX-8.4). Le registre donne l'ordre et la consultation, pas la
   preuve ; ce qu'il prouve tient au quorum de validateurs que le réviseur
   déclare (CT-4 §3, CT-6 §11).
2. **Horodatage qualifié.** Une requête RFC 3161 contenant `periodHash` et un nonce
   part vers le prestataire reconnu. La réponse est un jeton CMS signé par lui, avec
   l'heure UTC, l'exactitude et son certificat. Il se vérifie avec
   `openssl ts -verify` contre la chaîne de certificats du prestataire, sans NOORTRACE.
3. **Ancrage public.** `ots stamp` sur le manifeste canonique préfixé, dont le
   SHA-256 est `periodHash`, produit un fichier `.ots`. Les calendriers
   OpenTimestamps agrègent et inscrivent dans Bitcoin ; `ots upgrade` complète la
   preuve après confirmation. La vérification se fait avec les en-têtes de blocs
   Bitcoin, depuis un nœud ou une source d'en-têtes.

En option, un serveur RFC 3161 interne, non qualifié, peut contresigner les
points de contrôle à la place du prestataire qualifié (CT-5 §7). Il figure dans
le dossier comme indice, étiqueté non qualifié, jamais comme preuve, et n'est
admis que si le modèle de menace exclut l'opérateur.

### Points de contrôle : borner la fenêtre de réécriture à quelques minutes

Tant qu'un événement n'est engagé par aucune ancre extérieure, qui détient la
clé de l'enregistreur peut le réécrire et le signer de nouveau. Avec les seules
ancres horaires, cette fenêtre atteint une heure plus le délai du jeton. Les
points de contrôle la réduisent (CT-1 §10.5 à §10.9, CT-5) :

- **Point de contrôle.** Toutes les 60 s, alignées sur le début de la période,
  l'enregistreur signe un point qui porte la taille de l'arbre, sa racine, le
  dernier événement et le point précédent ; un dernier point engage exactement
  les feuilles du manifeste. Une preuve de cohérence RFC 9162 relie un point
  à la racine finale de la période.
- **Registre.** Chaque point qui engage un nouvel événement est ancré par
  `anchor`, sous une empreinte distincte de celle de la période : au plus 62
  ancres par heure et par journal, manifeste compris. Le registre ordonne, il
  ne date pas.
- **Horodatage.** Toutes les 300 s, le premier point produit à partir de
  l'échéance est contresigné par une autorité RFC 3161, s'il engage un nouvel
  événement : au plus onze jetons de points par heure en fonctionnement
  nominal, plus le jeton qualifié de la clôture, inchangé. La fenêtre de
  réécriture pour la date tombe ainsi à 300 s plus le délai du jeton ; le dossier porte cette borne, que le
  vérificateur énonce (CT-6 §7.9).
- **Prestataire des points.** Le prestataire qualifié principal par défaut, ou
  un prestataire extérieur de second rang ; le serveur interne de l'option
  ci-dessus n'est admis que si le modèle de menace exclut l'opérateur, ce que la
  fiche publiée du prestataire consigne (CT-5 EX-4.10, EX-10.6).
- **Hors dossier.** La série publiée des points, avec les journaux `Anchored`
  du registre, permet un contrôle de complétude : une série réécrite et ancrée
  à part y laisse des ancres orphelines (CT-5 EX-10.7).

Le coût suit une formule publiée, le prix unitaire restant un paramètre
(CT-5 §12) ; un journal sans activité ne coûte que sa clôture horaire.

Ce que les tiers voient : des empreintes de 32 octets, celle de la période et
celles des points. Jamais un argument, jamais un document.

### Dossier et vérification

Le dossier remis pour un événement contient : l'événement, ses voisins
complets (le précédent, sauf pour le premier événement du journal, et le
suivant s'il était dans le journal au moment de l'export), dont les hachages
se recalculent, le chemin de Merkle jusqu'à R, R et le manifeste de période,
le jeton RFC 3161, la preuve `.ots`, les entrées du registre (inscription de
la clé, ancre, clôture) avec l'en-tête et tous les reçus de leurs blocs, le
certificat de commit de chaque bloc et le jeu de validateurs déclaré, les
événements d'approbation liés avec leurs signatures, et les clés publiques et
certificats nécessaires. Un événement se prouve seul, sans révéler d'autres
événements que ses voisins et les décisions d'approbation liées. Le
certificat de commit d'un bloc emporte toutefois les transactions brutes de
tout ce bloc, qui ne se caviardent pas sans casser les signatures des
validateurs : un dossier montre donc aussi les clôtures et les ancres d'autres
organisations inscrites dans les mêmes blocs, c'est-à-dire leurs empreintes,
leurs identifiants et leurs heures, jamais leurs événements (CT-6 §11.2).

Le vérificateur, binaire autonome sans réseau, refait dans l'ordre :

1. hachage canonique de l'événement et égalité avec `hash` ;
2. continuité de la chaîne avec les voisins fournis ;
3. recalcul du chemin de Merkle jusqu'à R ;
4. signature du jeton RFC 3161 contre la chaîne de certificats du prestataire, et
   égalité entre l'empreinte du jeton et `periodHash` ;
5. preuve OpenTimestamps de `periodHash` contre des en-têtes de blocs Bitcoin dont
   la preuve de travail se rattache à un point de contrôle choisi par le réviseur ;
6. signature Ed25519 de l'enregistreur sur l'événement ;
7. signatures des approbateurs et respect du seuil ;
8. inclusion de la clôture de période et de l'ancre dans les reçus d'un bloc dont le
   hachage, recalculé, engage la racine des reçus (le hachage de bloc de noorcore,
   qui n'est pas celui d'Ethereum), et dont le certificat de commit
   est signé par un quorum du jeu de validateurs que le réviseur fournit, jamais
   celui du dossier.

Le dossier est déclaratif ; seules les ancres de confiance du réviseur (autorités
d'horodatage, point de contrôle Bitcoin, registre et jeu de validateurs, clés
d'enregistreur) font foi. Un contrôle dont une partie ou une ancre manque n'est
pas exécuté, et le dit (CT-6 §6 et §7).

Sa sortie tient en un énoncé qui n'affirme que ce qui a été prouvé. Quand les huit
contrôles réussissent, il dit ceci. Cet événement existait sous cette forme au
plus tard à telle heure UTC selon tel prestataire, et avant tel bloc Bitcoin. La
décision qui lui est liée est une approbation ou un refus signé par les adresses
nommées, au moins aussi nombreuses que le seuil que déclare le dossier, ou une
demande expirée sans signature. Sa clôture de période est dans un bloc signé
par un quorum du jeu de validateurs que le réviseur déclare.

## Ancrage et droit de la preuve

- L'horodatage électronique qualifié porte la présomption légale d'exactitude de la
  date et d'intégrité (art. 41(2) eIDAS). En Suisse, la ZertES définit l'horodatage
  qualifié par un prestataire reconnu. Swisscom Trust Services est le seul prestataire
  identifié sous les deux régimes.
- NOORTRACE n'opère pas lui-même l'horodatage qualifié. En Suisse, un fournisseur
  reconnu doit pouvoir délivrer et gérer des certificats qualifiés, employer du
  personnel qualifié, disposer de garanties financières et d'une assurance d'au moins
  2 millions de francs par cas et 8 millions par an (ZertES art. 3, VZertES art. 2), et
  obtenir la reconnaissance d'un organisme accrédité, aujourd'hui KPMG AG seul. Dans
  l'UE, il faut une notification à l'autorité de contrôle avec rapport d'évaluation de
  conformité et un audit à ses frais au moins tous les 24 mois (eIDAS art. 20 et 21).
  Surtout, la valeur de la preuve repose sur un tiers qui ne contrôle ni l'horloge ni
  le sceau : un horodatage délivré par le fournisseur de la preuve recréerait le
  problème que le produit supprime.
- L'ancrage sur un registre public est complémentaire : il permet la vérification sans
  intermédiaire mais ne porte pas de présomption légale.
- NOORCHAIN, opérée par le fournisseur, ne peut pas servir d'ancre de confiance. Elle
  tient le registre des lots et des approbations, et doit rester substituable.
- La procédure est documentée en regard de l'art. 9 al. 1 let. b Olico (GeBüV) :
  signature de chaque événement et manifeste, horodatage, conservation des journaux
  du système. Savoir si un journal d'agent est un livre ou une pièce comptable
  relève du client ; CT-7 §8 dit ce qui est couvert et ce qui ne l'est pas, sans
  avis juridique.

## Instance dédiée

Décision du 20 octobre 2026 : NOORTRACE tourne sur une instance dédiée de noorcore,
distincte de la chaîne 2123 du PoSS.

- Identifiant de chaîne propre, validateurs propres, aucun contrat de jeton ni de
  récompense déployé.
- Un seul registre pour tous les clients ; chaque client est une organisation avec
  son jeu d'approbateurs. Aucune donnée métier sur la chaîne, seulement des racines.
- Les validateurs sont ouverts aux partenaires : un intégrateur ou un cabinet d'audit
  qui opère un validateur rend le registre moins dépendant du fournisseur. C'est
  aussi la seule copie complète du registre hors de nos mains.
- Un incident ou une mise à jour du PoSS ne touche pas les clients NOORTRACE, et la
  description du périmètre pour l'inventaire des externalisations reste simple.
- Pour le pilote, une instance de développement suffit ; la chaîne de production est
  arrêtée après le pilote.

Terminologie : « approbateur » désigne le rôle que les contrats de NOORCHAIN nomment
curateur. Le mécanisme est repris, le mot et la fonction sociale ne le sont pas.

## Déploiement

- Enregistreur et journal chez le client : sur site, dans son tenant cloud ou chez un
  hébergeur suisse. Seules les empreintes des manifestes de période sortent.
- Prérequis réseau chez le client : les serveurs d'outils ne sont joignables que par
  le mandataire, et les appels à l'API du modèle passent par la passerelle de
  l'enregistreur, seule autorisée par le pare-feu à joindre les fournisseurs ; à
  défaut, par le mandataire d'interception du client raccordé en ICAP.
- Registre et console NOORTRACE : hébergés en Suisse. Rétention probatoire visée :
  10 ans, alignée sur l'art. 958f CO. Le Règlement IA demande au moins six mois
  pour les journaux (art. 19 § 1 et 26 § 6, applicables à partir du 2 décembre 2027
  pour les systèmes à haut risque de l'annexe III et du 2 août 2028 pour ceux de
  l'annexe I) ; son art. 18 fixe dix ans pour la documentation du fournisseur, pas
  pour les journaux.
- Vérificateur : binaire autonome, sans réseau, publié avec son code et ses vecteurs
  de test.

## Modèle de menace

Le résumé ci-dessous est développé composant par composant dans CT-7 §3 : 98
menaces, chacune avec sa réponse, sa détection et son risque résiduel ; 82 risques
acceptés, nommés, bornés et attribués.

| Menace | Réponse |
|---|---|
| L'agent efface ou falsifie ses traces | Journal en ajout seul, hors de son contexte d'exécution, chaîné et signé |
| L'agent contourne l'enregistreur | Pare-feu : seuls le mandataire MCP et la passerelle, ou le mandataire ICAP, joignent les outils et l'API du modèle ; ce qui ne traverse pas l'enregistreur n'est pas journalisé, et le dossier ne prétend pas le contraire |
| L'opérateur réécrit l'historique après coup | Racines horodatées par un tiers qualifié : toute réécriture casse les preuves d'inclusion |
| L'enregistreur lui-même est compromis | Clé selon la classe de garde, vérification de chaque signature, copies WORM en mode conformité, l'écrivain sans droit de suppression ni de levée de gel, gel juridique levé à deux personnes (CT-2 §12.6), rotation d'urgence ; les points de contrôle contresignés bornent la fenêtre de réécriture à 300 s plus le délai du jeton pour la date (CT-5 §3.3), les ancres horaires restant la borne quand ils manquent ; contrôle de complétude au registre hors dossier (CT-5 EX-10.7) |
| Le fournisseur NOORTRACE triche ou disparaît | Vérification hors ligne, sans son concours ; ce qu'il faut encore croire de lui est énoncé en CT-6 §3.4 et §7.8 ; registre substituable ; format ouvert |
| Le fournisseur sert une histoire falsifiée par son RPC | Certificat de commit du bloc vérifié hors ligne contre le jeu de validateurs ; validateurs partenaires en production |
| Manipulation de l'horloge | Temps issu du jeton d'horodatage qualifié, pas de l'hôte ; `ts` jamais décroissant, et un saut en avant mesuré contre l'horloge monotone bloque l'écrivain (CT-2 EX-7.13) |
| Fuite de données via les empreintes | Seules des empreintes de manifestes et de points de contrôle sortent du périmètre du client ; rédaction avant hachage, jamais de hachage du clair |

## Ce qui est réutilisé de noorchain-core

| Dépôt noorchain-core | Usage |
|---|---|
| `contracts/poss/AttestationRegistry.sol` | Registre des ancres de période et de points de contrôle : `anchor`, `lookup`, `isAnchored` |
| `contracts/poss/CuratorSet.sol`, `CuratorSetRegistry.sol` | Jeux d'approbateurs par client, seuil, administration reprise par le client |
| `contracts/poss/PoSSRegistry.sol` | Modèle de PeriodRegistry, dérivé sans le champ des paiements, avec continuité par journal ; dans `contracts/` |
| `dapps/curators-hub` | Base de la console d'approbation et de revue, signature EIP-191, page de vérification ; n'en sont repris ni la garde des clés par le serveur, ni le lien de session par le nom affiché, ni l'inscription d'une adresse sans preuve de possession (CT-3 §13.1) |
| `docs/runbooks`, `ops/observability` | Exploitation du service |
| `core/` | Nœud du registre d'exploitation, inchangé |

Écrit au 27 octobre 2026 :

- la spécification CT-1 avec ses schémas, ses vecteurs, son implémentation de
  référence et son vérificateur Go indépendant ; le vérificateur de dossier ;
- la spécification CT-2 de l'enregistreur avec ses deux schémas et ses vecteurs ;
  la partie calculable en JavaScript : forme canonique intégrale, rédaction, pièces
  MCP et de modèle, réassemblage des flux, construction des événements ; un second
  vérificateur Go indépendant ;
- les contrats du registre, PeriodRegistry, RecorderRegistry et ThresholdSignatures,
  avec leurs tests ; l'instance de développement dédiée dans `chain/` ; les scripts
  de déploiement et le parcours complet ;
- la méthode RPC `noor_getCommitCertificate`, portée comme correctif sur noorcore,
  fourni hors dépôt public, déposé dans `chain/patches/` et appliqué à la
  construction du binaire ; le vérificateur hors ligne des certificats de commit ;
- la spécification CT-6 du vérificateur et ses schémas ; les contrôles 4, 5 et 8
  en JavaScript dans le vérificateur de dossier, avec leurs vecteurs, recalculés
  sans discordance par OpenSSL, la bibliothèque officielle d'OpenTimestamps et
  go-ethereum ;
- la spécification CT-3 des approbations et ses deux schémas ; l'implémentation de
  référence de l'évaluation des règles, du cycle de vie du ticket et de la
  vérification des décisions, avec ses vecteurs et un vérificateur Go indépendant ;
- la spécification CT-4 du registre et ses trois schémas ; l'outil de référence
  `scripts/registre/` (inscription d'un client, ancrage, clôture, capture des
  preuves) et la bibliothèque des conventions, avec leurs vecteurs et un
  vérificateur Go indépendant ; le parcours d'inscription rejoué sur le réseau de
  développement par un relecteur qui n'avait que la spécification.

- la révision 0.5 de CT-2 : format Gemini à la passerelle, SDK Python et
  TypeScript et adaptateurs de cadres, ingestion OpenTelemetry, gel juridique
  des copies WORM, coût par agent par formule ; références JavaScript, vecteurs,
  vérificateur Go indépendant, confrontation aux bibliothèques officielles
  google-genai et opentelemetry-proto ;
- la spécification CT-5 de l'ancrage et ses trois schémas, avec les révisions
  de CT-1 (point de contrôle, preuve de cohérence, treizième partie du dossier),
  de CT-2 (production des points) et de CT-6 (vérifications K-7 à K-9) ; le
  planificateur de référence à horloge injectée, avec ses vecteurs, recalculés
  par un vérificateur Go de cohérence (en partie recopié de la référence, il
  n'est pas indépendant : CT-5 A.5) et confrontés à OpenSSL, à la bibliothèque
  officielle d'OpenTimestamps et à une implémentation publique de la RFC 9162 ;
- la révision 0.3 de CT-3 : approbation par une personne nommée depuis sa
  session, annuaire des approbateurs et inscription par preuve de possession,
  parcours de signature dans le portefeuille de l'approbateur, contrôle local de
  `D_A` ; la console de référence (bibliothèque `scripts/lib/console.mjs`, page
  `console/`, test de bout en bout dans Chromium), avec ses vecteurs, recalculés
  par le vérificateur Go indépendant et confrontés à ethers et à eth-account ;
- la spécification CT-7 de la sécurité et de la conformité et ses quatre schémas :
  modèle de menace par composant, inventaire des clés, cérémonie des clés et
  procès-verbal signé, journal de l'enregistreur sur lui-même, attestation de
  périmètre (avec les révisions CT-1 0.4 et CT-6 0.3, qui l'ajoutent au dossier
  comme partie facultative et déclarative), matrice de conformité, modèles de
  clauses de droit d'audit ; références JavaScript, vecteurs, vérificateur Go
  indépendant, confrontation à ethers et à eth-account ;
- la spécification CT-8 du déploiement et de l'exploitation et ses huit
  schémas : topologies et paquets, fichiers Compose de référence vérifiés
  statiquement, prérequis réseau, contrôle préalable de l'hôte, installation
  rapide et installation complète pas à pas avec leur budget de temps,
  dimensionnement calculé, observabilité et runbooks, sauvegarde et reprise
  sans rupture de chaîne, mises à jour, journal des consultations et des
  accès, mode observation (révisions minimales CT-2 0.6 et CT-3 0.4), paquet
  réviseur déterministe vérifié hors ligne en une commande ; fichiers de
  `deploiement/`, outils de `scripts/deploiement/` et
  `scripts/paquet-reviseur/`, vecteurs, vérificateur Go indépendant,
  confrontation à GNU tar, au module `tarfile` de Python et à `sha256sum`.
  Les installations n'ont pas été exécutées et toute durée en est une cible :
  l'enregistreur n'existe pas encore ;
- la spécification CT-9 du plan de tests et son schéma : huit niveaux de
  tests, catalogue lisible par machine de 321 tests (préconditions, étapes,
  oracle, état « exécutable » ou « à écrire » avec l'étape de la construction),
  un test adversarial par menace de CT-7, méthode de mesure et cibles avec
  leur seuil d'échec, protocole commun des rejeux à l'aveugle, correspondance
  de chaque critère de la porte 2 à des tests et à un verdict calculable ;
  outil de couverture exécuté par les tests et l'intégration continue,
  vecteurs, vérificateur Go indépendant, recomptage indépendant en Python.

La conception se fait sur l'instance de développement locale ; un VPS de
développement n'est requis qu'à la construction de l'enregistreur, quand il
ancre pour de vrai.

Construit en phase 2 : la bibliothèque noyau de production (`paquets/noyau`,
étape 1), le binaire Go du vérificateur, `noortrace-verifier`
(`verificateur/`, étape 2), et le registre de développement (étape 3) : parcours
d'un client fictif rejouable (`npm run e2e:registre`), image du nœud avec la
méthode du certificat de commit, images de base épinglées par condensé ;
l'enregistreur (`paquets/enregistreur`, étape 4 : frontal MCP, passerelle,
stockage, bail) ; le composant d'ancrage avec ses clients RFC 3161 et
OpenTimestamps et le serveur interne (`paquets/ancrage`, étape 5) ; à l'étape 6,
le service d'approbation (`paquets/approbation`), la console d'exploitation
(`paquets/console` : bibliothèque, serveur et pages ; l'approbateur s'identifie
par le système d'identité du client, inscrit son adresse par preuve de
possession et signe dans son portefeuille), l'inscription des clients par
l'exploitant (`paquets/inscription` : interface web sans clé, agent séparé qui
tient les clés), l'export du dossier par le démon (`noortrace-ctl dossier
exporter`) et la page de vérification (`paquets/verification-web` : le binaire
du vérificateur compilé en WebAssembly, même rapport que le binaire). Critère
de l'étape 6 démontré (CT-9 TE-13) : une décision signée depuis la console, le
dossier exporté accepté par les deux vérificateurs. À l'étape 7 : les six
images `noortrace/*` (`conteneurs/` : sans interpréteur de commandes, Node.js
et les seuls programmes requis sur une base minimale épinglée par condensé,
deux constructions sans cache aux mêmes condensés, aucune publication), les
commandes `noortrace-ctl sonde`, `etat` et `close-period --now`, la clé de
chaîne de classe B ou C par un service de gestion de clés et sa rotation
d'urgence relayée au registre depuis des demandes signées au seuil, la
supervision de référence (`deploiement/observabilite/` : règles d'alerte et
leurs tests, extracteur des journaux, générateur des règles, sonde), la
préparation de l'hôte, les tâches planifiées, la sauvegarde et la reprise
(chemin A), l'archivage du journal d'exploitation, les copies des runbooks et
une version préparée sans rien publier (`scripts/publication/`). Critère de
l'étape 7 joué sur un banc hors réseau public (CT-9 TE-7, part de l'étape) :
installation complète IC-1 à IC-18 en 58 min, premier dossier valide pour les
deux vérificateurs ; banc qui n'est pas le système de référence.

À l'étape 8, jusqu'ici : revue de sécurité interne de tous les composants,
révision du protocole d'approbation (réponse `evaluer` à neuf membres, le
noyau refuse une décision prise sous une autre politique que la sienne),
corrections et révisions de spécification qui en découlent, vecteurs
régénérés, tests adversariaux des paquets livrés et des scénarios du plan.

À construire : la garde d'admission devant le RPC des validateurs de
production (CT-4 EX-10.8 ; décision du porteur attendue), la démonstration en
une commande et la campagne de bout en bout, adversariale et de performance
(étape 8) ; l'installation sur une machine vierge par un relecteur interne à
l'aveugle est rattachée à la porte 2 ; la publication des images, du binaire
et de l'archive attend la décision du porteur.

## Décisions ouvertes

1. Granularité : close par CT-1. Un événement par appel d'outil, par échange avec le
   modèle, par décision d'approbation ou par événement du journal sur lui-même ; un lot
   par heure UTC. Coût et latence restent à mesurer au prototype.
2. Gestion des clés de l'enregistreur chez le client : close par CT-2. Quatre classes
   de garde, de A à D. Azure Key Vault ne signe pas en Ed25519, et les outils
   TPM 2.0 courants non plus : ils ne servent qu'à protéger une graine, en
   classe C.
3. Politique de rédaction des paramètres sensibles avant hachage : close par CT-2.
   Politique versionnée avec schéma, détecteurs à somme de contrôle, exemple
   `pii-v1` publié avec ses vecteurs.
4. Comportement du mandataire pendant une approbation : close par CT-3. Mode
   `erreur` par défaut, `retenir` seulement sous le délai de tous les hôtes ; cycle
   de vie du ticket, jeu figé à l'ouverture et reconfirmé avant la décision (CT-3
   §7, §8, §11).
5. Format d'export : close par CT-1, version 0 spécifiée avec ses vecteurs ; une
   révision issue de la revue de la porte 1 ou du prototype produira une version 1.
6. Identifiant de la chaîne de production et premiers validateurs partenaires :
   non close, à la porte 4. CT-4 en fixe les conditions : identifiant absent du
   registre public des identifiants à la date du choix et inscrit avant la
   première genèse (EX-4.7) ; aucun opérateur ni site avec plus de f validateurs
   (EX-4.12) ; décision entre chaîne et journal signé selon les critères SU-1 à
   SU-7 (CT-4 §11).
7. Mode observateur de noorcore : nœud non validateur qui rejoue les blocs et vérifie
   leurs certificats chez le client, pour une copie indépendante en lecture. Chantier
   de consensus et de réseau, à chiffrer sur le code de rattrapage BFT ; déclenché si
   un client ou un réviseur l'exige. Le mode suiveur actuel n'en tient pas lieu.
   CT-4 ne s'appuie pas sur lui : la copie indépendante est l'archive des captures
   (CT-4 §9.5) et, en production, les validateurs partenaires (CT-4 §10.2).
