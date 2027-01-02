# CT-6 — Vérificateur

Version 0.9, 2026-11-14 (révision 0.9 : suites de la revue de sécurité
interne de l'étape 8 et des décisions du porteur qui en découlent ; bornes du
nombre de valeurs d'une entrée JSON, des événements d'`approbations.json` et
des détails du rapport (EX-15.1), neutralisation des chaînes d'entrée dans le
rapport lisible (EX-8.5), profil DER de la référence écrit dans le texte
(EX-9.4, EX-9.7), CRL à extension critique non lue écartée (EX-9.16), chaque
clé employée comparée aux enregistreurs du fichier d'ancres (EX-12.4), ordre
de R-10, R-11 et hauteur 0 (EX-11.19, EX-11.24, EX-11.14), bornes et arrêt de
la page de vérification (EX-18.7, EX-18.9) ; aucun format ni code de retour
ne change ; détail en section 16 ; complément du 2026-11-16, décision du
porteur : le fragment F3 de l'énoncé nomme la demande et le ticket que les
approbateurs ont signés, non l'appel prouvé (EX-6.8, EX-6.11, 7.2, 3.4), sans
changer aucun statut, verdict ni code de retour ; complément du 2026-11-17,
décision du porteur (présentation des écrans) : la page de vérification met
en avant le verdict, les huit contrôles et les avertissements, offre le
rapport dans des blocs repliés et a deux états d'affichage (18.3, EX-18.5,
EX-18.6, EX-18.7, EX-18.9, EX-18.11), sans changer aucune règle du
vérificateur, aucun rapport ni aucun code de retour ; complément du
2026-11-18, décision du porteur (langage des écrans) : la page de vérification
dit chaque résultat en langage courant, par une phrase fixée par code de
retour, le texte exact du vérificateur restant entier et le code en tête de la
rubrique des spécialistes, dit chaque avertissement par une phrase fixée qui
dit sa conséquence, au-dessus de son texte exact, dit d'un contrôle non fait
ce qu'il faut demander, d'après les pièces ajoutées, ajoute « Ce que ce
résultat ne dit pas » et « Et maintenant ? », et, sous le code 0, ne garde la
présentation pleine que pour huit contrôles réussis sans avertissement, dont
aucun ne repose sur les seules clés ou les seuls approbateurs que le dossier
déclare lui-même (en version 0, le contrôle 7 réussi en repose toujours) :
sinon le titre porte une mention qui restreint le mot du verdict, un contrôle
réussi que vise un avertissement se dit « Réussi, avec réserve », ou « Sans
valeur de preuve » si l'avertissement le dit sans valeur de preuve hors des essais, un contrôle
des signatures fait avec les clés ou les approbateurs du dossier se dit
« Cohérent », l'identité de qui a signé restant non prouvée, un contrôle exigé
que le rapport dit sans valeur de preuve n'est pas dit satisfait, le
vérificateur rendant pourtant 0 (7.5) (point que le complément du 2026-11-19
remplace : ce contrôle rend désormais le code 3), et un bloc « En résumé »
recopie quelques champs du rapport dans des gabarits fixes (EX-18.2, EX-18.5,
EX-18.7, EX-18.9) ; la présentation ne peut que restreindre ce que le code de retour
dit ; la page ne calcule toujours aucun statut, et aucune règle du
vérificateur, aucun rapport ni aucun code de retour ne change ; complément
du 2026-11-19, décision du porteur (pièces d'essai et empreintes publiées) :
le vérificateur signale par un avertissement chaque pièce d'essai que les
données désignent par une valeur exacte fixée dans le texte (autorité
d'horodatage, registre, clés d'enregistreur et de chaîne, approbateurs ;
section 6.10, EX-6.23, EX-6.24), un contrôle exigé dont ce qu'il établit
repose sur une pièce d'essai n'est plus satisfait et rend le code 3
(EX-6.25, EX-6.7, 7.5, 8.3), la page de vérification ne garde plus le cas
« Valide, mais ce que vous avez exigé n'est pas prouvé » et dit où sont
publiées les empreintes (EX-14.9, EX-18.5) ; l'énoncé, les schémas et les
codes de retour eux-mêmes ne changent pas ; complément du 2026-11-23,
décision du porteur (dossiers d'essai) : un rapport qui porte au moins un
avertissement de pièce d'essai n'a jamais le verdict `valide` ; si rien n'a
échoué, le verdict est `incomplet`, code 3, avec ou sans `--exiger` (EX-6.26,
EX-6.7, 7.5, 8.3) ; le rapport JSON reçoit le membre facultatif
`incomplete_reasons`, qui dit pourquoi le code est 3 (EX-8.12), la ligne
`Résultat` le dit en clair (EX-8.6) et la page de vérification écrit
« Incomplet : ce dossier repose sur des pièces d'essai » (EX-18.9, point 20) ;
les codes et leur sens hors des pièces d'essai et les schémas des dossiers ne
changent pas ; les `attendu.json` de `ct-6/` et les vecteurs qui en dépendent
passent du code 0 au code 3 ; même complément, décision du porteur prise
ensuite : l'énoncé fait suivre chaque pièce d'essai qu'il nomme de « (pièce
d'essai, sans valeur de preuve hors des essais) » (EX-6.8, EX-6.16, EX-6.19,
7.1), le réseau `regtest` avec les mêmes mots, et les détails d'EX-6.24
disent « sans valeur de preuve hors des essais » ; l'énoncé de tout dossier
d'essai change par cette seule mention.
Version 0.8, 2026-11-12, révision 0.8,
textuelle et minimale : publication
du binaire préparée à l'étape 7 sans rien publier, image de construction et
noms des fichiers publiés fixés, forme du commentaire de confiance, détail en
section 16. Version 0.7, 2026-11-11, révision 0.7 : page de vérification, constats de
la construction de l'étape 6 inscrits dans la section 18 et dans la recette
d'EX-14.6, détail en section 16. Révision 0.6, même date : page de vérification, qui exécute
dans le navigateur le binaire compilé en WebAssembly, section 18 nouvelle ;
l'export du dossier reste hors périmètre, fonction de l'enregistreur fixée
par CT-2 §15.7 ; aucune règle existante n'est modifiée, aucun schéma ne
change. Version 0.5, du 2026-11-09 : révision 0.5, textuelle et
minimale, après la relecture adversariale de l'étape 5 de la construction : forme canonique d'une
preuve `.ots` ou d'une réponse de calendrier, deux attestations identiques ou
deux opérations identiques sous un même nœud rendant le fichier inexploitable,
O-1 en échec, raison `doublon` (§10.2, EX-10.2, EX-10.5) ; lecture selon §9.3
du `SubjectPublicKeyInfo` et des extensions connues d'un certificat dès sa
lecture, T-1 en échec et non T-5 ni T-8 (EX-9.7, précision sans règle
nouvelle) ; vecteurs `o1-attestation-en-double.ots`,
`t1-cle-longueur-non-minimale.der` et `t1-extension-mal-formee.der` (A.3, A.4,
A.10) ; binaire, référence JavaScript et confrontations alignés. Révision 0.4,
2026-11-03 : passages que le texte ne tranchait
pas, relevés par la construction du binaire Go et par la bibliothèque noyau
de CT-1, tranchés dans le texte ; erreurs corrigées : sept parties JSON limitées
à 16 Mio, et non six (EX-4.13), Keccak-256 et dépendances (EX-14.1), lignes `go` et
`toolchain` de `go.mod` (EX-14.3), type du vote d'un precommit (EX-11.14) ;
règles de sûreté nouvelles : un jeton dont le `sid` ne désigne aucun
certificat échoue au lieu de passer pour une ancre absente (EX-9.10), borne
haute des clés RSA (EX-9.23), clé ou algorithme hors de la version 0
(EX-9.24) ; statut des contrôles 4, 5 et 8 d'un dossier
dont l'événement est inexploitable (EX-5.15) ; complétée le même jour après
l'alignement des implémentations, qui ont relevé trente-cinq passages encore
ouverts, tranchés comme CT-1 révision 0.5 (section 16). Sections touchées : 0, 2, 4.2,
4.4, 4.5, 5.3, 5.4, 5.6 (nouvelle), 6.2, 6.5, 6.7, 6.9 (V-7), 7.1, 7.3, 7.4, 8.2,
9.5, 9.6, 10.5, 11.3.3, 11.4, 11.5, 11.9, 12.4, 13.1, 14.1, 14.3, 15.1, 15.2,
15.4, 15.5, 16, annexe A (A.1, EX-A.3 ; A.7 ; A.9, nouvelle) et annexe B (B.7,
nouvelle) ; détail en section 16.
Révision 0.3, 2026-10-26 : vérification de la partie
facultative `attestation-perimetre.json` du dossier, ajoutée par CT-1
révision 0.4 et définie par CT-7 section 7 ; vérifications AT-1 à AT-7
rangées sous les contrôles 6 et 7 sans effet sur leur statut ni sur le
verdict, fragment FP de l'énoncé, `facts.perimeter` du rapport,
avertissements AV-AT-1 à AV-AT-3, sections 5.5 et 7.10 ; ajouts seuls,
section 16. Révision 0.2, 2026-10-25 : vérification de la partie facultative
`points-de-controle.json` du dossier, ajoutée par CT-1 révision 0.3 ;
vérifications K-1 à K-9 rattachées aux huit contrôles, vérification R-11,
fragment FK de l'énoncé, `facts.checkpoint` du rapport, section 7.9 ; ajouts
seuls : codes de retour, huit contrôles et verdicts des dossiers existants
inchangés, section 16. La version 0.1 du 2026-10-22 était la première
rédaction. Précisions de la revue de CT-5, 2026-10-26, sans changement de
format ni de verdict : §7.2, §7.3, §7.7 et §7.9 (fin de la fenêtre selon les
clauses, valeur rapportée de `rewrite_window_ms`, jeton sans précision,
« exploitant » défini en §2), EX-13.18 (choix du point couvrant par rang
d'ancre), avertissement AV-K-4, EX-A.15 et trois dossiers de plus avec la
partie.) Spécification normative, soumise à la revue de la porte 1 du plan
de projet (document interne). Elle met en œuvre l'étape
« Vérification » de la chaîne de traitement et la section « Dossier et
vérification » de l'[architecture cible](../ARCHITECTURE.md). Elle vérifie le
dossier v0 de [CT-1](CT-1-evenements-et-formats.md) §11 sans en changer la
forme, et ce que l'enregistreur de [CT-2](CT-2-enregistreur.md) produit. Elle
ne clôt aucune décision ouverte de l'architecture ; elle a changé un choix
qui y était écrit : les trois ancres portent sur `periodHash`, et non sur la
seule racine (section 16).

La spécification a deux parties. La **partie A** (sections 0 à 8) dit ce que
le vérificateur croit, ce qu'il lit, ce qu'il exécute et ce qu'il affirme ; un
réviseur peut s'y arrêter. La **partie B** (sections 9 à 18 et annexe A) dit
comment les contrôles 4, 5 et 8 se calculent, ce que contient le fichier
d'ancres, ce que CT-4 et CT-5 doivent produire, comment le binaire se
construit, et comment les vecteurs sont disposés ; depuis la révision 0.6,
la section 18 dit comment la page de vérification exécute ce binaire dans un
navigateur. L'annexe B donne, pour
chaque renvoi aux notes de recherche, les sources primaires publiques.

## 0. En-tête et conventions

Les mots DOIT, NE DOIT PAS, DEVRAIT et PEUT ont le sens de la RFC 2119, comme
dans CT-1 et CT-2.

Chaque règle normative porte un identifiant **EX-<section>.<n>** (EX-6.4 :
quatrième règle de la section 6), stable, auquel le plan de tests (CT-9)
attache ses tests. Les identifiants sont numérotés dans l'ordre du texte à
l'intérieur de chaque section de premier niveau, sous-sections comprises. Une
règle ajoutée par une révision reçoit le numéro qui suit le plus grand de sa
section ; aucun numéro n'est réattribué ; une règle retirée garde son numéro,
marqué « retiré ». En version 0.1, EX-6.15, EX-9.21, EX-13.12 et EX-13.13 ont
été ajoutées par une révision, après la numérotation initiale de leur
section. Elles gardent leur numéro (règle ci-dessus) et ne sont donc pas à
leur rang dans le texte. La révision 0.2 ajoute EX-3.8, EX-4.14, EX-5.7 à
EX-5.9, EX-6.16 à EX-6.18, EX-7.2, EX-8.8, EX-8.9, EX-9.22, EX-10.16, EX-11.23 à
EX-11.25, EX-12.6, EX-13.14 à EX-13.19, EX-A.13 à EX-A.17 et V-9 ; elle
complète en place, en le disant, le texte d'EX-4.3, EX-5.2, EX-5.6, EX-6.3,
EX-6.4, EX-6.8, EX-6.13, EX-9.18, EX-10.12, EX-11.20, EX-11.21 et EX-12.4,
sans changer ce qu'elles décident pour un dossier sans la partie
`points-de-controle.json` ; aucune règle n'est retirée (section 16).
La révision 0.3 ajoute EX-4.15, EX-5.10 à EX-5.12, EX-6.19 à EX-6.21,
EX-7.3, EX-8.10, EX-8.11, EX-A.18 à EX-A.21 et V-10 ; elle complète en
place, en le disant, le texte d'EX-4.3, EX-5.2, EX-5.6, EX-6.3, EX-6.4,
EX-6.7, EX-6.8, EX-6.12, EX-6.13, EX-8.6, EX-8.9, V-3 et V-6, sans changer
ce qu'elles décident pour un dossier sans la partie
`attestation-perimetre.json`.
La révision 0.4 ajoute EX-4.16, EX-4.17, EX-5.13 à EX-5.20, EX-6.22,
EX-9.23, EX-9.24 et EX-A.22 à EX-A.24. Elle complète en place, en le disant (« Révision
0.4 : »), le texte d'EX-4.2, EX-4.3, EX-4.9, EX-4.11, EX-4.12, EX-5.4, EX-5.9, EX-6.16,
EX-8.2, EX-9.15, EX-9.18, EX-10.12, EX-11.6, EX-11.10, EX-11.12, EX-11.20,
EX-11.25, EX-A.3, EX-12.2,
EX-12.3, EX-13.1, EX-15.1 et EX-15.2, pour trancher des cas que ces règles
laissaient ouverts. Elle corrige, en le disant, six règles dont le texte
était faux ou dangereux : EX-4.13 (sept parties JSON, et non six), EX-9.10
(un `sid` qui ne désigne aucun certificat n'est plus une ancre absente quand
une ancre d'horodatage est fournie ou que le jeton porte des certificats),
EX-9.11 (borne haute des clés RSA, EX-9.23 ; clé ou algorithme hors de la
version 0, EX-9.24), EX-11.14 (type du vote) et
EX-14.1, EX-14.3 (dépendances et version de Go du binaire). Aucune règle
n'est retirée ni renumérotée (section 16).
La révision 0.6 ajoute EX-18.1 à EX-18.13, règles de la section 18,
nouvelle, numérotées dans l'ordre du texte ; elle ne modifie ni ne retire
aucune règle existante, et ne renumérote rien ; elle complète EX-8.1 d'un
renvoi à la section 18 (« Révision 0.6 : »), sans effet normatif nouveau.
La révision 0.7 n'ajoute ni ne retire aucune règle ; elle complète en place,
en le disant (« Révision 0.7 : »), le texte d'EX-14.6, EX-18.3, EX-18.4,
EX-18.6 à EX-18.9, EX-18.12 et EX-18.13 (section 16).
Le complément du 2026-11-19 (pièces d'essai) ajoute EX-6.23 à EX-6.25
(section 6.10, nouvelle) ; il complète en place, en le disant, EX-5.1,
EX-6.1, EX-6.7, EX-6.15, EX-8.4, EX-8.6, EX-14.9, EX-18.5 et EX-18.9, et les
textes de
2, 7.1, 7.2, 7.5, 8.2, 8.3, 9.7, 10.7, 11.6 et 12.4 ; aucune règle n'est
retirée ni renumérotée (section 16).
Le complément du 2026-11-23 (dossiers d'essai) ajoute EX-6.26 (section 6.10)
et EX-8.12 (section 8.6) ; il complète en place, en le disant, EX-6.7,
EX-8.4, EX-8.6, EX-8.7 et EX-18.9, et les textes de 6.10, 7.1, 7.5, 8.3 et
18 ; la décision du porteur prise ensuite le même jour (l'énoncé nomme les
pièces d'essai) complète en place EX-6.8, EX-6.16, EX-6.19, EX-6.24,
EX-9.20, EX-10.15, EX-11.22 et les textes de 6.10, 7.1 et 10.7 ; aucune
règle n'est retirée ni renumérotée (section 16). Le complément du 2026-12-27 (confiance non ancrée ; audit du 2026-12-01, constats V-1 et V-2) n'ajoute ni ne retire aucune règle ; il complète en place, en le disant, EX-6.7, EX-6.26 et EX-8.12, l'exemple de 8.5 et la table de 8.6.

Les vérifications élémentaires portent l'identifiant de leur famille :

| Famille | Contrôle servi | Définie par |
|---|---|---|
| D-, E-, C-, M-, P-, A- | index du dossier, contrôles 1, 2, 3, 6, 7 | CT-1 §11.4, reprises sans changement |
| T- | 4, jeton RFC 3161 | section 9 |
| O- | 5, preuve OpenTimestamps | section 10 |
| R- | 8, registre et certificat de commit | section 11 (R-11, ancre d'un point de contrôle du journal : révision 0.2, 11.9) |
| K- | 2, 3, 4, 5, 6 et 8 : vérifications de la partie facultative `points-de-controle.json` (révision 0.2) | CT-1 §11.4 (révision 0.3), reprises sans changement ; la section 5.4 fixe leur rattachement aux contrôles et leur effet sur le statut, les sections 9.9, 10.9 et 11.9 l'exécution de K-7, K-9 et K-8 |
| AT- | aucun statut : rangées sous les contrôles 7 (AT-1 à AT-5) et 6 (AT-6, AT-7) pour la lecture du rapport, sans effet sur leur statut ni sur le verdict ; vérifications de la partie facultative `attestation-perimetre.json` (révision 0.3) | CT-1 §11.4 (révision 0.4), reprises sans changement ; la section 5.5 fixe leur rattachement et leur absence d'effet |
| N- | fichier d'ancres et son application au dossier | section 12 |
| V- | verdict, énoncé et codes de retour | section 6.9 |

Les clés JSON sont en anglais ; les valeurs énumérées sont en français, sans
accent (`reussi`, `echoue`, `non_execute`, `ancre_absente`), comme dans CT-1.
Les encodages sont ceux de CT-1 §3 ; les instants que le vérificateur écrit
suivent EX-6.11.

« Le vérificateur » désigne toute implémentation conforme : l'implémentation
de référence JavaScript `scripts/verify/dossier.mjs` et le binaire Go de la
section 14. Elles ont la même interface (section 8) et rendent, sur les mêmes
entrées, les mêmes statuts, le même verdict et le même énoncé. C'est
l'exigence que toute implémentation conforme remplit. Le binaire n'est livré
qu'en phase 2 (section 1) ; en version 0, la seule implémentation conforme
livrée est l'implémentation de référence.

Les faits externes (normes d'horodatage, format OpenTimestamps, règles de
Bitcoin, code de noorcore, chaîne d'outils Go) viennent de quatre notes de
recherche de CT-6 (les « digests » R1 à R4), internes et non publiées,
relues le 2026-10-22 sur les sources primaires qu'elles citent. Chaque fait
porte un renvoi court : la note suivie du numéro du fait (« R1 F3.16 »,
« R2-F37 », « R3 NV7 » pour un point non vérifié de la note) ou d'une de ses
conséquences pour la conception (« R3, conséquence 6 »), un point non vérifié
numéroté de la note (« point non vérifié 5 du digest R2 »), ou la note seule
quand le passage renvoie à la note entière. L'annexe B donne, pour chaque
renvoi, l'objet du fait, les sources primaires publiques consultées et leur
date, ou signale que la note n'en cite aucune ; certaines de ces sources
figurent aussi dans le texte. Un fait tiré du code de noorcore, dépôt privé,
n'est pas recoupable publiquement. Ce qui n'a pas pu être vérifié est écrit
« non vérifié ».

La révision 0.2 cite deux notes de CT-5 (prestataires RFC 3161 et
OpenTimestamps ; points de contrôle et cohérence), relues le 2026-10-25,
écrites « CT-5 R1-Fn » et « CT-5 R2-Fn » pour les distinguer des notes R1 et
R2 de CT-5 ; l'annexe B.5 en donne les sources.

Lecture : un réviseur qui ne lit qu'une section lit la section 7 ; pour ce
qu'un point de contrôle du journal ajoute au verdict, la section 7.9.

## 1. Objet, périmètre et relations

CT-6 fixe, pour la version 0 du vérificateur :

1. ce qu'il croit et ne croit pas, et contre quels adversaires (section 3) ;
2. ses entrées : le dossier v0, trois entrées facultatives, le fichier
   d'ancres du réviseur, et leurs limites (section 4) ;
3. les huit contrôles de l'architecture, les vérifications qui les composent,
   leur ordre et leurs dépendances (section 5) ;
4. les statuts, les raisons de non-exécution, le verdict global, l'énoncé en
   une phrase et la compatibilité avec les dossiers de CT-1 (section 6) ;
5. ce que chaque verdict et chaque contrôle prouvent et ne prouvent pas
   (section 7) ;
6. la ligne de commande, les codes de retour et les deux sorties, lisible et
   JSON (section 8) ;
7. les contrôles 4, 5 et 8 (sections 9 à 11), le fichier d'ancres
   (section 12), ce que CT-4 et CT-5 doivent produire (section 13), le
   binaire (section 14), la sûreté du vérificateur (section 15), les décisions
   de l'architecture touchées (section 16), ce que la version ne couvre pas
   (section 17), la page de vérification (section 18, révision 0.6), les
   vecteurs (annexe A) et les sources des faits externes (annexe B).
8. (révision 0.2) la vérification de la partie facultative
   `points-de-controle.json` (CT-1 révision 0.3) : rattachement des
   vérifications K-1 à K-9 aux huit contrôles et leur effet sur le statut
   (section 5.4), fragment FK de l'énoncé et `facts.checkpoint` (sections 6.5,
   6.7, 8), exécution de K-7, K-9 et K-8 sur `checkpoint_hash` (sections 9.9,
   10.9, 11.9, vérification R-11), ce que le verdict prouve de nouveau
   (section 7.9), ce que CT-5 produit pour les points (section 13.4), les
   vecteurs (annexe A).
9. (révision 0.3) la vérification de la partie facultative
   `attestation-perimetre.json` (CT-1 révision 0.4, CT-7 section 7) :
   rattachement des vérifications AT-1 à AT-7 aux contrôles 7 et 6 sans
   effet sur leur statut ni sur le verdict (section 5.5), fragment FP de
   l'énoncé, `facts.perimeter` et avertissements AV-AT- (sections 6.5, 6.7,
   8), ce que le verdict ne prouve pas du périmètre (section 7.10), les
   vecteurs (annexe A).
10. (révision 0.6) la page de vérification : une page statique publique,
   servie sur une origine distincte de toute console, qui exécute dans le
   navigateur le binaire de la section 14 compilé en WebAssembly, sur des
   fichiers que l'utilisateur choisit et qui ne quittent pas son poste, et
   qui affiche octet pour octet le rapport du binaire ; la section 18 en
   fixe la confiance, l'artefact et sa construction reproductible, les
   fichiers, les entrées, l'exécution, l'origine et les en-têtes, et les
   épreuves.

Hors périmètre : la production des cinq parties réservées du dossier (CT-4
pour le registre, CT-5 pour l'horodatage et OpenTimestamps ; la section 13 dit
ce qu'elles doivent livrer) ; l'export du dossier, qui reste une fonction de
l'enregistreur (CT-2 §15.7, révision 0.8 : commande `noortrace-ctl dossier
exporter`), et que la page de vérification ne fait pas ; la décision qu'une
autorité d'horodatage est qualifiée, que le vérificateur reprend telle que le
réviseur la déclare (section 12) ; toute consultation d'un nœud Bitcoin ou d'un
nœud du registre ; les preuves d'état du registre (appartenance d'une adresse
au `CuratorSet`, non-révocation d'une clé), que noorcore ne sert pas
(`eth_getProof` absent, état historique servi sans preuve, R3 F30, F41).

Ce que la version 0 livre :

| Élément | Livré |
|---|---|
| Cette spécification ; les schémas `ancres-confiance-v0`, `rapport-verification-v0`, `entetes-bitcoin-v0`, `registre-v0` et `validateurs-v0` (`rapport-verification-v0` et `registre-v0` étendus de façon compatible par la révision 0.2 ; le vérificateur embarque aussi `point-de-controle-v0` de CT-1 révision 0.3, section 8.6) | avec CT-6 |
| L'implémentation de référence JavaScript des huit contrôles, dans `scripts/verify/dossier.mjs` (option `--ancres`) | avec CT-6 |
| Les vecteurs `spec/vecteurs/ct-6`, leurs tests et l'intégration continue | avec CT-6 |
| Le binaire Go, sa construction reproductible et sa diffusion | phase 2 du plan (section 14) |
| La page de vérification et son artefact WebAssembly (révision 0.6) | phase 2, avec le binaire (section 18) |

Relations avec les autres spécifications :

| Spécification | Ce que CT-6 en reprend | Ce que CT-6 lui fournit ou lui impose |
|---|---|---|
| CT-1 | Le dossier v0 et ses douze parties (§11.1, §11.2) ; les vingt-huit vérifications D-1 à A-4 (§11.4) ; `periodHash` (§10.2) ; `anchorFingerprint` (§10.4) ; la borne du verdict (§11.3) ; depuis la révision 0.3 de CT-1, la treizième partie facultative `points-de-controle.json`, le point de contrôle du journal, sa preuve de cohérence et les vérifications K-1 à K-9 (§10.5 à §10.9, §11.1, §11.2, §11.4) ; depuis la révision 0.4 de CT-1, la quatorzième partie facultative `attestation-perimetre.json` et les vérifications AT-1 à AT-7 (§11.1, §11.2, §11.4) | Le statut de chacun des huit contrôles, le verdict, l'énoncé. Aucune vérification de CT-1 n'est redéfinie. Les lignes de §11.2 des cinq parties réservées renvoient à CT-6, et celles de `jeton-rfc3161.der` et `preuve.ots` disent `periodHash` (section 16). La révision 0.2 fixe en un seul endroit (5.4) dans quels contrôles K-1 à K-9 comptent et leur effet sur le statut, la raison de leur non-exécution, le fragment FK de l'énoncé (EX-6.16) et ce qu'il prouve (7.9), comme CT-1 §11.3 et §11.4 le lui demandent. |
| CT-2 | La clé Ed25519 de l'enregistreur et la clé de chaîne secp256k1 sous laquelle elle est inscrite, qui signe les ancres et relaie les clôtures (§11, EX-11.13, EX-11.19) ; ce que la capture ne couvre pas (§21) | Rien de nouveau : le vérificateur contrôle ce que l'enregistreur produit. |
| CT-4 | — | Le contenu de `registre.json`, `certificat-commit.json` et `validateurs.json`, et leur capture au moment de chaque transaction (sections 11 et 13) ; depuis la révision 0.2, l'entrée de rôle `ancre_point_de_controle` pour l'ancre d'un point de contrôle du journal (11.9), avec le `docType` que CT-4 §6.4 inscrit en révision 0.3. |
| CT-5 | — | Le contenu de `jeton-rfc3161.der` et de `preuve.ots`, et le fichier d'en-têtes Bitcoin qui accompagne le dossier (sections 9, 10 et 13) ; depuis la révision 0.2, les ancres embarquées d'un point de contrôle du journal dans `points-de-controle.json` et ce qui est publié pour le réviseur (section 13.4). |
| CT-9 | — | Les identifiants EX-, T-, O-, R-, N- et V-, et les vecteurs `spec/vecteurs/ct-6` (annexe A). |
| CT-7 | (révision 0.3) L'attestation de périmètre, son condensé `D_P` et sa signature EIP-191 (section 7) ; la règle selon laquelle le périmètre est déclaré, jamais prouvé (EX-7.1) | Le rattachement des AT- sans effet sur le verdict (5.5), le fragment FP (EX-6.19), `facts.perimeter` (EX-6.20) |

## 2. Terminologie

Les termes de CT-1 §2 (journal, événement, pièce, référence, période,
manifeste, racine, chemin d'audit, dossier, approbateur, JCS) et ceux de
CT-2 §2 (enregistreur, signataire, clé de chaîne) gardent leur sens. S'y
ajoutent :

| Terme | Définition |
|---|---|
| Vérificateur | Programme hors ligne qui lit un dossier et rend un verdict (section 0). |
| Réviseur | La personne qui vérifie : auditeur, régulateur, juge, client. Il choisit ses ancres de confiance et lit l'énoncé. |
| Exploitant | (révision 0.2) Celui qui fait fonctionner l'enregistreur et ses composants (ancrage, serveur d'horodatage interne) pour le compte du client : l'« opérateur » de 3.4 quand il agit sur l'enregistreur. Il tient la configuration, et, pour un serveur interne, sa clé et son horloge (CT-5 §7). |
| Exportateur | Celui qui assemble le dossier et ses entrées à part, en pratique le client, avec l'enregistreur (CT-2) et les outils de CT-4 et CT-5. Le vérificateur ne le croit pas. |
| Ancre de confiance | Donnée que le vérificateur tient pour vraie sans la vérifier : certificat d'une autorité d'horodatage, point de contrôle Bitcoin, identifiant de chaîne, adresse de contrat et jeu de validateurs du registre, clé publique d'enregistreur. |
| Fichier d'ancres | Le fichier JSON où le réviseur écrit ses ancres de confiance (schéma `ancres-confiance-v0`, section 12). |
| Déclaratif | Se dit d'une valeur qui vient du dossier ou d'une entrée à part : le vérificateur la contrôle par calcul, il ne la croit pas. |
| Exploitable | (révision 0.4) Se dit d'une partie JSON du dossier déclarée présente, lue dans sa limite de taille comme un fichier ordinaire (EX-4.17), qui est du JSON au sens d'EX-4.16, dont la racine est un objet et qui a une forme canonique (CT-1 §4). Une partie exploitable peut enfreindre son schéma : les vérifications qui lisent ses champs bien typés s'exécutent. « Exploitable » suivi d'une vérification entre parenthèses (« `manifeste.json` exploitable (P-1) », « `cles.json` exploitable (E-8) », « `evenement.json` exploitable (E-1, E-2) ») exige en outre que cette vérification, ou sa première partie pour E-8, ait réussi (EX-5.13). |
| De confiance | Se dit d'une valeur qui vient du fichier d'ancres. |
| Contrôle | L'un des huit contrôles numérotés de l'architecture, de 1 à 8. |
| Vérification | Règle élémentaire identifiée (E-7, T-2, R-5…), qui sert un ou deux contrôles. |
| Statut | Résultat d'une vérification ou d'un contrôle : `reussi`, `echoue` ou `non_execute`. |
| Raison | Motif d'un statut `non_execute`, pris dans la liste fermée de la section 6.2. |
| Raison admise | Raison qui n'empêche pas un verdict `valide`. |
| Verdict | `valide`, `invalide` ou `incomplet` (section 6.4), ou aucun verdict quand l'entrée est inutilisable (code 2). |
| Énoncé | Phrase, en français et en anglais, qui dit ce que le verdict établit et ce qu'il n'établit pas (section 6.5). |
| Avertissement | Signal `AV-…` des sections 9 à 11 (par exemple AV-O-3, réseau d'essai) et, depuis le complément du 2026-11-19, de la section 6.10 : il n'est jamais un échec et ne change aucun statut. Un avertissement de pièce d'essai qui vise un contrôle exigé par `--exiger` rend toutefois le verdict `incomplet` (EX-6.25). |
| Pièce d'essai | (complément du 2026-11-19) Pièce que les données désignent comme d'essai par une valeur exacte fixée en 6.10 (EX-6.23) : réseau `regtest`, certificat d'une autorité d'horodatage, identifiant de chaîne, clé d'enregistreur ou de chaîne, adresse d'approbateur. Un contrôle réussi dont ce qu'il établit repose sur une pièce d'essai est sans valeur de preuve (EX-6.25). |
| Borne | Mention, exigée par CT-1 §11.3, des contrôles non exécutés qui limitent le verdict (section 6.6). |
| `periodHash` | SHA-256 des octets « noortrace/manifeste/v0\n » suivis de la forme canonique du manifeste (CT-1 §10.2). Les trois ancres portent sur lui : il engage la racine, les bornes de la période, la continuité avec la période précédente (`prev_period_hash`), le journal et la clé de l'enregistreur, alors qu'horodater la racine seule n'engagerait que la racine (section 16). |
| Autorité d'horodatage | Prestataire qui signe un jeton RFC 3161 (en anglais : TSA). |
| Unité d'horodatage | Le serveur de l'autorité d'horodatage qui signe le jeton (en anglais : TSU). Son certificat est le certificat signataire du jeton (section 9). |
| Unité épinglée | Unité d'horodatage que le fichier d'ancres désigne directement comme autorité : le certificat qu'il donne pour cette autorité est celui de l'unité, et non celui d'une AC au-dessus d'elle. Quand T-7 retient cette autorité (EX-9.13, chemin retenu), le chemin se réduit à ce certificat, dont les dates sont comparées à `genTime`. |
| Jeton | Le jeton d'horodatage RFC 3161 contenu dans `jeton-rfc3161.der`. |
| Attestation en attente | Dans une preuve OpenTimestamps, la promesse d'un calendrier, pas encore reliée à un bloc Bitcoin (R2-F20). |
| Point de contrôle Bitcoin | En-tête Bitcoin (réseau, hauteur, hachage) que le réviseur tient pour authentique ; la chaîne d'en-têtes fournie doit s'y rattacher, et sa preuve de travail est recalculée au-dessus de lui (EX-10.9). Dans les sections 3 à 7, 10 et 12 écrites avant la révision 0.2, « point de contrôle » sans qualificatif désigne cet en-tête (« point de contrôle du réviseur ») ; le texte de la révision 0.2 écrit toujours « point de contrôle Bitcoin » ou « point de contrôle du journal ». |
| Point de contrôle du journal | (révision 0.2) Tête signée de l'arbre de Merkle de la période en cours, produite par l'enregistreur à cadence courte (CT-1 §10.5) : racine des `tree_size` premières feuilles, `last_seq`, `last_hash`, `checkpoint_ts`, chaînage au point précédent, signature ; son empreinte `checkpointHash` (CT-1 §10.6) reçoit les ancres de CT-5. Un dossier en porte au plus un, dans la partie facultative `points-de-controle.json` (CT-1 §11.2). |
| Point couvrant | (révision 0.2) Le point de contrôle du journal que porte le dossier : un point dont `tree_size` est strictement supérieur à l'indice de feuille de l'événement prouvé, choisi par l'exportateur (CT-1 §11.2, CT-5 §10) ; K-4 vérifie la couverture, K-5 que son arbre est un préfixe de celui du manifeste. |
| Fenêtre de réécriture | (révision 0.2) Pour un événement de `ts = t_e`, `W = T − t_e`, `T` étant le plus précoce des instants prouvés par une ancre qui date et qui engage l'événement : `genTime` plus la précision d'un jeton RFC 3161, celui du point (K-7) ou celui de la clôture (contrôle 4) (CT-1 §10.9). Une ancre au registre ne fournit pas de `T` : elle ordonne sans dater. La création d'un bloc Bitcoin termine aussi la fenêtre (K-9, contrôle 5), sans que son instant soit prouvé ; elle ne fournit pas non plus de `T`. Le vérificateur ne mesure pas `W` dans l'absolu : il énonce `T` (fragment FK) et rapporte `T − t_e` pour cet événement (`facts.checkpoint.rewrite_window_ms`). |
| Attestation de périmètre | (révision 0.3) Déclaration du périmètre de capture, signée en EIP-191 par des membres du jeu d'approbateurs de l'organisation (CT-7 section 7), jointe au dossier par la partie facultative `attestation-perimetre.json` (CT-1 §11.2). Le vérificateur établit qui l'a signée et où elle est inscrite ; jamais que le périmètre est exact. |
| Attestation retenue | (révision 0.3) Attestation dont AT-1 à AT-5 réussissent et dont AT-6 réussit ou n'est pas exécutée faute d'inscription (`partie_absente`) ou faute d'une clé reliée à l'événement prouvé (`ancre_absente`) ; AT-7 n'y entre pas. Elle donne le fragment FP, qui dit sans inscription reliée que ni sa date ni son rang ne sont établis, et `facts.perimeter` (EX-6.19, EX-6.20). Une attestation non retenue est signalée par AV-AT-1. |
| Confirmations | Nombre d'en-têtes de la chaîne fournie depuis le bloc attesté, lui compris, jusqu'au dernier : t − h + 1 (EX-10.10). |
| Registre | L'instance dédiée de noorcore qui porte `PeriodRegistry`, `AttestationRegistry` et `RecorderRegistry` (architecture, « Instance dédiée »). |
| Certificat de commit | La proposition signée et au moins un quorum de precommits signés qui ont décidé un bloc du registre, servis par `noor_getCommitCertificate` (`scripts/verify/README.md`). |
| Jeu de validateurs | Identifiants et clés publiques des validateurs du registre ; son hachage est le `valsetHash` des certificats (R3 F14). |
| Quorum | `⌊(N + f) / 2⌋ + 1` signataires distincts parmi N validateurs, avec `f = ⌊(N − 1) / 3⌋` : 3 sur 4 (R3 F15). |
| Dossier CT-1 | Dossier v0 dont les cinq parties réservées sont absentes avec la raison « hors périmètre CT-1 » (vecteurs `spec/vecteurs/ct-1/dossiers`). |
| Entrée à part | Entrée de la ligne de commande qui n'est pas une partie du dossier : en-têtes Bitcoin, pièces, second manifeste (section 4.3). |

## 3. Modèle de confiance

### 3.1 Ce que le vérificateur croit

Le calcul du vérificateur tient pour vrais trois éléments, et rien d'autre
(ce que son résultat signifie suppose en outre ce que dit le paragraphe qui
suit la liste) :

1. **son propre code**, à la version qu'il annonce, avec les schémas de cette
   version. Un réviseur qui ne veut pas croire le binaire le reconstruit et
   compare les octets (section 14), ou relit l'implémentation de référence ;
2. **les primitives cryptographiques** qu'il emploie : SHA-256, Keccak-256,
   Ed25519, ECDSA sur secp256k1, et les algorithmes de signature de
   certificats que la section 9 admet (hypothèses H1 et H2, section 3.5) ;
3. **le fichier d'ancres du réviseur** : les autorités d'horodatage qu'il
   accepte et le statut qu'il leur déclare, le point de contrôle Bitcoin et
   les règles de la chaîne d'en-têtes, l'identifiant de la chaîne du registre,
   les adresses de ses contrats et ses jeux de validateurs avec leurs hauteurs
   de validité, et, s'il les connaît par une autre voie que le registre
   (procès-verbal d'inscription, cérémonie des clés), les clés publiques des
   enregistreurs et leurs clés de chaîne.

Ce que le résultat signifie suppose en outre les hypothèses de 3.5 sur le
monde extérieur : l'autorité d'horodatage (H4), les mineurs (H5), les
validateurs (H6) et le code des contrats (H7). Le vérificateur ne les
contrôle pas. Cette spécification les énonce, et la section 7.8 les
rappelle. Le sens du contrôle 8 suppose aussi que ses règles de calcul,
tirées du code privé de noorcore, sont celles du registre (7.8). Pour le
réviseur, en version 0, croire « son propre code » veut dire croire
l'implémentation de référence, la bibliothèque `ethers` qu'elle importe
(Keccak-256 et signatures secp256k1) et l'environnement Node qui l'exécute,
que cette spécification n'épingle pas (7.8). Un fait externe que l'annexe B
dit non recoupable repose sur la note, R1 à R4, qui le rapporte. La
section 7.8 donne la liste complète de ce qu'un réviseur doit croire.

**EX-3.1** Le vérificateur NE DOIT fonder un statut `reussi` que sur des
calculs faits à partir des entrées de la section 4 et sur les trois éléments
ci-dessus.

**EX-3.2** Le vérificateur NE DOIT PAS lire l'horloge du système pour décider
d'un statut. Toute validité dans le temps se juge à un instant tiré des pièces
(par exemple `genTime` du jeton pour la chaîne de certificats, section 9). Le
verdict est donc le même quel que soit le jour de la vérification, à version
égale du vérificateur et du fichier d'ancres.

**EX-3.3** Le vérificateur NE DOIT ouvrir aucune connexion réseau, ne résoudre
aucun nom et ne consulter aucun magasin de certificats du système
d'exploitation. Les racines de toute validation de certificats sont
construites uniquement depuis le fichier d'ancres. Motif : en Go,
`x509.Certificate.Verify` appelé avec des racines nulles ou issues de
`SystemCertPool` délègue, sous Windows et macOS, au vérificateur de la
plate-forme, qui peut aller chercher des certificats sur le réseau, et lit
`/etc/ssl/certs` sous Linux (R4 F2.02 à F2.06, F2.09 ;
https://pkg.go.dev/crypto/x509). La section 14 dit comment l'absence de
réseau est prouvée.

**EX-3.4** Le vérificateur NE DOIT jamais tirer une ancre du dossier ni d'une
entrée à part. Un certificat embarqué dans le jeton, un jeu de validateurs de
`validateurs.json`, une adresse de contrat de `registre.json` restent
déclaratifs, même quand ils sont identiques à une ancre : leur égalité avec
l'ancre est une vérification, pas une source.

**EX-3.5** Le vérificateur NE DOIT croire aucune affirmation d'un nœud
recopiée dans le dossier : `canonical.matchesCertificate`,
`validatorSetMatchesCertificate`, `quorum`, `validatorSet` et les champs
décodés de la réponse de `noor_getCommitCertificate` sont ignorés ; seules
comptent les lignes brutes signées et les champs d'identité du certificat
(`scripts/verify/README.md` ; R3 F20, F22).

### 3.2 Ce que le vérificateur ne croit pas

Tout ce qui vient du dossier et des entrées à part est déclaratif, sans
exception :

- l'index `dossier.json` : ses SHA-256 n'établissent que la cohérence entre
  l'index et les fichiers, car l'index n'est pas signé ;
- les événements, et en particulier leur `ts`, leurs `effects`, leur
  `delegation` et leur `intent` : ce sont des déclarations de l'enregistreur ;
- `cles.json` : clés publiques, périodes de validité et `source` annoncées ;
- `approbations.json` : jeu d'approbateurs, seuil et `source` annoncés ;
- le jeton, ses certificats embarqués et ses informations de révocation, tant
  que sa chaîne n'est pas rattachée à une autorité du fichier d'ancres ;
- la preuve `.ots` et les en-têtes Bitcoin, tant qu'ils ne sont pas rattachés
  au point de contrôle par O-5 (chaînage des en-têtes, preuve de travail
  recalculée au-dessus du point de contrôle, EX-10.9) ;
- `registre.json`, `certificat-commit.json` et `validateurs.json`, tant que
  les blocs ne sont pas rattachés au jeu de validateurs du fichier d'ancres ;
- les pièces fournies à part et le second manifeste ;
- (révision 0.2) la partie `points-de-controle.json` : le point de contrôle du
  journal, son `checkpoint_ts`, sa preuve de cohérence et ses ancres embarquées
  (jeton, preuve `.ots`, référence au registre), tant que K-7, K-9 et K-8 ne
  les ont pas rattachées au fichier d'ancres ; `checkpoint_ts` reste
  déclaratif même alors (CT-1 §10.5).
- (révision 0.3) la partie `attestation-perimetre.json` : l'attestation, son
  condensé, ses signatures, le jeu d'approbateurs qu'elle déclare et
  l'événement d'inscription ; même quand AT-1 à AT-7 réussissent, le
  périmètre qu'elle décrit reste une déclaration de ses signataires (CT-7
  EX-7.1).

Le vérificateur ne consulte pas non plus l'horloge du système (EX-3.2), le
réseau ni les magasins de certificats du système (EX-3.3).

### 3.3 Déclaratif et de confiance, contrôle par contrôle

| Contrôle | Vient du dossier ou d'une entrée à part (déclaratif) | Vient du fichier d'ancres (de confiance) | Établi par le calcul |
|---|---|---|---|
| 1 | `evenement.json`, événements de `voisins.json` et `approbations.json`, pièces | — | Forme et hachage de chaque événement. |
| 2 | `voisins.json` | — | Chaînage par hachages recalculés. |
| 3 | `chemin.json`, `manifeste.json`, `manifeste.sig`, second manifeste | — | Inclusion dans la racine ; `periodHash`. |
| 4 | `jeton-rfc3161.der` et ses certificats | Autorités d'horodatage, politiques admises, statut qualifié déclaré, déclarations de non-révocation ; les intermédiaires et les CRL que le fichier fournit sont vérifiés, non crus, sauf une CRL complète (ni delta ni à `issuingDistributionPoint` critique) qui liste le certificat de l'autorité retenue par T-7. Celle-là est prise sans vérification de signature, parce qu'elle ne peut que retirer la confiance (EX-9.16, section 12.1) | `periodHash` existait au plus tard à l'instant du jeton, selon une autorité du fichier d'ancres. |
| 5 | `preuve.ots`, en-têtes Bitcoin | Réseau, point de contrôle, profondeur minimale (`min_confirmations`) | `periodHash` existait avant la création d'un bloc rattaché au point de contrôle par la chaîne d'en-têtes fournie, preuve de travail recalculée au-dessus du point de contrôle. |
| 6 | `cles.json`, signatures | Clés publiques d'enregistreurs, si le réviseur en fournit (N-3) | La clé nommée a signé ; elle est la clé du fichier d'ancres si celui-ci en donne une sous les mêmes `org_id`, `journal_id` et `key_id` (N-3, EX-12.4). Une clé dont le `key_id` est absent du fichier d'ancres n'est pas comparée, même si le fichier donne d'autres clés pour ce journal (EX-6.14, 7.2). |
| 7 | `approbations.json`, signatures | Aucune ancre d'approbateurs en version 0 | Les adresses nommées ont signé, au seuil déclaré ; pour une demande expirée, aucune signature n'est attachée. |
| 8 | `registre.json`, `certificat-commit.json`, `validateurs.json` | Identifiant de chaîne, adresses des contrats, jeux de validateurs et hauteurs de validité ; clés de chaîne des enregistreurs, si le réviseur en fournit (N-4) | Un quorum du jeu du fichier d'ancres a signé les blocs où les contrats du fichier d'ancres ont émis la clôture et l'ancre de `periodHash` ; l'émetteur de l'ancre est la clé de chaîne du fichier d'ancres si celui-ci en donne une pour la clé du manifeste, sous les mêmes `org_id`, `journal_id` et `key_id` (N-4, EX-12.5). |
| K- (partie `points-de-controle.json`, révision 0.2) | `points-de-controle.json` : point de contrôle du journal, `checkpoint_hash`, preuve de cohérence, jeton, preuve `.ots`, référence au registre ; entrée `ancre_point_de_controle` de `registre.json` | Les mêmes ancres que les contrôles 4, 5, 6 et 8 (autorités d'horodatage, `bitcoin`, `registry`, `recorders`) ; aucune ancre nouvelle (EX-12.6) | Le point couvre l'événement et son arbre est un préfixe de celui du manifeste (K-4, K-5) ; `checkpointHash` recalculé et signé par la clé déclarée (K-2, K-3) ; `checkpointHash` existait au plus tard à l'instant du jeton du point selon une autorité du fichier d'ancres (K-7), avant un bloc Bitcoin (K-9), et son ancre a été émise au registre dans un bloc certifié (K-8, R-11), chacune sous les hypothèses du contrôle qu'elle sert. |
| AT- (partie `attestation-perimetre.json`, révision 0.3) | l'attestation signée, `approver_set`, l'inscription et son document de politique | aucune ancre (pas d'ancre d'approbateurs en version 0) | Des adresses du jeu déclaré, en nombre au moins égal à son seuil, ont signé ce texte ; il nomme l'organisation et le journal de l'événement et sa validité couvre son `ts` déclaré ; avec l'inscription, il est porté par l'ensemble de politique d'un événement signé de rang au plus celui de l'événement prouvé. Jamais : que le périmètre est exact. |

**EX-3.6** Le rapport DOIT dire d'où viennent les clés du contrôle 6
(`dossier`, `ancres` ou `registre`, clé par clé quand elles diffèrent) et le
jeu d'approbateurs du contrôle 7 (toujours `dossier` en version 0, qui n'a ni
ancre d'approbateurs ni comparaison avec le registre), et l'énoncé DOIT le
répéter (section 6.5). Une valeur déclarative n'est jamais présentée comme de
confiance.

**EX-3.7** Une différence entre une valeur du dossier et l'ancre
correspondante (clé publique d'enregistreur, adresse de contrat, identifiant
de chaîne, hachage du jeu de validateurs) est un échec de la vérification qui
les compare, et rend le dossier invalide. Pour une clé d'enregistreur,
l'ancre correspondante est celle de même `org_id`, `journal_id` et `key_id`
(EX-12.4). Une non-conformité du fichier
d'ancres lui-même (format, cohérence interne) rend l'entrée inutilisable
(code 2) : le fichier d'ancres n'est pas une pièce du dossier, et son défaut
n'est pas une affirmation sur le dossier.

**EX-3.8** (révision 0.2) Les ancres embarquées dans `points-de-controle.json`
sont des pièces du dossier, déclaratives (EX-3.4) : elles sont vérifiées avec
les ancres du réviseur et jamais crues. Un jeton d'un serveur d'horodatage
interne (CT-5 §7) n'est accepté par K-7 que si le réviseur a placé son
autorité dans `tsa_authorities` ; l'énoncé la nomme par le `name` du fichier
d'ancres et ne dit « qualifié » que si le réviseur l'a déclaré (T-11 sur le
jeton du point, EX-9.22). Le vérificateur ne tire du point aucune date : seule
la contresignature extérieure date le point (CT-1 §10.9), et `checkpoint_ts`
n'entre que dans des comparaisons entre valeurs déclarées (K-4).

### 3.4 Adversaires considérés

| Adversaire | Ce qu'on lui suppose | Ce qu'un verdict valide aux huit contrôles réussis l'empêche de faire passer | Ce qu'il peut encore faire |
|---|---|---|---|
| **Opérateur** : le client qui exploite l'agent et l'enregistreur, et qui exporte le dossier | Il lit et réécrit le journal, le dossier et les entrées à part. Selon la classe de garde, c'est-à-dire selon où et comment la clé de l'enregistreur est gardée (CT-2 §11.2), il peut en disposer (classes C et D). Dans les classes A et B, il ne peut pas l'exporter, mais il garde l'usage du signataire que son enregistreur emploie (CT-2 EX-11.4, §11.5). | Sans la clé de l'enregistreur ni l'usage de son signataire : un événement, un voisin, un chemin ou un manifeste modifié (contrôles 1, 2, 3, 6). Avec l'une ou l'autre : seulement une autre version de la période présentée après l'instant du jeton et la création du bloc Bitcoin (4, 5), ou, sous H7 et H6, après l'inscription de sa clôture au registre (8). Avant ces instants, rien ne l'empêche de réécrire et de signer de nouveau toute la période. Dans les deux cas : une signature d'approbateur substituée (7). Pour le contrôle 8, la protection contre une autre version inscrite après la première ne vient pas d'un calcul du vérificateur. Il ne compare pas deux clôtures, ne prouve pas qu'il n'en existe qu'une et ne tire aucune date du registre (7.2, 11.8). Elle vient des conditions d'émission de `PeriodSubmitted` par le contrat : refus d'un doublon et d'une période qui ne suit pas la dernière inscrite du journal, seuil des approbateurs (R3 F36). Elle repose donc sur H7, non vérifiée, et sur H6. Sans H7, une autre version inscrite plus tard passerait le contrôle 8 avec sa propre clôture, dans un bloc plus haut, et seul celui qui connaît la première clôture verrait le conflit. | Fabriquer un journal faux avant la clôture de la période et le faire horodater tel quel ; ne pas journaliser un acte ; choisir les voisins et les pièces qu'il exporte ; ne pas produire un dossier défavorable ; joindre une approbation authentique à un autre appel du même journal (7.2 : les approbateurs signent la demande, non l'appel ; complément du 2026-11-16). |
| **Fournisseur NOORTRACE** : il exploite le registre et publie le vérificateur | Il sert ce qu'il veut par le RPC du registre ; il contrôle les validateurs qu'il opère ; il publie le binaire. | Un reçu, un bloc ou un certificat que le quorum du jeu du fichier d'ancres n'a pas signé (8), tant qu'il contrôle moins d'un quorum ; toute altération des données des contrôles 1 à 7, qu'il ne fournit pas. Exception : la provenance « inscrite au registre » d'une clé vient du contrôle 8 et ne tient contre lui que s'il contrôle moins d'un quorum, sous H7. Pour le code qui exécute les contrôles : un binaire différent du code publié, si le réviseur le reconstruit (section 14, à partir de la phase 2) ; en version 0, une implémentation de référence altérée, si le réviseur relit celle qu'il exécute (3.1, 7.8). | S'il contrôle au moins un quorum des validateurs du jeu, faire passer de faux blocs du registre : le contrôle 8 ne prouve alors rien contre lui. C'est pourquoi aucune date n'est tirée du registre (section 7). Si le réviseur reprend ses adresses de contrats sans les recouper, désigner un contrat qui émet ce qu'il veut (H3, H7 ; section 12.5). En version 0, aucun binaire n'est livré : la parade à un vérificateur altéré est de relire l'implémentation de référence, qu'il publie aussi, en croyant l'environnement Node et la bibliothèque `ethers` (3.1, 7.8). Les règles de calcul du contrôle 8 viennent du code privé de noorcore et d'expériences sur le réseau de développement : un réviseur sans accès à ce code les tient du fournisseur NOORTRACE (7.8). Les adresses de contrats, l'identifiant de chaîne et les jeux de validateurs qu'il publie (EX-13.11) reposent sur lui s'ils ne sont pas recoupés (12.5). Sans relecture ni recoupement, la confiance du réviseur repose sur lui par ces voies. |
| **Enregistreur compromis** : un attaquant détient sa clé Ed25519, sa clé de chaîne, ou les deux | Il signe ce qu'il veut sous ces clés. | La réécriture d'une période déjà horodatée (4, 5) ; celle d'une période déjà inscrite au registre, sous H7 et H6 seulement (le contrat refuse une seconde clôture, R3 F36 ; voir la ligne « Opérateur »). | Signer de faux événements dans la période en cours, avant son horodatage : la fenêtre est la période, une heure, plus le délai d'obtention du jeton (CT-2 EX-11.17). |
| **Autorité d'horodatage** malhonnête ou compromise | Elle signe n'importe quel `genTime`. | Un jeton sur une autre donnée que `periodHash` (4) ; un jeton d'une autorité que le réviseur n'a pas choisie (4). | Antidater ou postdater un jeton. Seul le contrôle 5 donne une borne de temps indépendante d'elle. |
| **Validateurs minoritaires** : au plus f = ⌊(N − 1)/3⌋ validateurs du jeu du fichier d'ancres | Ils signent n'importe quoi. | Un certificat de commit sans le quorum (8). | Rien de plus, sous l'hypothèse H6 (section 3.5). |
| **Fournisseur d'en-têtes Bitcoin** : l'exportateur, ou un mineur | Il fournit les en-têtes qu'il veut. | Un en-tête sans la preuve de travail exigée, ou non rattaché au point de contrôle (5). | Miner lui-même, au-dessus du point de contrôle, autant de blocs que la chaîne fournie en contient, s'il en a la puissance ; sur un réseau d'essai, c'est immédiat (hypothèse H5). |

Révision 0.2. Un point de contrôle du journal vérifié (section 5.4) ne change
rien aux lignes ci-dessus, sauf pour l'opérateur et l'enregistreur compromis :
ce qu'un verdict les empêche de faire passer est alors borné à l'instant du
jeton du point couvrant, non plus seulement à celui du jeton de la clôture.
Une autre version de l'événement présentée après l'instant du jeton du point
(K-7), après la création du bloc Bitcoin qui atteste le point (K-9) ou, sous
H6 et H7, après l'inclusion de l'ancre du point (K-8, R-11) ne passe plus avec
cette partie : la racine, `last_hash` ou `prev_checkpoint_hash` du point
changeraient, donc `checkpointHash`, que les ancres ne portent plus (CT-1
§10.9). Avant cet instant, rien ne l'empêche de réécrire et de signer de
nouveau les événements que le point engage et le point lui-même. Ce qu'il
peut encore faire : réécrire tout ce qui suit le dernier point ancré ; arrêter
la production ou l'ancrage des points, ce qu'un dossier isolé ne montre pas (la
série se contrôle hors du vérificateur, CT-1 §10.9, CT-5 §10) ; choisir, parmi
les points qu'il détient, celui qu'il embarque, pourvu qu'il couvre l'événement
(K-4) : la borne énoncée est celle de ce point, et le réviseur ne sait pas s'il
en existait un plus précoce (7.9).

Révision 0.3. Une attestation de périmètre ne change rien à cette table :
elle n'empêche aucun adversaire de faire passer quoi que ce soit. Elle
ajoute ce que l'opérateur **déclare** du périmètre ; un opérateur qui
déclare faux le fait sous la signature de ses approbateurs, et le rapport
le dit « déclaré, non prouvé » (CT-7 MN-78). Ce qu'il peut encore faire :
ne joindre aucune attestation, ou en joindre une sans inscription
(CT-7 MN-85) ; le rapport le montre par l'absence de FP ou de sa clause
d'inscription.

### 3.5 Hypothèses

Les phrases de la section 7 sont vraies sous ces hypothèses ; si l'une tombe,
ce qui en dépend tombe avec elle.

| H | Hypothèse | Contrôles qui en dépendent | Source ou état |
|---|---|---|---|
| H1 | SHA-256 et Keccak-256 résistent aux collisions et aux secondes préimages. | tous | — |
| H2 | Ed25519, ECDSA sur secp256k1 et les signatures de certificats admises ne se forgent pas sans la clé privée. | 3, 4, 6, 7, 8 | — |
| H3 | Le fichier d'ancres dit vrai : chaque autorité, point de contrôle, adresse, jeu de validateurs et clé qu'il contient est bien celui que le réviseur croit ; chaque autorité d'horodatage était digne de confiance à l'instant `genTime` des jetons qu'on lui rattache (certificat dans ses dates, non révoqué, statut déclaré exact), ce que le vérificateur ne contrôle pas, sauf la révocation de son certificat quand une CRL du fichier d'ancres la porte (EX-9.16), et ses dates quand l'autorité est l'unité épinglée elle-même, dont les dates sont contrôlées comme celles du certificat signataire (EX-9.13). | 4, 5, 6, 8 | section 12 |
| H4 | L'autorité d'horodatage n'a pas signé un `genTime` faux, et sa clé n'était pas compromise à `genTime`. | 4 | RFC 3161 §4 (R1 F1.21), https://www.rfc-editor.org/rfc/rfc3161.txt |
| H5 | Aucun adversaire n'a pu miner, au-dessus du point de contrôle, autant de blocs que la chaîne fournie en contient. Sur un réseau d'essai, cette hypothèse ne tient pas. | 5 | livre blanc Bitcoin §11 (R2-F57), https://bitcoin.org/bitcoin.pdf |
| H6 | Au plus f validateurs du jeu du fichier d'ancres sont fautifs, avec N ≥ 3f + 1. | 8 | Énoncée par le commentaire de `core/consensus/quorum.go:3-12` de noorcore (R3 NV2 ; formule du quorum, R3 F15) ; la propriété de sûreté n'a pas été relue dans une source primaire du protocole : non vérifié (R3 NV2). Les règles de calcul du contrôle 8 (énumérées en 7.8) sont tirées du code de noorcore et d'expériences sur le réseau de développement (annexe B.3). |
| H7 | Le code déployé aux adresses de contrats du fichier d'ancres est celui de `contracts/` (`PeriodRegistry`, `AttestationRegistry`, `RecorderRegistry`). | 8, pour le sens que l'énoncé donne aux journaux émis par les contrats, y compris la provenance « inscrite au registre » (F2) et la mention « clé de chaîne inscrite au bloc … » (R-10) | Non vérifié (R3 NV7). |

La révision 0.2 n'ajoute aucune hypothèse : H3 et H4 valent pour l'autorité
qui contresigne un point de contrôle du journal (K-7), H5 pour sa preuve
OpenTimestamps (K-9), H6 et H7 pour son ancre au registre (K-8, R-11), H1 et
H2 pour sa signature et sa preuve de cohérence (K-2, K-3, K-5).

La révision 0.3 n'ajoute aucune hypothèse : H1 et H2 valent pour le
condensé et les signatures de l'attestation (AT-2, AT-3) et pour la
signature de l'événement d'inscription (AT-6). Le jeu d'approbateurs
d'AT-4 est déclaratif, sans hypothèse qui le rende de confiance.

## 4. Entrées

### 4.1 Vue d'ensemble

| Entrée | Option (section 8.2) | Fournie par | Nature | Sans elle |
|---|---|---|---|---|
| Dossier v0, un répertoire | argument | exportateur | déclarative | rien n'est vérifié (code 2) |
| En-têtes Bitcoin | `--entetes-bitcoin` | exportateur (CT-5) ou réviseur | déclarative | contrôle 5 non exécuté, raison `partie_absente`, si `preuve.ots` porte une attestation Bitcoin |
| Pièces fournies à part | `--pieces` | client | déclaratives | E-6 ne vérifie que les valeurs en ligne |
| Second manifeste | `--second-manifeste` | exportateur | déclaratif | P-5 sans la continuité de CT-1 §10.3 |
| Fichier d'ancres | `--ancres` | réviseur | de confiance | vérifications qui exigent une ancre non exécutées, raison `ancre_absente` |

### 4.2 Le dossier v0

Le dossier est celui de CT-1 §11 : un répertoire, son index `dossier.json`,
douze parties toujours déclarées dans l'ordre de CT-1 §11.1, chacune présente
avec son SHA-256 ou absente avec une raison, et, depuis la révision 0.3 de
CT-1, une treizième partie facultative (`points_de_controle`), déclarée en
treizième position quand l'exportateur la connaît, présente ou absente avec
une raison (EX-4.14). CT-6 ne change ni la version
(`0`), ni les noms, ni l'ordre des parties ; il fixe le contenu des cinq
parties réservées :

| Partie | Fichier | Contenu | Contrôle | Format |
|---|---|---|---|---|
| `jeton_rfc3161` | `jeton-rfc3161.der` | jeton RFC 3161 dont l'empreinte horodatée est `periodHash` | 4 | section 9 |
| `preuve_ots` | `preuve.ots` | preuve OpenTimestamps au format officiel, dont l'empreinte de fichier est `periodHash` | 5 | section 10 |
| `registre` | `registre.json` | en-têtes de blocs, reçus, index et journaux des transactions du registre | 8 | section 11 |
| `certificat_commit` | `certificat-commit.json` | un certificat de commit par bloc que cite `registre.json` | 8 | section 11 |
| `validateurs` | `validateurs.json` | jeu de validateurs déclaré par l'exportateur ; facultative, elle ne sert qu'au contrôle de cohérence R-3 | 8 | section 11 |
| `points_de_controle` (révision 0.2) | `points-de-controle.json` | treizième partie, facultative (CT-1 §11.1, §11.2) : le point de contrôle du journal qui couvre l'événement, son `checkpoint_hash`, sa preuve de cohérence vers le manifeste et ses ancres embarquées en base64 (jeton RFC 3161, référence au registre, preuve OpenTimestamps) ; requise par aucun contrôle | 2, 3, 4, 5, 6, 8 (K-1 à K-9, section 5.4) | CT-1 §11.2 ; sections 5.4, 9.9, 10.9, 11.9 |
| `attestation_perimetre` (révision 0.3) | `attestation-perimetre.json` | quatorzième partie, facultative (CT-1 §11.1, §11.2), déclarée seulement après la treizième : l'attestation de périmètre signée, le jeu d'approbateurs déclaré et l'inscription facultative ; requise par aucun contrôle | aucun statut ; rangée sous 7 et 6 (AT-1 à AT-7, section 5.5) | CT-1 §11.2 ; CT-7 section 7 |

**EX-4.1** Le vérificateur lit un seul dossier par exécution. Il ignore les
fichiers du répertoire que `dossier.json` ne déclare pas (CT-1 §11.1) et n'en
tire rien, pas même une ancre.

**EX-4.2** Une partie réservée présente DOIT être vérifiée : D-2 contrôle son
SHA-256, et les vérifications de son contrôle s'exécutent (sections 9 à 11).
Un vérificateur conforme à CT-6 NE DOIT PAS ignorer une partie présente.
Révision 0.4 : une implémentation qui ne sait pas encore exécuter les
vérifications d'une partie présente (réservée, ou facultative avec ses K- ou
AT-) NE DOIT PAS rendre de verdict pour ce dossier, ni inventer une raison
hors de la liste fermée de 6.2 : elle rend le code 2, type `erreur_interne`
(EX-8.4), avec un message qui nomme la partie. Un rapport qui porterait une
raison hors liste ne suivrait pas le schéma du rapport (EX-8.5), et un
verdict qui ignorerait la partie contredirait la phrase qui précède. Cette
règle vaut pour un vérificateur conforme à CT-6. Un vérificateur de CT-1
seul (bibliothèque noyau, vérificateur indépendant de CT-1) suit CT-1
§11.4 : il rapporte chaque partie réservée présente, quelle que soit sa
taille, et chaque ancre non nulle d'un point comme non vérifiées, raison
`prerequis_en_echec` (seule raison non admise de 6.2 ; aucune autre valeur,
`verification_ct6_requise` par exemple), et le dossier est invalide pour
lui.

**EX-4.3** Une partie réservée absente rend son contrôle `non_execute`, avec
la raison `hors_perimetre_version` si la raison déclarée dans l'index est exactement
« hors périmètre CT-1 », et `partie_absente` sinon (`hors_perimetre_version`
est la valeur de la section 6.2). Les parties requises de chaque contrôle
sont les parties du dossier que nomme la table 5.1 : si l'une manque, le
contrôle n'est pas exécuté. Une entrée à part n'est jamais une partie
requise : sans fichier d'en-têtes, seules O-4 à O-6 ne s'exécutent pas
(EX-4.5). `validateurs.json` n'est pas requise : son absence ne laisse non exécutée que
R-3, sans effet sur le contrôle 8 (section 11). La partie `points_de_controle`
(révision 0.2) n'est requise par aucun contrôle (EX-5.7) : absente, déclarée
absente ou non déclarée (index à douze parties), elle ne rend aucun contrôle
`non_execute`, et n'apparaît que dans `absent_parts` quand l'index la déclare
absente.
Révision 0.3 : de même, la partie `attestation_perimetre` n'est requise par
aucun contrôle (EX-5.10) ; absente, déclarée absente ou non déclarée, elle
ne rend aucun contrôle `non_execute` et n'apparaît que dans `absent_parts`
quand l'index la déclare absente.
Révision 0.4 : « le contrôle n'est pas exécuté » vaut sauf échec d'une
vérification K- qui le sert : K-7, K-8 ou K-9 en échec rend son contrôle
`echoue` même quand sa partie requise est absente (EX-6.4, règle 1 ; EX-9.18,
EX-10.12, EX-11.20).

**EX-4.4** Le rapport donne le SHA-256 des octets de `dossier.json`
(`inputs.dossier.index_sha256`), qui désigne sans ambiguïté le dossier
vérifié : quand D-2 réussit, l'index porte le SHA-256 de chaque partie
présente, et fixe donc tout le dossier.

**EX-4.14** (révision 0.2) La partie `points_de_controle` est lue et vérifiée
quand l'index la déclare présente : D-2 contrôle son SHA-256, K-1 la valide
contre `dossier-v0.schema.json#/$defs/points_de_controle` (le point contre
`point-de-controle-v0.schema.json`, que le vérificateur embarque, 8.6), et K-2
à K-9 s'exécutent comme la section 5.4 le dit. Sa limite de taille est 1 Mio
(EX-4.13). Les deux fichiers binaires qu'elle embarque sont décodés depuis un
base64 canonique (RFC 4648 §4, alphabet standard, remplissage `=` exact, aucun
saut de ligne, bits de bourrage nuls : le réencodage des octets décodés redonne
la chaîne) et soumis aux limites de la partie équivalente : 64 Kio pour le
jeton (EX-9.3), 256 Kio pour la preuve (EX-10.2), que la longueur maximale du
schéma de CT-1 (131 072 caractères, soit 98 304 octets décodés) rend
inatteignable. Un base64 non canonique rend l'ancre inexploitable : K-7 ou K-9
échoue (EX-9.22, EX-10.16). Un index à douze parties, ou à treize dont la
treizième est absente avec une raison, laisse le dossier tel que la version
0.1 le vérifiait (EX-6.18).

**EX-4.15** (révision 0.3) La partie `attestation_perimetre` est lue et
vérifiée quand l'index la déclare présente : D-2 contrôle son SHA-256, AT-1
la valide contre `dossier-v0.schema.json#/$defs/attestation_perimetre`
(l'attestation contre `attestation-perimetre-v0.schema.json`, l'événement
d'inscription contre `evenement-v0.schema.json`, que le vérificateur
embarque, 8.6), et AT-2 à AT-7 s'exécutent comme la section 5.5 le dit. Sa
limite de taille est 4 Mio. Le document de politique qu'elle embarque est
décodé depuis un base64 canonique (même règle qu'EX-4.14) et limité à
2 097 152 octets décodés. Une partie qui dépasse sa limite, qui n'est pas un
objet JSON ou qui enfreint son schéma fait échouer AT-1, et rien d'autre :
contrairement aux autres parties (EX-4.11), son défaut ne rend pas le
dossier invalide (EX-5.11). Au-delà de 4 Mio, la partie n'est pas analysée,
mais D-2 en calcule encore le SHA-256, en flux et sans rien conserver,
jusqu'à un plafond absolu de lecture de 64 Mio ; une partie de plus de
64 Mio rend l'entrée inutilisable (code 2, `taille_depassee`), comme une pièce
trop grande (EX-4.6), et le temps de lecture reste borné. Un index à douze ou
treize parties, ou à quatorze dont la quatorzième est absente avec une raison,
laisse le dossier tel que la révision 0.2 le vérifiait (EX-6.21).

### 4.3 Les entrées à part

CT-1 §11.1 range les pièces fournies à part et le second manifeste parmi les
entrées de la ligne de commande, pas parmi les parties du dossier. CT-6 y
ajoute la chaîne d'en-têtes Bitcoin, pour la même raison : les douze parties
du dossier v0 sont fixées.

**EX-4.5** En-têtes Bitcoin. La chaîne d'en-têtes qui relie le bloc attesté
par `preuve.ots` au point de contrôle du réviseur est lue dans le fichier que
désigne `--entetes-bitcoin`, au format de la section 10. Elle est
déclarative : le contrôle 5 recalcule sa preuve de travail et son rattachement
au point de contrôle du fichier d'ancres. Sans ce fichier, O-5 est
`non_execute`, raison `partie_absente`, et O-4 et O-6 avec elle (EX-5.5) ;
O-1, O-2, O-3 et O-7 s'exécutent (EX-5.3). Si aucune n'échoue, le contrôle 5
est `non_execute`, raison `partie_absente`.

**EX-4.6** Pièces fournies à part. `--pieces` désigne un répertoire où chaque
pièce est nommée par son `sha256` en hexadécimal minuscule, sans `0x` (CT-2
EX-8.9). Le vérificateur ne lit que les fichiers dont le nom est le `sha256`
d'une référence d'un événement du dossier, et vérifie leur `sha256` et leur
`length` (E-6). Une pièce référencée mais non fournie n'est pas une erreur :
la référence reste une empreinte, et l'énoncé ne dit rien de son contenu.
Révision 0.9 : une pièce n'est cherchée que pour une référence dont `sha256`
suit le motif `^0x[0-9a-f]{64}$` ; pour toute autre valeur, aucun fichier
n'est ouvert, et ni le verdict ni le code de retour n'en dépendent (la forme
de la référence relève de E-1).

**EX-4.7** Second manifeste. `--second-manifeste` désigne un manifeste v0 du
même journal, qui précède ou suit celui du dossier. Le vérificateur le place
d'après `period_start` et contrôle la continuité de CT-1 §10.3 dans P-5. Un
manifeste d'un autre journal, ou ni précédent ni suivant, met P-5 en échec.
La continuité prouve que les deux manifestes se chaînent. Avec le manifeste
précédent, elle l'authentifie par `prev_period_hash`, que la signature du
manifeste prouvé couvre ; avec le manifeste suivant, elle ne prouve rien sur
lui, dont la signature n'est pas vérifiée.

### 4.4 Le fichier d'ancres

**EX-4.8** Le fichier d'ancres est désigné par `--ancres`. Il est écrit et
contrôlé par le réviseur, au schéma
`spec/schemas/ancres-confiance-v0.schema.json` (section 12). Le vérificateur
ne le cherche nulle part ailleurs : ni dans le dossier, ni dans un répertoire
par défaut, ni dans une variable d'environnement, ni sur le réseau.

**EX-4.9** Sans fichier d'ancres, le vérificateur exécute toutes les
vérifications qui n'en ont pas besoin (EX-5.3) et rend les autres
`non_execute`, raison `ancre_absente`. Un fichier d'ancres qui ne contient pas
l'ancre dont une vérification a besoin (aucune autorité d'horodatage ;
aucune ancre `bitcoin`, c'est-à-dire `bitcoin` nul ; aucun jeu de validateurs
valable à la hauteur du bloc) produit le même résultat pour cette
vérification. Révision 0.4 : un certificat signataire que le `sid` du jeton
ne désigne ni parmi les certificats du jeton ni parmi ceux des autorités
d'horodatage du fichier d'ancres n'est plus une ancre absente dès que le
fichier d'ancres porte au moins une autorité d'horodatage, ou que le jeton
porte des certificats : T-4 échoue (EX-9.10). Seul un jeton sans
certificats, vérifié sans aucune autorité d'horodatage, laisse T-4
`non_execute` (`ancre_absente`). Un fichier qui contient des autorités dont aucune ne termine un
chemin depuis le certificat signataire fait échouer T-7 (EX-9.13). Une ancre
`bitcoin` d'un autre réseau que le fichier d'en-têtes fait échouer O-5
(EX-10.9, règle 1). Un point de contrôle hors des en-têtes fournis laisse O-5
`non_execute` (`ancre_absente`, EX-10.9, règle 3).

**EX-4.10** Un fichier d'ancres illisible, qui n'est pas du JSON, qui ne suit
pas son schéma, ou qui échoue aux vérifications N- de conformité de la
section 12 rend l'entrée inutilisable : code 2, type d'erreur
`ancres_inutilisables`, aucune vérification du dossier n'est rapportée. Le
vérificateur n'emploie jamais une partie d'un fichier d'ancres défectueux.

### 4.5 Lecture et limites

**EX-4.11** Une partie du dossier qui se lit mais qui est mal formée, ou qui
dépasse sa limite de taille, est inexploitable : elle met en échec la
vérification qui la porte (CT-1 §11.4 pour les parties de CT-1 ; T-1, O-1,
R-1 et R-3 pour les parties réservées), les vérifications qui en dépendent sont
`non_execute`, raison `prerequis_en_echec`, et le dossier est invalide. Une
partie déclarée présente mais absente du répertoire est un échec de D-2
(CT-1).

Révision 0.4, cas que la règle précédente laissait ouverts :

1. **Partie déclarée présente, absente du répertoire** (ou qui n'est pas un
   fichier ordinaire, EX-4.17, ce qui revient au même). D-2 échoue, et elle
   seule : la vérification qui porterait la partie (E-1, C-1, M-2, P-1, P-5,
   E-8, A-1 et K-1 pour les parties de CT-1 ; T-1, O-1, R-1 et R-3 pour les
   parties réservées) est `non_execute`, raison `prerequis_en_echec`, comme
   toutes celles qui en dépendent ; le contrôle qui la requiert est
   `non_execute` (`prerequis_en_echec`, EX-6.5), et non `echoue`. Exception
   (comme CT-1 §11.4, cas (a)) : A-1 juge aussi la déclaration de la partie
   dans l'index ; quand `approval` de l'événement prouvé est nul et que
   `approbations.json` est déclarée présente, A-1 échoue, que le fichier
   existe ou non, et D-2 échoue en plus s'il manque. Exception :
   AT-1 n'a pas de raison de non-exécution (EX-5.12) et échoue pour
   `attestation-perimetre.json` absente du répertoire, sans effet sur le
   verdict (EX-5.11) ; D-2 rend seul le dossier invalide. `validateurs.json`
   absente du répertoire laisse R-3 `non_execute` (`prerequis_en_echec`), sans
   effet sur le statut du contrôle 8 (EX-11.20) ; D-2 rend le dossier
   invalide.
2. **Partie au-delà de sa limite de taille** (EX-4.13). Elle n'est pas lue
   au-delà de la limite, son SHA-256 n'est donc pas calculé : D-2 ne compare
   pas cette partie, qui ne la fait ni réussir ni échouer ; la vérification
   qui la porte échoue (liste du point 1), et celles qui en dépendent sont
   `non_execute` (`prerequis_en_echec`). Seule exception,
   `attestation-perimetre.json`, dont D-2 compare le SHA-256 calculé en flux
   jusqu'à 64 Mio (EX-4.15).
3. **Index contraire à son schéma, ou de plus de 1 Mio.** D-1 échoue ; rien
   n'est lu de l'index (ni ses parties, ni leurs SHA-256, ni ses valeurs) : D-2
   et toutes les autres vérifications de CT-1 sont `non_execute`
   (`prerequis_en_echec`) ; les contrôles 1 à 8 sont `non_execute`
   (`prerequis_en_echec`) ; aucune vérification T-, O-, R-, N-, K- ni AT- ne
   figure au rapport (les parties sont inconnues, EX-5.6) ; `absent_parts` est
   vide ; le verdict est `invalide`, code 1. Un index de plus de 1 Mio est
   traité comme un index contraire à son schéma, non comme une entrée
   inutilisable : le code 2 reste réservé à un `dossier.json` absent, qui
   n'est pas un fichier ordinaire, ou qui n'est pas du JSON (EX-4.12,
   EX-4.16). Index sans forme canonique : EX-4.12.

Motif du point 1 : l'absence d'un fichier que l'index déclare est un défaut
de l'index, que D-2 porte ; la vérification de la partie n'a rien à lire, et
la faire échouer imputerait au contenu un défaut qui n'est pas le sien. Motif
du point 3 : un index non conforme ne désigne pas sûrement ses parties.

**EX-4.12** Une entrée désignée par une option (fichier d'ancres, en-têtes
Bitcoin, second manifeste, répertoire de pièces) que le système de fichiers
refuse (chemin inexistant, droits, pas un fichier), qui n'est pas du JSON,
qui ne suit pas son schéma ou qui dépasse sa limite de taille rend l'entrée
inutilisable : code 2 ; type `ancres_inutilisables` pour le fichier d'ancres,
quel que soit le défaut (EX-4.10), sinon `taille_depassee` pour une limite et
`entree_illisible` pour tout autre défaut ; `error.check` vaut `N-1` pour le
fichier d'ancres, `N-2` pour le fichier d'en-têtes et `null` pour les autres
entrées (section 12).
Un fichier d'en-têtes conforme dont le chaînage, la preuve de travail ou
l'en-tête au point de contrôle sont faux fait échouer O-5 ; un fichier
d'en-têtes qui ne contient pas la hauteur du point de contrôle laisse O-5 non
exécutée (`ancre_absente`, EX-10.9) ; un second manifeste conforme qui ne se chaîne pas fait
échouer P-5 ; une pièce dont les octets ne correspondent pas à sa référence
fait échouer E-6. `dossier.json` absent, ou qui n'est pas du JSON, reste le
code 2 de CT-1 (`dossier_illisible`).

Révision 0.4 :

1. « Pas du JSON » a le sens d'EX-4.16 (UTF-8 mal formé, marque d'ordre
   d'octets, syntaxe de RFC 8259 non respectée, profondeur au-delà de 128).
   « Pas un fichier » a le sens d'EX-4.17 : une entrée désignée par une option,
   ou `dossier.json`, qui n'est pas un fichier ordinaire (lien symbolique, tube
   nommé, répertoire, socket, périphérique) n'est pas ouverte et rend l'entrée
   inutilisable, avec le type de cette règle (`dossier_illisible` pour
   `dossier.json`).
2. `dossier.json` qui est du JSON mais sans forme canonique de CT-1 §4 (nom de
   membre en double, nombre non entier ou hors de l'intervalle sûr, substitut
   isolé) n'est pas une entrée inutilisable : RFC 8259 ne fait de l'unicité des
   noms qu'une recommandation, et CT-1 §11.4 range ce défaut sous E-2. E-2
   échoue ; rien n'est lu de l'index, pas même pour le confronter à son
   schéma, puisque la lecture d'un nom en double serait arbitraire (la forme
   canonique se contrôle avant le schéma) ; D-1, D-2 et toutes les autres
   vérifications de CT-1 sont `non_execute` (`prerequis_en_echec`), les
   contrôles 2 à 8 aussi, le contrôle 1 est `echoue` (E-2 le sert) ; rien
   d'autre ne figure au rapport, comme au point 3 d'EX-4.11 ; verdict
   `invalide`, code 1.
3. Un fichier d'ancres, un fichier d'en-têtes ou un second manifeste qui est
   du JSON sans forme canonique de CT-1 §4 rend l'entrée inutilisable, code 2 :
   `ancres_inutilisables` (`N-1`) pour le fichier d'ancres, `entree_illisible`
   (`N-2`) pour le fichier d'en-têtes, `entree_illisible` (`null`) pour le
   second manifeste. Motif : ces entrées sont employées, jamais jugées ; un
   document dont la lecture dépend de l'occurrence retenue d'un nom ou de
   l'arrondi d'un nombre (`"height": 1000.0`) ne doit pas l'être.

**EX-4.13** Le vérificateur lit chaque entrée avec une borne et s'arrête à
la limite de la table ci-dessous sans lire au-delà. Ces limites sont des
choix de cette spécification : elles dépassent largement les tailles
observées, qu'un dossier conforme n'approche pas. La section 15 (sûreté du
vérificateur) emploie les mêmes valeurs et y ajoute les bornes des
analyseurs.

| Entrée | Limite | Taille observée |
|---|---|---|
| `dossier.json` | 1 Mio (révision 0.4 : au-delà, D-1 échoue et aucun autre contrôle n'est exécuté ; pas de code 2, EX-4.11, point 3) | 2 698 octets (`valide-seq-7`) |
| chacune des sept autres parties JSON de CT-1 : `evenement.json`, `voisins.json`, `chemin.json`, `manifeste.json`, `manifeste.sig`, `cles.json`, `approbations.json` (révision 0.4 : « six » corrigé, `manifeste.sig` étant un objet JSON) | 16 Mio | 4 718 octets au plus (`voisins.json` de `valide-seq-7`) |
| `jeton-rfc3161.der` | 64 Kio (EX-9.3) | 4 521 octets (jeton qualifié réel, extrait d'une réponse de 4 530 octets, R1 F7.03) |
| `preuve.ots` | 256 Kio (EX-10.2) | 688 octets (`hello-world.txt.ots`, R2-F25) |
| `registre.json` | 64 Mio | non mesurée |
| `certificat-commit.json` | 64 Mio | 7 075 à 7 782 octets par certificat (R3 F47) |
| `validateurs.json` | 1 Mio | non mesurée |
| `points-de-controle.json` (révision 0.2) | 1 Mio (EX-4.14) | 4 148 octets (exemple de CT-1 §11.2, jeton de 2 104 octets embarqué en base64) |
| `attestation-perimetre.json` (révision 0.3) | 4 Mio (EX-4.15) ; document de politique embarqué : 2 097 152 octets décodés | 5 443 octets (exemple de CT-1 §11.2, sans inscription) ; 7 359 octets avec l'inscription de CT-7 §7.5 |
| fichier d'en-têtes Bitcoin | 200 000 en-têtes (EX-10.3), 64 Mio | 80 octets par en-tête (R2-F43) |
| second manifeste | 1 Mio | 629 octets (`manifeste.json` de `valide-seq-7`) |
| fichier d'ancres | 16 Mio | non mesurée |
| une pièce fournie à part | 1 Gio | non mesurée |
| profondeur d'imbrication JSON | 128 niveaux (révision 0.4 : comptage de CT-1 §4, règle 7, repris en EX-4.16 : objets et tableaux imbriqués, la racine comprise ; `[[1]]` vaut 2) | — |
| profondeur d'imbrication DER | 32 niveaux (EX-9.4) | — |
| chemin d'une preuve `.ots`, de la racine à une attestation | 255 opérations (EX-10.2) | 256 refusées par la bibliothèque officielle (R2-F18) |

**EX-4.16 (révision 0.4 ; lecture d'un fichier JSON)** Un fichier JSON lu par
le vérificateur (parties JSON du dossier, `dossier.json`, fichier d'ancres,
fichier d'en-têtes, second manifeste) est examiné dans cet ordre :

1. **Codage.** Ses octets sont de l'UTF-8 bien formé (RFC 3629) qui ne
   commence pas par une marque d'ordre d'octets (`EF BB BF`), comme CT-1 §3
   l'exige. Sinon le fichier n'est pas du JSON. Une suite `ED A0 80` à `ED BF
   BF` (substitut UTF-16 encodé en UTF-8, forme dite CESU-8) n'est pas
   rangée ici : c'est un substitut isolé de CT-1 §4, défaut de forme
   canonique (point 4).
2. **Syntaxe.** Le texte est un document JSON de RFC 8259, sans octet après
   la valeur hormis des blancs. Sinon le fichier n'est pas du JSON. Révision
   0.9 : un nombre de toute longueur qui suit la grammaire de RFC 8259 §6 est
   du JSON lisible ; sa forme (entier, intervalle, canonicité, exposant)
   relève de E-2 (CT-1 §4) ou de R-1, jamais de « pas du JSON » ni du code 2.
3. **Profondeur** (comptage de CT-1 §4, règle 7, révision 0.5). Un scalaire
   est de profondeur 0 ; un objet ou un tableau est de profondeur 1 + la plus
   grande profondeur de ses valeurs (1 s'il est vide) : on compte les objets
   et les tableaux imbriqués, la racine comprise, et `[[1]]` vaut 2. Le document a une profondeur d'au plus 128 (EX-4.13) : un objet
   racine qui contient 127 tableaux imbriqués est admis, 128 ne le sont pas.
   Au-delà, la lecture s'arrête et le fichier est traité comme un fichier qui
   n'est pas du JSON. La même borne, avec le même comptage, vaut pour le
   document de politique décodé d'une attestation (AT-6), lu sans contrainte
   sur ses nombres : plus profond, il n'est pas un objet JSON lisible et AT-6
   échoue (CT-1 §4, règle 7, révision 0.5). Il n'y a pas d'autre borne ni
   d'autre comptage, dans CT-1 comme dans CT-6.
4. **Forme canonique** (CT-1 §4) : noms de membres distincts dans chaque
   objet, nombres entiers dans l'intervalle sûr, aucun substitut isolé (échappé
   `\ud800` ou encodé `ED A0 80`). Le contrôle de forme canonique précède
   celui du schéma.

Conséquences : pour une partie de CT-1, un défaut des points 1 à 3 rend la
partie inexploitable et fait échouer la vérification qui la porte (E-1 pour
`evenement.json`, liste d'EX-4.11), un défaut du point 4 fait échouer E-2
(EX-5.20) ; pour `points-de-controle.json`, défauts 1 à 3 : K-1, défaut 4 :
E-2 ; pour `attestation-perimetre.json`, tout défaut : AT-1 (EX-4.15) ; pour
`registre.json` et `certificat-commit.json`, tout défaut : R-1 ; pour
`validateurs.json`, tout défaut : R-3 ; pour `dossier.json`, défauts 1 à 3 :
code 2, défaut 4 : E-2 (EX-4.12) ; pour les entrées désignées par une option,
tout défaut : code 2 (EX-4.12). Les lignes d'un certificat de commit, qui
sont des chaînes JSON, se lisent comme le nœud les lit (EX-11.6), et non par
cette règle.

**EX-4.17 (révision 0.4 ; fichiers ordinaires)** Le vérificateur n'ouvre que
des fichiers ordinaires, et ne suit jamais un lien symbolique vers un
fichier : pour chaque fichier qu'il lit (parties du dossier, `dossier.json`,
`--ancres`, `--entetes-bitcoin`, `--second-manifeste`, pièces de `--pieces`),
il examine d'abord le chemin sans le suivre (`lstat`) et n'ouvre rien si ce
n'est pas un fichier ordinaire ; il l'ouvre ensuite sans suivre de lien
(`O_NOFOLLOW`) et sans attendre (`O_NONBLOCK`), puis contrôle sur le
descripteur ouvert (`fstat`) que c'est un fichier ordinaire, le même que celui
que `lstat` a vu (même périphérique, même inode). Un lien symbolique, même
vers un fichier conforme, un tube nommé, une socket, un périphérique ou un
répertoire n'est pas un fichier ordinaire. Une partie déclarée présente qui
n'en est pas un compte comme absente du répertoire (EX-4.11, point 1) ;
`dossier.json`, un fichier d'ancres, un fichier d'en-têtes ou un second
manifeste qui n'en est pas un rend l'entrée inutilisable (EX-4.12) ; une pièce
de `--pieces` dont le nom est le `sha256` d'une référence et qui n'en est pas
un aussi (code 2, `entree_illisible`). Les deux répertoires désignés (le
dossier, `--pieces`) peuvent être des liens. Motif : ouvrir un tube nommé
attend un écrivain sans fin (EX-15.2), et un lien placé dans un dossier
désigne un fichier que l'exportateur ne livre pas. Un réviseur qui range son
fichier d'ancres derrière un lien passe au vérificateur le chemin résolu.

## 5. Les huit contrôles

### 5.1 Table des contrôles

| N° | Contrôle de l'architecture | Vérifications | Parties et entrées requises | Ancres | Ce qu'il établit quand il réussit |
|---|---|---|---|---|---|
| 1 | Hachage canonique de l'événement et égalité avec `hash` | E-1, E-2, E-3, E-4, E-6, E-7 | `evenement.json` ; pièces si fournies | — | Chaque événement du dossier a la forme de CT-1 et le hachage qu'il annonce. |
| 2 | Continuité de la chaîne avec les voisins fournis | C-1, C-2, P-3 ; K-6 (partie facultative `points-de-controle.json`, 5.4) | `voisins.json` | — | L'événement est relié à ses voisins par leurs hachages recalculés ; un voisin de la même période porte un `ts` déclaré dans ses bornes, et un voisin de la période adjacente (l'événement étant le premier ou le dernier de la sienne) un `ts` déclaré hors d'elle (P-3). |
| 3 | Chemin de Merkle jusqu'à la racine | M-1, M-2, M-3, P-1, P-2, P-3, P-4, P-5 ; K-1, K-2, K-4, K-5 (partie facultative, 5.4) | `chemin.json`, `manifeste.json`, `manifeste.sig` ; second manifeste si fourni | — | L'événement est la feuille d'indice `seq − first_seq` de l'arbre dont la racine est dans le manifeste ; `periodHash` est recalculé et signé par la clé déclarée. |
| 4 | Jeton RFC 3161 sur `periodHash` | T-1 à T-11 (section 9 ; T-11 sans effet sur le statut) ; K-7 (partie facultative, 5.4, 9.9) | `jeton-rfc3161.der` | autorités d'horodatage, politiques admises, révocation, statut qualifié déclaré | `periodHash` existait au plus tard à `genTime` augmenté de la précision du jeton, selon une autorité du fichier d'ancres. Chaque certificat du chemin qui mène à cette autorité, le sien excepté, était valide à `genTime` (T-7) et, à cet instant, non révoqué selon une CRL à signature vérifiée (du fichier d'ancres ou du jeton) ou selon une déclaration du fichier d'ancres, de date postérieure ou égale à `genTime` (T-10 ; portée de cette preuve en 7.2). Les dates du certificat de l'autorité ne sont pas contrôlées (sauf unité épinglée, dont les dates sont contrôlées comme celles du certificat signataire), et sa révocation ne l'est que si une CRL du fichier d'ancres la porte (EX-9.13, EX-9.16, H3). |
| 5 | Preuve OpenTimestamps contre les en-têtes Bitcoin | O-1 à O-7 (section 10) ; K-9 (partie facultative, 5.4, 10.9) | `preuve.ots` ; en-têtes Bitcoin pour O-4 à O-6 (EX-4.5) | réseau, point de contrôle, profondeur minimale | `periodHash` existait avant la création d'un bloc Bitcoin relié au point de contrôle par la chaîne d'en-têtes fournie, preuve de travail recalculée au-dessus du point de contrôle, sous k confirmations. |
| 6 | Signature Ed25519 de l'enregistreur | E-8, E-10, E-11, C-3, P-5 ; N-3 (section 12) si le fichier d'ancres donne des clés ; K-3 (partie facultative, 5.4) ; AT-6, AT-7 (partie facultative `attestation-perimetre.json`, 5.5, sans effet sur le statut) | `cles.json`, `evenement.json`, `voisins.json`, `manifeste.sig` | clés d'enregistreurs, facultatives | La clé nommée a signé l'événement, ses voisins et le manifeste. Le `ts` de chaque événement et le `generated_at` du manifeste, tels que déclarés, tombent dans la période de validité que `cles.json` annonce pour la clé qui les signe (E-11, P-5), ce qui ne date pas la signature ; la clé nommée est celle du fichier d'ancres si celui-ci en donne une sous les mêmes `org_id`, `journal_id` et `key_id` (N-3, EX-12.4). Une clé dont le `key_id` est absent du fichier d'ancres n'est pas comparée, même si le fichier donne d'autres clés pour ce journal (EX-6.14, 7.2). |
| 7 | Signatures des approbateurs et respect du seuil | E-5, E-9, A-1, A-2, A-3, A-4 ; AT-1 à AT-5 (partie facultative `attestation-perimetre.json`, 5.5, sans effet sur le statut) | `approbations.json` quand `approval` n'est pas nul | — | Les adresses nommées ont signé la décision liée à l'événement, en nombre au moins égal au seuil du jeu déclaré. Pour une demande expirée (`decision` = `expire`), la décision liée à l'événement ne porte aucune signature (A-3) : aucun nombre de signatures n'est comparé au seuil, que l'énoncé rappelle. |
| 8 | Inclusion de la transaction du registre dans un bloc certifié par un quorum | R-1 à R-11 (section 11 ; R-3, R-10 et R-11 sans effet sur le statut quand elles ne sont pas exécutées) ; N-4 (section 12) si le fichier d'ancres donne la clé de chaîne de la clé du manifeste ; K-8 (partie facultative, 5.4, 11.9) | `registre.json`, `certificat-commit.json` ; `validateurs.json` facultative | identifiant de chaîne, adresses des contrats, jeux de validateurs et leurs hauteurs ; clé de chaîne d'enregistreur, facultative | Un quorum du jeu du fichier d'ancres a signé les blocs où les contrats du fichier d'ancres ont émis `PeriodSubmitted` avec ce `periodHash` et `Anchored` avec son `anchorFingerprint`. |

Dans la colonne « Parties et entrées requises », les entrées à part ne sont
pas des parties requises (EX-4.3). Sans fichier d'en-têtes, seules O-4 à O-6
ne s'exécutent pas, avec la raison `partie_absente` (EX-4.5). Sans pièces ni
second manifeste, E-6 et P-5 s'exécutent sur ce que le dossier contient
(4.1).

D-1 et D-2 ne servent aucun contrôle de l'architecture (CT-1 §11.4) : elles
portent sur l'index ; leur échec rend le dossier invalide sans mettre en échec
l'un des huit contrôles. P-3 sert les contrôles 2 et 3, P-5 les contrôles 3
et 6, comme dans la colonne « Contrôle de l'architecture » de CT-1 §11.4. Les
vérifications K-1 à K-9 (révision 0.2) servent les contrôles de cette même
colonne : K-1, K-2, K-4 et K-5 le contrôle 3, K-3 le contrôle 6, K-6 le
contrôle 2, K-7 le contrôle 4, K-8 le contrôle 8, K-9 le contrôle 5 ; la
section 5.4 est le seul endroit qui fixe ce rattachement et son effet sur le
statut.

Les vérifications AT-1 à AT-7 (révision 0.3) sont rangées sous le contrôle
7 (AT-1 à AT-5 : forme, condensé, signatures et seuil d'un jeu
d'approbateurs, liaison) et sous le contrôle 6 (AT-6, AT-7 : événement
d'inscription signé par l'enregistreur, version de politique). Ce
rangement sert la lecture du rapport et de la colonne « Contrôle de
l'architecture » de CT-1 §11.4 ; il ne donne aux AT- aucun effet sur le
statut de ces contrôles ni sur le verdict (5.5).

**EX-5.1** Le vérificateur exécute les vérifications de cette table, et
seulement elles ; aucune autre règle n'entre dans le verdict (complément du
2026-11-19 : sous `--exiger`, sauf les avertissements de pièce d'essai,
EX-6.25). Une vérification
qui sert deux contrôles compte pour les deux.

### 5.2 Ordre d'exécution

**EX-5.2** Le vérificateur procède dans cet ordre :

1. analyse des options, lecture du fichier d'ancres et du fichier
   d'en-têtes, vérifications N-1 et N-2 de leur conformité (code 2 en cas
   d'échec, EX-4.10 et EX-4.12) ;
2. lecture de `dossier.json` (code 2 s'il est absent ou n'est pas du JSON),
   puis D-1 et D-2 ;
3. vérifications de CT-1 dans l'ordre de CT-1 §11.4 (E-, C-, M-, P-, A-),
   E-6 avec les pièces fournies à part et P-5 avec le second manifeste, puis
   K-1 à K-9 quand la partie `points-de-controle.json` est déclarée présente
   (révision 0.2, section 5.4), puis AT-1 à AT-7 quand la partie
   `attestation-perimetre.json` est déclarée présente (révision 0.3,
   section 5.5) ;
4. vérifications T- (contrôle 4), O- (contrôle 5), R- (contrôle 8, R-11
   comprise), chaque famille dans l'ordre de ses numéros ;
5. vérifications N-3, qui compare les clés de `cles.json` à celles du
   fichier d'ancres (contrôle 6), puis N-4, qui compare l'émetteur de l'ancre
   du registre à la clé de chaîne du fichier d'ancres (contrôle 8) ;
6. statuts des contrôles, verdict, énoncé, borne (section 6).

Le rapport suit cet ordre : D, E, C, M, P, A, K, AT (CT-1 §11.4), puis T, O,
R, N,
qui est aussi celui des listes de l'`attendu.json` des vecteurs (EX-A.3).
L'ordre ne change aucun statut : chaque vérification ne dépend que de ses
entrées et de ses prérequis (section 5.3).

### 5.3 Dépendances

| Contrôle | Pour s'exécuter, il lui faut | Pour entrer dans l'énoncé, il faut aussi |
|---|---|---|
| 1 | `evenement.json` exploitable | — |
| 2 | les hachages recalculés du contrôle 1 | 1 réussi |
| 3 | les hachages recalculés du contrôle 1 ; `manifeste.json` exploitable | 1 réussi |
| 4 | `jeton-rfc3161.der` ; pour T-2, `periodHash` recalculé (P-1 : `manifeste.json` conforme et de forme canonique calculable, EX-5.4) | 1 et 3 réussis |
| 5 | `preuve.ots` ; pour O-2, `periodHash` recalculé (EX-5.4) | 1 et 3 réussis |
| 6 | `cles.json` exploitable (E-8) | 1 réussi |
| 7 | `approbations.json` quand `approval` n'est pas nul | 1 réussi |
| 8 | `registre.json`, `certificat-commit.json` ; pour R-9 et R-10, `periodHash` recalculé et le manifeste (`org_id` et `journal_id` pour `anchorFingerprint`, EX-5.4) | 1 et 3 réussis |
| K-1 à K-9 (révision 0.2) | la partie `points-de-controle.json` déclarée présente et exploitable (K-1) ; K-1 : `manifeste.json` exploitable (P-1) ; K-2 : K-1 réussie ; K-3 : K-1 et la première partie de E-8 (`cles.json` exploitable) ; K-4 : K-1, `chemin.json` exploitable et M-3 réussie ; K-5 : K-1 et P-1 ; K-6 : K-1 et les hachages recalculés du contrôle 1 ; K-7, K-8, K-9 : K-2 réussie (`checkpoint_hash` recalculé) et leur ancre non nulle | 1, 3 et 6 réussis, K-1 à K-5 réussies, K-6 réussie ou non exécutée pour l'événement hors du dossier (EX-6.16) |
| AT-1 à AT-7 (révision 0.3) | la partie `attestation-perimetre.json` déclarée présente ; AT-1 : la partie seule ; AT-2, AT-3 : AT-1 réussie ; AT-4 : AT-3 réussie ; AT-5 : AT-1 réussie et `evenement.json` exploitable ; AT-6 : AT-2 réussie, `evenement.json` et `cles.json` exploitables, `inscription` non nul ; AT-7 : AT-6 réussie | verdict `valide` ou `incomplet` ; contrôle 1 réussi ; attestation retenue (EX-6.19) |

En version 0, la colonne « Pour entrer dans l'énoncé » ne retire jamais
rien. Pour un verdict valide ou incomplet, les contrôles 1, 2, 3 et 6 sont
toujours réussis (6.4). Un verdict invalide a l'énoncé de EX-6.9, sans
fragments F. La colonne dit de quels contrôles dépend le sens d'une
proposition. Celles des contrôles 4, 5 et 8 portent sur le manifeste. Elles
ne disent quelque chose de l'événement que parce que les contrôles 1 et 3
l'y incluent (F1).

**EX-5.3** Une vérification qui n'a pas besoin d'ancre s'exécute même sans
fichier d'ancres : par exemple, l'empreinte du jeton égale à `periodHash`,
l'empreinte de `preuve.ots` égale à `periodHash`, le `BFTBlockHash` recalculé
égal au `blockHash` du certificat. Son échec rend le dossier invalide : une
pièce qui contredit le dossier le contredit quelles que soient les ancres.

**EX-5.4** Les vérifications T-, O- et R- emploient le `periodHash` recalculé
depuis `manifeste.json` (CT-1 §10.2), jamais `manifeste.sig.period_hash` ni
une valeur lue dans la partie qu'elles vérifient. Exigent `periodHash`, ou le
manifeste exploitable, et seulement elles : T-2, O-2, R-9 et R-10 ; N-4, qui
nomme la clé du manifeste, ne figure au rapport que si P-1 a réussi
(EX-12.5). Quand P-1 n'a pas réussi, ces quatre vérifications sont
`non_execute`, raison `prerequis_en_echec` ; toutes les autres vérifications
T-, O- et R- s'exécutent comme leurs tables le disent (9.5, 10.4, 11.4).
Révision 0.4 : « P-1 n'a pas réussi » couvre P-1 `echoue` et P-1
`non_execute`. P-1 compare `org_id` et `journal_id` du manifeste à ceux de
l'événement (CT-1 §11.4) : elle n'est jamais `reussi` quand `evenement.json`
est inexploitable, et les conséquences sur les contrôles 4, 5 et 8 sont
celles d'EX-5.15.

**EX-5.5** Une vérification dont un prérequis a échoué, ou n'a pas été
exécuté avec la raison `prerequis_en_echec`, est `non_execute`, raison
`prerequis_en_echec`. Une vérification dont un prérequis n'a pas été exécuté
pour une raison admise est `non_execute` avec cette raison, comme A-2 à A-4
quand `approbations.json` est absent (CT-1 §11.4) : sans fichier d'ancres,
T-10 et T-11 suivent T-7, et R-5 suit R-2, avec la raison `ancre_absente`.
Quand plusieurs raisons admises s'appliquent à une vérification, elle porte la
première dans l'ordre de EX-6.5. Elle n'est jamais `reussi`.

**EX-5.6** Les vérifications T-, O- ou R- d'un contrôle dont une partie
requise est absente (EX-4.3) ne s'exécutent pas et ne figurent pas dans le
rapport : le contrôle porte la raison. De même, N-3, qui compare les clés de
`cles.json` à celles du fichier d'ancres, ne s'exécute et ne figure que si le
fichier d'ancres donne des clés pour l'organisation et le journal du dossier ;
sinon le contrôle 6 repose sur les seules vérifications de CT-1, et la
provenance de chaque clé est `registre` ou `dossier` selon la table des
provenances de EX-6.8. N-4 ne s'exécute et ne figure que si le fichier
d'ancres donne une clé de chaîne pour la clé du manifeste et que les parties
du contrôle 8 sont présentes (EX-12.5). Les vingt-huit vérifications D-1 à A-4
de CT-1 figurent toujours toutes, comme dans CT-1 ; les neuf vérifications K-1
à K-9 de CT-1 (révision 0.3) figurent quand la partie `points-de-controle.json`
est déclarée présente, et seulement alors (révision 0.2, EX-5.7). Les sept
vérifications AT-1 à AT-7 de CT-1 (révision 0.4) figurent quand la partie
`attestation-perimetre.json` est déclarée présente, et seulement alors
(révision 0.3, EX-5.10).

### 5.4 Partie `points-de-controle.json` : vérifications K-1 à K-9 (révision 0.2)

La révision 0.3 de CT-1 ajoute au dossier une treizième partie facultative,
`points-de-controle.json` (CT-1 §11.1, §11.2) : le point de contrôle du journal
qui couvre l'événement prouvé, son `checkpoint_hash`, la preuve de cohérence de
sa racine vers celle du manifeste (CT-1 §10.7) et ses ancres embarquées ; et
neuf vérifications K-1 à K-9 (CT-1 §11.4), dont K-1 à K-6 n'ont besoin que du
dossier et dont K-7, K-8 et K-9 réutilisent les familles T-, R- et O- sur une
autre empreinte que `periodHash`. CT-1 §11.3 et §11.4 laissent à CT-6 trois
choses : dans quels contrôles ces vérifications comptent, la raison de leur
non-exécution, et la proposition qu'elles ajoutent à l'énoncé. Cette section
les fixe, en un seul endroit ; les sections 9.9, 10.9 et 11.9 disent comment
K-7, K-9 et K-8 s'exécutent, EX-6.16 la proposition, EX-6.17 les faits
rapportés, la section 7.9 ce que tout cela prouve. Les règles de CT-1 §11.4 ne
sont pas redéfinies. Deux points que CT-1 laisse ouverts sont tranchés ici :
K-3 échoue quand `key_id` du point est absent d'un `cles.json` exploitable
(CT-1 §11.2 n'exige pas que `cles.json` porte la clé du point, donc E-8 ne porte
pas cet échec) ; K-8 ne compare pas `chain_id` (EX-11.25 : le fichier d'ancres
n'a pas d'identifiant EVM de chaîne, section 17).

**EX-5.7 (rattachement, présence au rapport)** Les vérifications K-1 à K-9
servent les contrôles que nomme la colonne « Contrôle de l'architecture » de
CT-1 §11.4 : K-1, K-2, K-4 et K-5 le contrôle 3 ; K-3 le contrôle 6 ; K-6 le
contrôle 2 ; K-7 le contrôle 4 ; K-8 le contrôle 8 ; K-9 le contrôle 5. Motif :
chaque vérification K- prolonge le contrôle dont elle partage l'objet : la
couverture et la cohérence sont des faits d'arbre de Merkle (3), la signature
du point une signature de l'enregistreur (6), `last_hash` un fait de chaînage
(2), le jeton du point un jeton RFC 3161 (4), sa preuve une preuve
OpenTimestamps (5), son ancre une ancre au registre (8) ; les huit contrôles
restent huit, et la table 5.1 reste la seule liste des vérifications de chaque
contrôle. Les neuf vérifications figurent dans le rapport, dans l'ordre K-1 à
K-9, après A-4 et avant T-1 (EX-5.2), si et seulement si l'index déclare la
partie présente (treize parties, treizième à `present: true`). Index à douze
parties, ou treizième partie déclarée absente avec une raison : aucune K- ne
figure, `absent_parts` porte la partie quand elle est déclarée absente, et le
rapport est celui de la version 0.1 (EX-6.18). La partie n'est requise par
aucun contrôle (EX-4.3).

**EX-5.8 (effet sur le statut)** Une vérification K- exécutée compte dans le
statut de son contrôle comme toute autre : `echoue` rend le contrôle `echoue`
(EX-6.4, règle 1 ; EX-9.18, EX-10.12 et EX-11.20 le disent pour les
contrôles 4, 5 et 8). Une vérification K- `non_execute` est **sans effet sur le
statut de son contrôle**, quelle que soit sa raison : elle s'ajoute aux
vérifications sans effet de la règle 2 d'EX-6.4. Quand sa raison est
`prerequis_en_echec`, elle entre dans `blocking_unexecuted` et le dossier est
invalide (EX-6.7), comme pour toute vérification. Motif : la partie ajoute une
preuve plus fine que les ancres horaires sans retirer ce que celles-ci
prouvent ; une ancre de point absente, nulle ou non vérifiable avec les ancres
du réviseur ne doit ni abaisser au rang de non exécuté le contrôle 4 d'une
clôture qualifiée, ni changer le verdict d'un dossier que la version 0.1 tenait
pour valide. Ce que les K- établissent est dit par le fragment FK (EX-6.16) et
par `facts.checkpoint` (EX-6.17), et seulement là ; `--exiger` ne peut pas
exiger un point de contrôle (section 17), et la borne (EX-6.12) ne nomme que
les contrôles.

**EX-5.9 (raisons de non-exécution)** Les raisons sont celles de la table 6.2,
appliquées ainsi :

| Vérification | `non_execute`, raison | Cas |
|---|---|---|
| K-1 | `prerequis_en_echec` | `manifeste.json` inexploitable (P-1 en échec) : les comparaisons au manifeste ne peuvent pas se faire ; le schéma de la partie est contrôlé quand même, et un défaut de schéma rend K-1 `echoue` |
| K-2 à K-9 | `prerequis_en_echec` | K-1 en échec ou non exécutée (partie présente mais inexploitable : littéral `null`, tableau, texte qui n'est pas du JSON, schéma non respecté, limite de taille, EX-4.11) ; K-2 en échec, pour K-7, K-8 et K-9 ; `cles.json` inexploitable (première partie de E-8), pour K-3 ; `chemin.json` inexploitable ou M-3 en échec, pour K-4 ; hachage de l'événement `last_seq` incalculable (E-2, E-7), pour K-6 ; révision 0.4 : `voisins.json` inexploitable (absent du répertoire, pas un objet JSON, sans forme canonique, au-delà de sa limite), pour K-6, comme A-4 (CT-1 §11.4, révision 0.5), et non `piece_hors_dossier`, quand `last_seq` n'est pas le `seq` de l'événement prouvé ; quand il l'est, K-6 se juge sur l'événement prouvé seul, quel que soit `voisins.json` (CT-1 §10.5 : « l'événement prouvé ou un voisin ») |
| K-6 | `piece_hors_dossier` | l'événement de `seq = last_seq` du point n'est ni l'événement prouvé ni un voisin (CT-1 §11.4) |
| K-7, K-8, K-9 | `partie_absente` | l'ancre correspondante vaut `null` dans `anchors` (CT-1 §11.4) ; pour K-9, aussi une preuve qui n'a que des attestations en attente (O-7, EX-10.11) ou un fichier d'en-têtes non fourni (EX-4.5) |
| K-7, K-8, K-9 | `ancre_absente` | fichier d'ancres absent, ou sans l'ancre que la vérification réutilisée exige (T-4, T-7, T-10 pour K-7 ; `bitcoin`, ou en-têtes sans la hauteur du point de contrôle Bitcoin, pour K-9 ; `registry` pour la comparaison du contrat par K-8) |
| K-7, K-9 | `hors_perimetre_version` | la vérification réutilisée le dit (algorithme hors version 0, T-5 ; opération OpenTimestamps hors profil, O-3) |

K-2, K-3, K-4 et K-5 n'ont pas de raison admise : exécutables avec les seules
pièces du dossier, elles sont `reussi`, `echoue`, ou `non_execute`
(`prerequis_en_echec`). Quand plusieurs raisons s'appliquent, la première dans
l'ordre d'EX-6.5 est retenue (EX-5.5). Le `detail` de chaque K- dit la valeur
comparée (par exemple « leaf_index 6 < tree_size 7 ; ts ≤ checkpoint_ts » pour
K-4, les quatre champs de `consistency` et la longueur de `path` pour K-5).

### 5.5 Partie `attestation-perimetre.json` : vérifications AT-1 à AT-7 (révision 0.3)

La révision 0.4 de CT-1 ajoute au dossier une quatorzième partie
facultative, `attestation-perimetre.json` (CT-1 §11.1, §11.2) :
l'attestation de périmètre de CT-7 (section 7), signée par des membres du
jeu d'approbateurs de l'organisation, le jeu déclaré, et son inscription au
journal ; et sept vérifications AT-1 à AT-7 (CT-1 §11.4), toutes
exécutables avec les seules pièces du dossier. CT-7 EX-7.1 fixe leur
portée : une attestation retenue ne change aucun verdict, une attestation
non retenue est signalée sans invalider l'événement prouvé. Cette section
le rend exécutable, en un seul endroit ; EX-6.19 dit la proposition de
l'énoncé, EX-6.20 les faits rapportés, la section 7.10 ce que cela ne
prouve pas.

**EX-5.10 (rattachement, présence au rapport)** Les vérifications AT-1 à
AT-5 sont rangées sous le contrôle 7 et AT-6, AT-7 sous le contrôle 6 :
leur champ `controls` vaut `[7]` ou `[6]`, et le contrôle les liste dans
`checks`. Motif : l'attestation est signée par des membres d'un jeu
d'approbateurs, comme la décision du contrôle 7 ; son inscription est un
événement signé par l'enregistreur, comme ceux du contrôle 6. Les sept
figurent dans le rapport, dans l'ordre AT-1 à AT-7, après K-9 (ou après
A-4 sans K-) et avant T-1, si et seulement si l'index déclare la partie
présente (quatorze parties, quatorzième à `present: true`). Index à douze
ou treize parties, ou quatorzième partie déclarée absente : aucune AT- ne
figure, `absent_parts` porte la partie quand elle est déclarée absente
(EX-6.21).

**EX-5.11 (aucun effet sur les statuts ni sur le verdict)** Une
vérification AT- est sans effet sur le statut de son contrôle **quel que
soit son statut**, `echoue` compris : elle s'ajoute aux vérifications de la
règle 2 d'EX-6.4, et la règle 1 d'EX-6.4 ne la compte pas. Elle n'entre ni
dans `failed_checks` ni dans `blocking_unexecuted`, et EX-6.7 ne la compte
pas : le verdict, le code de retour, la borne (EX-6.12) et le statut des
huit contrôles d'un dossier sont ceux qu'il aurait sans la partie. Une
attestation qui n'est pas retenue (EX-6.19) est signalée par AV-AT-1, par
le fragment FP « non retenue » et par ses AT- en échec dans `checks`.
`--exiger` ne peut pas exiger une attestation (section 17). Seule D-2, qui
porte sur l'index et non sur l'attestation, peut rendre invalide un dossier
qui porte la partie (CT-1 §11.4). Motif : l'attestation est une déclaration
(CT-7 EX-7.1) ; une déclaration fausse ou mal signée ne dit rien de
l'événement prouvé, et ne doit pas permettre à un exportateur de rendre
invalide, en y joignant une pièce, un dossier qui ne l'est pas.

**EX-5.12 (raisons de non-exécution)** Les raisons sont celles de la table
6.2, appliquées ainsi :

| Vérification | `non_execute`, raison | Cas |
|---|---|---|
| AT-2 à AT-7 | `prerequis_en_echec` | AT-1 en échec ; pour AT-4, AT-3 en échec ; pour AT-5 et AT-6, `evenement.json` inexploitable ; pour AT-6, AT-2 en échec ou `cles.json` inexploitable (première partie de E-8) ; pour AT-7, AT-6 en échec ou non exécutée pour l'une de ces raisons, ou pour la raison `ancre_absente` |
| AT-6 | `partie_absente` | `inscription` vaut `null` ; cette raison l'emporte sur toutes les autres, sauf l'échec d'AT-1 |
| AT-6 | `ancre_absente` | l'événement d'inscription passe toutes ses règles, mais sa clé (`recorder_key_id`) n'est pas celle de l'événement prouvé : `cles.json` étant déclaré par l'exportateur, rien ne relie cette clé au journal de l'événement (CT-1 §11.4) |
| AT-7 | `partie_absente` | AT-6 non exécutée, `partie_absente` |
| AT-7 | `piece_hors_dossier` | AT-6 réussie, et la version de politique de l'événement prouvé n'est pas celle de l'inscription : l'ensemble de politique en vigueur pour l'événement n'est pas dans le dossier (comme A-4) |

AT-1 n'a pas de raison de non-exécution : elle est `reussi` ou `echoue`. Le
champ `admitted` suit la table 6.2 (`prerequis_en_echec` : `false`), mais
EX-5.11 exclut les AT- de `blocking_unexecuted`. Le `detail` de chaque AT-
dit la valeur comparée (le `D_P` recalculé pour AT-2, les adresses
recouvrées pour AT-3, le nombre de signataires membres et le seuil pour
AT-4, les deux versions de politique pour AT-7).

`{ids}` désigne les AT- en échec, dans l'ordre du rapport ; s'il n'y en a
aucune, les AT-1 à AT-6 non exécutées faute de prérequis
(`prerequis_en_echec`), dans l'ordre du rapport (une attestation peut n'être
pas retenue sans AT- en échec : AT-5 non exécutée quand `evenement.json` est
inexploitable).

Avertissements de la partie (ordre d'EX-6.15 ; un avertissement ne change
aucun statut) :

| Id | Levé par | Quand | Détail |
|---|---|---|---|
| AV-AT-1 | la première AT- de `{ids}` | l'attestation n'est pas retenue | `attestation de périmètre non retenue : {ids} en échec ; elle ne change ni les statuts ni le verdict`, ou, sans AT- en échec, `attestation de périmètre non retenue : {ids} non exécutée(s) ; elle ne change ni les statuts ni le verdict` |
| AV-AT-2 | AT-4 | AT-4 réussie, `approbations.json` exploitable, et `approver_set` de la partie diffère du sien (membres, en ensemble, ou `threshold`) | `jeu d'approbateurs de l'attestation différent de celui de approbations.json` suivi des deux sources |
| AV-AT-3 | AT-7 | AT-7 `non_execute`, `piece_hors_dossier` | `version de politique de l'événement ({v_e}) différente de celle de l'inscription ({v_i})` |

### 5.6 Application des vérifications de CT-1 : cas que CT-1 laisse ouverts (révision 0.4)

CT-1 §11.4 définit D-1 à A-4 ; CT-6 ne les redéfinit pas. La construction
d'un second vérificateur (binaire Go, section 14) et d'une bibliothèque
écrite depuis CT-1 seul (`paquets/noyau`) a montré des cas que le texte de
CT-1 ne tranche pas. Cette section fixe la lecture que tout vérificateur
conforme à CT-6 applique ; elle choisit, dans l'ordre, ce que les vecteurs
publiés fixent, ce que les implémentations font de concert quand c'est sûr,
sinon la lecture sûre. Chaque règle est transmise à CT-1 pour sa révision
0.5 (section 16) ; un écart entre CT-1 et cette section est un défaut à
corriger dans l'un des deux textes, jamais une liberté laissée aux
implémentations.

**EX-5.13 (exploitable)** Deux notions servent. Une partie **exploitable**
(section 2) peut enfreindre son schéma : la vérification qui la porte
échoue, et les autres vérifications qui la lisent s'exécutent sur les champs
bien typés qu'elles lisent (vecteurs de CT-1 `invalide-echange-sans-reponse`
: E-1 et E-3 en échec ; `invalide-e1-attestation-non-executee` : E-1, E-7,
E-8, C-2 et M-1). C'est le sens d'« `evenement.json` exploitable » dans la
table 5.3 (contrôle 1) et pour les vérifications E-, C-, M-, P- et K-. Quand
le texte accole une vérification à « exploitable », c'est elle qui doit avoir
réussi : « `manifeste.json` exploitable (P-1) » (tables 5.3 et d'EX-5.9, EX-5.4)
exige P-1 réussie ; « `cles.json` exploitable (E-8) » exige la première partie
de E-8 (EX-12.4) ; « `evenement.json` exploitable (E-1, E-2) », sens retenu
pour AT-5 et AT-6 (table 5.3, EX-5.12 ; CT-1 §11.4, révision 0.4), exige E-1
et E-2 réussies : un événement prouvé contraire à son schéma laisse AT-5
`non_execute` (`prerequis_en_echec`, vecteur
`invalide-e1-attestation-non-executee`). Une
partie qui n'est pas exploitable n'est pas lue : rien n'en est repris, ni
dans les vérifications, ni dans le rapport (EX-6.13, EX-6.22).

Voisin qui n'est pas un objet (règle unique, la même que CT-1 §11.4,
révision 0.5) : un membre `previous` ou `next` de `voisins.json` absent, ou
dont la valeur n'est ni un objet ni `null`, met en échec C-1 (enveloppe et
relation de `seq`), E-1 pour ce voisin s'il est présent (E-2 à E-11 ne s'y
exécutent pas, et sont rapportées `non_execute`, `prerequis_en_echec`, si elles
n'échouent pour aucun autre événement ; un membre absent n'est pas un
événement et E-1 ne le concerne pas),
et C-2, C-3 et P-3, dont une relation l'a pour terme ; il n'est candidat ni
à la demande d'A-4 ni à l'événement `last_seq` de K-6, qui se jugent sans lui
et n'échouent pas à cause de lui (`piece_hors_dossier` si aucun autre
événement ne convient) ; l'autre voisin est contrôlé normalement. Un
élément de `events` de `approbations.json` qui n'est pas un objet met en
échec E-1 et A-2. `approval` de l'événement prouvé qui n'est ni nul ni un
objet met en échec E-1 et A-1 à A-4 (pour A-4, `request_hash`, terme de sa
propre règle, ne se lit pas ; un candidat qui n'est pas un objet n'est, lui,
que non trouvé), avec les cascades de la règle des relations (E-3, E-5,
E-9…) ; `execution.tool` qui n'est pas une
chaîne met en échec E-1 et E-3. La règle d'origine de C-2 (`prev_hash` nul
si et seulement si `seq = 1`) s'applique aux voisins comme à l'événement
prouvé, et seulement à un événement dont `seq` est un entier : sinon elle
n'est pas évaluée et le défaut est porté par E-1 seule (CT-1 §7.2 et §11.4,
révision 0.5, même règle dans un journal et dans un dossier). Motif : CT-1 §11.4 dit à la fois qu'un tel voisin est un événement
qui n'est pas un objet (E-1) et qu'une relation dont un terme ne se calcule
pas n'est pas tenue (C-2, C-3, P-3) ; la relation d'A-4 et de K-6 est
existentielle (« le voisin dont le hash recalculé égale… ») : un terme
incalculable fait seulement que l'objet n'est pas trouvé.

**EX-5.14 (D-1)** D-1 se juge d'abord sur le schéma de l'index : un index
contraire à son schéma met D-1 en échec (EX-4.11, point 3). La comparaison
d'`event.seq` et `event.hash` exige `evenement.json` exploitable ; quand il ne
l'est pas, D-1, conforme au schéma, est `non_execute`, raison
`prerequis_en_echec`, jamais `reussi` (vecteur de CT-1 `invalide-partie-nulle`
: seule E-1 en échec). Les valeurs que D-1 compare sont celles que CT-1 §11.4
lui donne.

**EX-5.15 (événement prouvé inexploitable ; contrôles 4, 5 et 8)**
`evenement.json` est inexploitable quand il est absent du répertoire ou n'est
pas un fichier ordinaire (D-2 en échec, EX-4.11), quand il dépasse 16 Mio,
n'est pas du JSON au sens d'EX-4.16 ou n'est pas un objet (littéral `null`,
tableau, nombre : E-1 en échec), ou quand il n'a pas de forme canonique (E-2
en échec ; E-1 est alors `non_execute`, `prerequis_en_echec`, puisque la
validation d'un objet à nom en double dépendrait de l'occurrence lue ;
vecteur de CT-1 `invalide-nombre-non-entier`). Alors :

1. toute vérification de CT-1 qui lit l'événement prouvé, une de ses valeurs
   ou son hachage recalculé est `non_execute`, `prerequis_en_echec`, sauf si
   elle échoue sur ce qu'elle lit des autres parties : la part de sa règle
   qui ne lit pas l'événement est évaluée, et son échec l'emporte (CT-1
   §11.4, révision 0.5 ; par exemple P-1 échoue pour un manifeste de 7 200 s,
   E-8 pour un `cles.json` à `key_id` en double, P-5 pour un `periodHash`
   recalculé différent de `manifeste.sig.period_hash`) ; jamais `reussi`. Cela
   vaut pour : D-1
   (EX-5.14), celles de E-1 à E-11 qui ne sont pas déjà en échec sur un voisin
   ou une décision jointe, C-1 à C-3, M-1, M-3, P-1, P-2, P-5 (qui exige
   `cles.json` exploitable (E-8), dont la première partie compare `org_id` et
   `journal_id` à ceux de l'événement), A-1 à A-4, K-1 à K-9
   quand la partie est déclarée présente (K-1 garde le contrôle de schéma
   d'EX-5.9 : un défaut de schéma la met en échec), AT-5 et AT-6 ;
2. P-1 n'est jamais `reussi`, puisqu'elle compare `org_id` et `journal_id` du
   manifeste à ceux de l'événement (CT-1 §11.4) ; elle échoue si la part de
   sa règle qui ne lit pas l'événement ne tient pas, et n'est pas exécutée
   sinon : T-2, O-2, R-9 et R-10 sont
   `non_execute`, `prerequis_en_echec` (EX-5.4), et N-4 ne figure pas au
   rapport (EX-12.5) ;
3. statuts : contrôle 1 `echoue` si E-1 ou E-2 a échoué, sinon `non_execute`
   (`prerequis_en_echec`, événement absent du répertoire) ; contrôles 2, 3, 6
   et 7 `non_execute` (`prerequis_en_echec`), sauf échec d'une de leurs
   vérifications ; contrôles 4, 5 et 8 dont les parties requises sont
   présentes : `echoue` si l'une de leurs vérifications échoue, sinon
   `non_execute`, raison `prerequis_en_echec` (EX-9.18, EX-10.12, EX-11.20,
   EX-6.5), jamais `reussi`, et cela même si leurs autres vérifications
   réussissent ; une partie requise absente garde la raison d'EX-4.3 (vecteur
   de CT-1 `invalide-partie-nulle` : contrôles 4, 5 et 8 `non_execute`,
   `hors_perimetre_version`) ; verdict `invalide`, code 1 ;
   l'événement n'est pas désigné (`event`, `org_id`, `journal_id` nuls,
   EX-6.22).

Motif : `reussi` dit que la règle tient (EX-6.1) ; la règle de P-1 ne peut pas
tenir sans l'événement, et un contrôle dont une vérification n'a pas pu
s'exécuter faute de prérequis n'est pas réussi (EX-6.4, règle 2). Le cas a
été trouvé par la confrontation du binaire Go et de l'implémentation de
référence, qui rendait alors les contrôles 4, 5 et 8 `reussi` ; il est
publié par EX-A.24.

**EX-5.16 (A-1, A-2, A-3)** A-1 juge la partie `approbations.json` et son
enveloppe (présence selon `approval`, `ticket`, `request_hash`, schéma de
l'enveloppe) ; les événements de `events` relèvent de E-1, comme ceux de
`voisins.json` (vecteur `invalide-approbateur-double` : E-1 et A-3 en échec,
pas A-1). A-2 et A-3 n'ont pas A-1 pour prérequis : elles s'exécutent quand
A-1 échoue sur `ticket` ou `request_hash` (vecteur
`invalide-ticket-approbations` : A-1 seule en échec, A-2 et A-3 réussies) ;
elles sont `non_execute`, `prerequis_en_echec`, quand `approbations.json` est
absent du répertoire ou inexploitable, et `partie_absente` quand la partie est
déclarée absente avec `approval` nul et la raison exacte « aucune approbation
liée » (EX-6.3, inchangée). Révision 0.5 de CT-1, que CT-6 reprend : `approval`
nul exige la partie déclarée absente avec cette raison exacte ; partie
présente, ou absente sous une autre raison, met A-1 en échec et laisse A-2 à
A-4 `non_execute`, `prerequis_en_echec` ; « présente » s'entend de la
déclaration de l'index : le fichier peut manquer, D-2 échouant alors en plus
(EX-4.11, point 1) ; `approval` non nul et partie
déclarée absente met A-1 en échec, laisse A-2 et A-3 `non_execute`
(`prerequis_en_echec`) et A-4 s'exécute ; sur une partie exploitable
contraire au schéma de son enveloppe, ce qui s'exécute est ce que CT-1 §11.4
fixe partie par partie (EX-5.13). « Chaque événement de `events` passe E-1 à E-11 » (A-2) se lit
« est soumis à E-1 à E-11 » : l'échec est porté par la vérification E-
concernée, pas par A-2 (vecteurs `invalide-approbateur-substitue` et
`invalide-signature-s-haut` : E-9 seule en échec, alors que la décision
jointe porte la même signature).

**EX-5.17 (E-3)** E-3 est la règle exacte de cohérence avec la sorte que
CT-1 §5.3 écrit en révision 0.5 (« Cohérence avec la sorte : règle exacte de
E-3 ») ; CT-6 n'y ajoute ni n'en retire rien. Elle s'applique à chaque
événement que E-3 contrôle : l'événement prouvé, les voisins et les
décisions de `approbations.json`, et pas seulement, pour une décision, par
A-2. Les points que la construction du binaire a dû trancher y sont fixés :
un nom en `noortrace.` hors des quatre noms réservés met E-3 en échec ; un
appel d'outil a `policy.decision` dans {`autorise`, `a_approuver`,
`refuse`}, un `execution.status` cohérent avec sa décision et son
`approval`, et des effets vides quand il est retenu ou refusé ; un échange a
`approval` nul ; une décision porte `execution.arguments.value` de même
forme canonique que l'objet signé `A = { decision, journal_id, org_id,
request_hash, ticket }` construit depuis son `approval` et son enveloppe
(CT-1 §6.3) ; une rotation a les effets de la règle 4 de CT-1 §8 ; un
changement de politique a `execution.arguments.value` = `{ policy_version,
policy_sha256 }`. Le binaire Go (lecture 13 de son `LISEZMOI.md`) ne
contrôlait ni la cohérence de la décision, du statut et de l'approbation d'un
appel, ni l'`approval` d'un échange, ni les effets d'une décision : il doit
appliquer la règle de CT-1 en entier (section 16).

**EX-5.18 (A-4)** L'événement de demande « dans le dossier » est le voisin
dont le hachage recalculé égale `request_hash` ; son `execution.status` doit
être `retenue` (vecteur `invalide-demande-refusee`). Aucun voisin ne l'étant,
A-4 est `non_execute`, `piece_hors_dossier` (admise), même si un voisin est un
appel retenu d'un autre hachage ; `voisins.json` inexploitable :
`prerequis_en_echec`. Un voisin qui n'est pas un objet n'est pas candidat et
ne fait pas échouer A-4 (EX-5.13).

**EX-5.19 (E-5, E-9)** `approval.approvers` ou `approval.signatures` qui n'est
pas un tableau (`null` compris) met E-9 en échec, en plus de E-1 et E-5, au
lieu de la laisser réussir sur zéro signature. E-9 parcourt les signatures :
une signature sans `approvers[i]` met E-9 en échec en plus de E-5 ; un
approbateur sans signature relève de E-5 seule (vecteur
`invalide-signature-manquante`).

**EX-5.20 (portée de E-2)** E-2 porte la forme canonique (EX-4.16, point 4)
de toutes les parties JSON de CT-1, `points-de-controle.json` comprise, et de
`dossier.json` (EX-4.12). Un `points-de-controle.json` sans forme canonique
met E-2 en échec et laisse K-1 à K-9 `non_execute` (`prerequis_en_echec`) :
rien n'en est lu. `attestation-perimetre.json` reste hors de E-2 : tout défaut
relève d'AT-1, sans effet sur le verdict (EX-4.15, EX-5.11). Les trois
parties JSON du contrôle 8 ont leur propre règle (EX-11.10, EX-11.12).
`evenement.json` sans forme canonique : EX-5.15.

## 6. Verdicts

### 6.1 Statut d'une vérification

**EX-6.1** Chaque vérification a l'un de trois statuts : `reussi` (exécutée,
la règle tient), `echoue` (exécutée, la règle ne tient pas), `non_execute`
(pas exécutée, avec une raison de la section 6.2). Une vérification
`non_execute` n'est jamais comptée comme réussie. `reussi` dit que la règle
tient sur les entrées ; ce que cela prouve dépend des hypothèses de 3.5. Sur
un réseau d'essai, H5 ne tient pas, et un contrôle 5 réussi ne prouve rien
(AV-O-3) ; les autres pièces d'essai que les données désignent sont dites en
6.10 (complément du 2026-11-19).

### 6.2 Raisons de non-exécution : liste fermée

| Raison | Sens | S'applique à | Admise |
|---|---|---|---|
| `partie_absente` | La partie du dossier ou l'entrée à part qu'il faut est déclarée absente dans l'index, avec une raison, ou n'a pas été fournie ; ou bien la partie est présente mais ne porte pas encore ce qui la rend vérifiable (preuve OpenTimestamps sans attestation Bitcoin, O-7) ; ou bien un élément attendu manque dans une partie présente (`registre.json` sans entrée `inscription`, R-10 ; sans entrée `ancre_point_de_controle`, R-11) ; ou bien (révision 0.2) une ancre vaut `null` dans `anchors` de `points-de-controle.json` (K-7, K-8, K-9). Le nom reprend la « partie absente » de CT-1 §11.4. Pour une entrée à part, il veut dire « entrée non fournie », sans faire de cette entrée une partie requise (EX-4.3). | vérifications, contrôles | oui |
| `ancre_absente` | Aucun fichier d'ancres, ou le fichier ne contient pas l'ancre exigée (y compris, révision 0.4, un jeton sans certificats vérifié sans aucune autorité d'horodatage, T-4, EX-9.10 : un `sid` qui ne désigne aucun certificat alors que le jeton en porte ou que le fichier d'ancres porte une autorité d'horodatage est un échec, non une ancre absente ; et une chaîne d'en-têtes qui ne couvre pas les hauteurs nécessaires ou n'atteint pas la profondeur `min_confirmations`, section 10). | vérifications, contrôles | oui |
| `hors_perimetre_version` | La partie est absente avec la raison exacte « hors périmètre CT-1 » (dossier produit pour la seule CT-1), ou la pièce emploie une construction que la version 0 du vérificateur ne vérifie pas (par exemple une opération OpenTimestamps hors du profil de la section 10). | vérifications, contrôles | oui |
| `piece_hors_dossier` | L'objet de la vérification n'est pas dans le dossier : l'événement de demande, pour A-4 ; l'événement `last_seq` du point de contrôle du journal, pour K-6 (révision 0.2) (CT-1 §11.4). | vérifications seulement | oui |
| `prerequis_en_echec` | Une vérification dont elle dépend a échoué ou n'a pas été exécutée pour cette même raison (EX-5.5), ou une pièce dont elle dépend est inexploitable. | vérifications, contrôles | non |

Un contrôle non exécuté pour une raison admise l'est pour l'une des trois
raisons du modèle de verdict : partie absente, ancre absente, hors périmètre
de la version. Une preuve OpenTimestamps qui ne porte que des attestations en
attente est une partie absente au sens de cette table : l'attestation Bitcoin
manque (section 10). Les deux autres valeurs ne servent qu'aux
vérifications : `piece_hors_dossier` reprend le seul cas admis de CT-1 en
dehors des parties absentes (A-4) ; `prerequis_en_echec` nomme le « non
exécuté sans raison admise » de CT-1 §11.4 et apparaît aussi au niveau d'un
contrôle, mais seulement dans un dossier déjà invalide.

**EX-6.2** Une vérification ou un contrôle `non_execute` DOIT porter
exactement une raison de cette table ; aucune autre valeur n'est admise. Le
texte libre (`detail`) peut préciser la raison, jamais la remplacer.

**EX-6.3** Correspondance avec CT-1 : A-2, A-3 et A-4 non exécutées parce que
`approbations.json` est absent avec la raison « aucune approbation liée » →
`partie_absente` ; A-4 non exécutée parce que l'événement de demande n'est pas
dans le dossier → `piece_hors_dossier` ; toute autre non-exécution d'une
vérification de CT-1 (index, événement, voisins, chemin, manifeste, signature
de manifeste ou `cles.json` inexploitables, clé absente, validité non
annoncée) → `prerequis_en_echec`. Cette correspondance reproduit exactement la
distinction de CT-1 §11.4 entre raisons admises et non admises. Révision 0.2 :
K-6 non exécutée parce que l'événement `last_seq` n'est pas dans le dossier →
`piece_hors_dossier` ; K-7, K-8 ou K-9 non exécutée pour une ancre nulle →
`partie_absente` ; K-1 à K-9 non exécutées pour une partie présente mais
inexploitable, ou pour un prérequis en échec → `prerequis_en_echec` (EX-5.9).

Révision 0.3 : AT-6 non exécutée faute d'inscription et AT-7 non exécutée
pour la même raison → `partie_absente` ; AT-7 non exécutée parce que
l'événement de politique en vigueur pour l'événement prouvé n'est pas dans
le dossier → `piece_hors_dossier` ; AT-2 à AT-7 non exécutées pour un
prérequis en échec ou une pièce inexploitable → `prerequis_en_echec`
(EX-5.12).

### 6.3 Statut d'un contrôle

**EX-6.4** Sauf règle propre de sa section (EX-9.18 pour le contrôle 4,
EX-10.12 pour le contrôle 5, EX-11.20 pour le contrôle 8, qui prévalent), le
statut d'un contrôle se déduit de ses vérifications (table 5.1) :

1. `echoue` si au moins une de ses vérifications est `echoue` (sauf AT-1 à
   AT-7, EX-5.11) ;
2. sinon `non_execute` si une partie requise du contrôle est absente
   (EX-4.3), ou si au moins une de ses vérifications est `non_execute` pour
   une autre raison que `piece_hors_dossier`, sauf les vérifications déclarées
   sans effet sur le statut quand elles ne sont pas exécutées (en version 0 :
   T-11, EX-9.17 ; R-3 et R-10, EX-11.20 ; N-3, EX-12.4 ; N-4, EX-12.5 ;
   révision 0.2 : K-1 à K-9, EX-5.8, et R-11, EX-11.24 ; révision 0.3 : AT-1
   à AT-7, quel que soit leur statut, EX-5.11) ;
3. sinon `reussi`.

**EX-6.5** Sauf règle propre de sa section, la raison d'un contrôle
`non_execute` est la première de cette liste qui s'applique à l'une de ses
parties requises ou de ses vérifications : `prerequis_en_echec`,
`hors_perimetre_version`, `partie_absente`, `ancre_absente`. Cet ordre fait
passer ce qui invalide avant ce qui borne, et ce qui tient au dossier avant
ce qui tient aux ancres.

**EX-6.6** Un contrôle n'est jamais `reussi` quand une ancre qu'il exige
manque, quand une de ses parties requises est absente, ou quand sa preuve
OpenTimestamps n'a que des attestations en attente. Aucune implémentation ne
traite une ancre absente comme un succès.

### 6.4 Verdict global

**EX-6.7** Le verdict est :

1. `invalide` si au moins une vérification, de n'importe quelle famille (D-
   comprise), est `echoue`, ou `non_execute` avec la raison
   `prerequis_en_echec` ; révision 0.3 : les vérifications AT-1 à AT-7 ne
   comptent pas (EX-5.11), et ni `failed_checks` ni `blocking_unexecuted` ne
   les listent ;
2. sinon `incomplet` si l'option `--exiger` (section 8.2) nomme un contrôle
   dont le statut n'est pas `reussi`, ou (complément du 2026-11-19) un
   contrôle `reussi` sans valeur de preuve (EX-6.25), ou (complément du
   2026-11-23) si le rapport porte au moins un avertissement de pièce d'essai
   d'EX-6.24, quelle que soit sa vérification (EX-6.26), ou (complément du 2026-12-27) si la confiance n'est pas ancrée par le réviseur (EX-6.26, complément du 2026-12-27) ;
3. sinon `valide`.

Le rapport liste dans `failed_checks` les vérifications en échec et dans
`blocking_unexecuted` celles qui sont non exécutées sans raison admise, dans
l'ordre du rapport. Complément du 2026-11-23 : il dit dans
`incomplete_reasons` pourquoi le verdict est `incomplet` (EX-8.12).

`valide` ne veut pas dire « huit contrôles réussis ». Il veut dire : rien n'a
échoué, et ce qui n'a pas été exécuté l'a été pour une raison admise.
L'énoncé dit ce qui a été prouvé (section 6.5) ; la section 7 dit ce que cela
vaut. Pour un verdict `valide` ou `incomplet`, les contrôles 1, 2, 3 et 6 sont
toujours réussis : leurs parties sont obligatoires (CT-1 §11.1), donc ils ne
peuvent être non exécutés que pour `prerequis_en_echec`, qui invalide. Seuls
les contrôles 4, 5, 7 et 8 peuvent être non exécutés pour une raison admise. Complément du 2026-12-27 : la raison `ancre_absente` reste admise (elle n'invalide pas), mais elle ne laisse plus le verdict `valide` : il est `incomplet` (EX-6.26, complément du 2026-12-27) ; le contrôle 6 peut être non exécuté pour `ancre_absente` (EX-12.4), avec le même effet.

### 6.5 Énoncé : construction exacte

**EX-6.8** Pour un verdict `valide` ou `incomplet`, l'énoncé est une phrase
assemblée à partir des fragments ci-dessous, dans l'ordre F0 à F6, FK (révision
0.2, EX-6.16), FP (révision 0.3, EX-6.19), F7 et F8, sans aucun autre
caractère ; `␣` y note une espace (U+0020). Un fragment conditionnel n'apparaît
que si sa condition est vraie. Le vérificateur produit l'énoncé en français et
en anglais. F0 à F3 portent sur l'événement. F4, F5 et F6 sont les propositions
que les sections 9, 10 et 11 fournissent sur le manifeste ; F1 les relie à
l'événement, puisqu'il le dit inclus dans ce manifeste. FK (révision 0.2) porte
sur le point de contrôle du journal qui couvre l'événement (EX-6.16). F7 dit ce
qui n'est pas prouvé. Les accolades désignent des valeurs (EX-6.11).

| Fragment | Condition | Français | Anglais |
|---|---|---|---|
| F0 | toujours | `L'événement seq {seq} (hachage {hash}) du journal {journal_id} de l'organisation {org_id}` | `Event seq {seq} (hash {hash}) of journal {journal_id} of organisation {org_id}` |
| F1 | toujours | `␣est bien formé, {voisinage} et inclus dans la période du {period_start} au {period_end} close par le manifeste {period_hash}` | `␣is well-formed, {neighbours} and included in the period from {period_start} to {period_end} closed by manifest {period_hash}` |
| F2 | toujours, deux clés | `␣; l'événement est signé par la clé d'enregistreur {cle_evenement} et le manifeste par la clé {cle_manifeste}, {provenance}` | `; the event is signed by recorder key {cle_evenement} and the manifest by key {cle_manifeste}, {provenance}` |
| F2 | toujours, une clé | `␣; l'événement est signé, comme le manifeste, par la clé d'enregistreur {cle_evenement}, {provenance}` | `; the event is signed, like the manifest, by recorder key {cle_evenement}, {provenance}` |
| F3 | contrôle 7 réussi, `{decision}` = `approuve` | `␣; l'événement porte l'approbation de la demande {request_hash} (ticket {ticket}), signée par {approbateurs} ({nb} signatures, seuil de {required} sur {size} du jeu déclaré par le dossier)` | `; the event carries the approval of request {request_hash} (ticket {ticket}), signed by {approbateurs} ({nb} signatures, threshold {required} of {size} of the set declared by the dossier)` |
| F3 | contrôle 7 réussi, `{decision}` = `refuse` | `␣; l'événement porte le refus de la demande {request_hash} (ticket {ticket}), signé par {approbateurs} ({nb} signatures, seuil de {required} sur {size} du jeu déclaré par le dossier)` | `; the event carries the refusal of request {request_hash} (ticket {ticket}), signed by {approbateurs} ({nb} signatures, threshold {required} of {size} of the set declared by the dossier)` |
| F3 | contrôle 7 réussi, `{decision}` = `expire` | `␣; l'événement porte une demande d'approbation expirée sans signature (seuil de {required} sur {size} du jeu déclaré par le dossier)` | `; the event carries an approval request that expired without signature (threshold {required} of {size} of the set declared by the dossier)` |
| F4 | contrôle 4 réussi | `␣;␣` suivi de la proposition française de EX-9.20 | `;␣` suivi de la proposition anglaise de EX-9.20 |
| F5 | contrôle 5 réussi | `␣;␣` suivi de la proposition française de EX-10.15 | `;␣` suivi de la proposition anglaise de EX-10.15 |
| F6 | contrôle 8 réussi | `␣;␣` suivi de la proposition française de EX-11.22 | `;␣` suivi de la proposition anglaise de EX-11.22 |
| FK | révision 0.2 : conditions d'EX-6.16 | `␣;␣` suivi de la proposition française d'EX-6.16 | `;␣` suivi de la proposition anglaise d'EX-6.16 |
| FP | révision 0.3 : conditions d'EX-6.19 | `␣;␣` suivi de la proposition française d'EX-6.19 | `;␣` suivi de la proposition anglaise d'EX-6.19 |
| F7 | au moins un contrôle `non_execute` | `␣; ce dossier ne prouve rien sur␣` suivi des éléments, joints par `, sur␣` et, devant le dernier, par `␣ni sur␣` | `; this dossier proves nothing about␣` suivi des éléments, joints par `,␣` et, devant le dernier, par `␣or␣` |
| F8 | toujours | `.` | `.` |

Valeurs de `{voisinage}` et `{neighbours}` :

| Cas | Français | Anglais |
|---|---|---|
| deux voisins | `chaîné à ses voisins seq {p} et {n}` | `chained to its neighbours seq {p} and {n}` |
| `next` nul | `chaîné à son voisin précédent seq {p} (le dossier ne fournit pas de suivant)` | `chained to its previous neighbour seq {p} (the dossier gives no next event)` |
| `previous` nul | `premier événement du journal, chaîné à son voisin suivant seq {n}` | `the first event of the journal, chained to its next neighbour seq {n}` |
| les deux nuls | `premier événement du journal, sans voisin dans le dossier` | `the first event of the journal, with no neighbour in the dossier` |

Valeurs de `{provenance}` (EX-3.6). Les clés employées sont `{cle_evenement}`
et `{cle_manifeste}`, une seule quand elles sont égales ; les clés des voisins
et des décisions n'en sont pas, même quand N-3 les compare. Chaque clé
employée a sa provenance, la plus forte dont la condition est remplie, dans
l'ordre de la table :

| Provenance | Condition, pour une clé | Français, toutes les clés de même provenance (pluriel / singulier) | Anglais | Une clé, cas mixte |
|---|---|---|---|---|
| `ancres` | N-3 a réussi et a comparé cette clé à celle du fichier d'ancres | `clés fournies par le fichier d'ancres` / `clé fournie par le fichier d'ancres` | `keys given by the anchors file` / `given by the anchors file` | `fournie par le fichier d'ancres` / `given by the anchors file` |
| `registre` | le contrôle 8 a réussi et R-10, réussie, prouve une inscription dont la clé Ed25519 est la `public_key` de cette clé | `clés inscrites au registre` / `clé inscrite au registre` | `keys registered in the registry` / `registered in the registry` | `inscrite au registre` / `registered in the registry` |
| `dossier` | sinon | `clés déclarées par le dossier` / `clé déclarée par le dossier` | `keys declared by the dossier` / `declared by the dossier` | `déclarée par le dossier` / `declared by the dossier` |

Quand toutes les clés employées ont la même provenance, `{provenance}` est le
texte des colonnes « Français » et « Anglais », au pluriel pour deux clés, au
singulier pour une. Quand les deux clés ont des provenances différentes,
`{provenance}` est `clé {cle_evenement} {p₁}, clé {cle_manifeste} {p₂}`
(anglais `key {cle_evenement} {p₁}, key {cle_manifeste} {p₂}`), `{p₁}` et
`{p₂}` étant les textes de la dernière colonne. Le rapport porte la provenance
de chaque clé (`facts.recorder_keys`, section 8.6) et, pour l'ensemble,
`mixte` dans ce cas.

Éléments de F7, dans cet ordre :

| Condition | Français | Anglais |
|---|---|---|
| contrôles 4 et 5 non réussis | `sa date (contrôles 4 et 5)` | `its date (controls 4 and 5)` |
| contrôle 4 seul non réussi | `un horodatage par une autorité (contrôle 4)` | `a time-stamp by an authority (control 4)` |
| contrôle 5 seul non réussi | `un ancrage dans Bitcoin (contrôle 5)` | `an anchoring in Bitcoin (control 5)` |
| contrôle 7 non réussi | `une approbation (contrôle 7)` | `an approval (control 7)` |
| contrôle 8 non réussi | `son inscription au registre (contrôle 8)` | `its registration in the registry (control 8)` |

`{approbateurs}` : les adresses de `approval.approvers`, dans leur ordre,
jointes par `,␣` et, devant la dernière, par `␣et␣` (anglais `␣and␣`) ;
`{nb} signatures` s'écrit `1 signature` quand `{nb}` vaut 1.

Complément du 2026-11-16, décision du porteur : F3 nomme, pour une
approbation et pour un refus, la demande que les approbateurs ont signée
(`{request_hash}`, `{ticket}`, EX-6.11) ; il ne dit plus que l'événement
prouvé « a été approuvé », parce que les signatures portent sur l'objet `A`
de CT-1 §6.3 (décision, organisation, journal, `request_hash`, `ticket`) et
non sur l'appel prouvé (7.2). La ligne `expire` ne change pas.

Complément du 2026-11-23, décision du porteur (dossiers d'essai : l'énoncé
nomme les pièces d'essai). Chaque pièce d'essai que l'énoncé nomme est
suivie, immédiatement, de `␣(pièce d'essai, sans valeur de preuve hors des
essais)` (anglais `␣(test piece, no evidential value outside tests)`). La
règle est mécanique : une pièce est marquée dans l'énoncé si et seulement si
elle lève un avertissement d'EX-6.24 dans le rapport, et partout où l'énoncé
la nomme ; l'énoncé ne juge rien de plus. Pièces et places : `{cle_evenement}`
et `{cle_manifeste}` de F2, dans la phrase et dans `{provenance}` au cas
mixte (AV-N-1 de E-8 ou P-5) ; chaque adresse de `{approbateurs}` de F3 qui
lève AV-N-2 ; `<authority>` de F4 (EX-9.20) et `{authority_K}` de FK
(AV-T-5 de T-7 ou K-7) ; `<chain_id>` de F6 (EX-11.22) et `{chain_id}` de la
clause registre de FK (AV-R-4), ainsi que `<recorder_key_id>` dans les deux
mentions de la clé de chaîne de F6 quand AV-N-1 le désigne ; `{key_id}` de la
tête de FK (AV-N-1 de K-3, ou la clé de l'événement ou du manifeste) ;
`{cle_i}` et les `{signataires}` de FP quand ils sont une clé ou un compte
qui lève AV-N-1 ou AV-N-2. Le réseau `regtest` garde sa mention d'AV-O-3,
réécrite avec les mêmes mots : ` (réseau d'essai, sans valeur de preuve hors
des essais)` (anglais ` (test network, no evidential value outside tests)`),
dans F5 (EX-10.15) et dans la clause Bitcoin de FK. Ne changent pas :
l'ordre des clauses, le reste du texte, les schémas, `facts`. Raison : celui
qui ne cite que l'énoncé ne doit pas pouvoir faire croire qu'un dossier
d'essai prouve quelque chose. Un énoncé produit avant ce complément ne porte
pas la mention, ce qui ne dit pas que ses pièces ne sont pas d'essai.

**EX-6.16 (fragment FK, point de contrôle du journal ; révision 0.2)** FK
n'apparaît que si les contrôles 1, 3 et 6 sont `reussi`, si K-1 à K-5 sont
`reussi`, si K-6 est `reussi` ou `non_execute` avec la raison
`piece_hors_dossier`, et si au moins une des trois conditions d'ancre suivantes
est remplie : K-7 `reussi` ; K-9 `reussi` ; K-8 `reussi` avec `inclusion` égale
à `prouvee` (R-11 `reussi` dans un contrôle 8 `reussi`, EX-11.25). Il est formé,
sans autre caractère, de la tête, des clauses d'ancre dont la condition est
remplie, dans l'ordre jeton, Bitcoin, registre, puis de la clôture :

| Élément | Condition | Français | Anglais |
|---|---|---|---|
| tête | toujours | `l'événement est couvert par le point de contrôle du journal de taille {tree_size} de sa période (empreinte {checkpoint_hash}, signé par la clé d'enregistreur {key_id}, {provenance_point}), préfixe prouvé de ce manifeste` | `the event is covered by the journal checkpoint of size {tree_size} of its period (digest {checkpoint_hash}, signed by recorder key {key_id}, {provenance_point}), a proven prefix of this manifest` |
| jeton | K-7 réussie | `, horodaté au plus tard le {upper_bound_K} UTC selon {authority_K} (unité {tsu_K})` ; sans `accuracy`, « `{upper_bound_K}` UTC » devient « `{gen_time_K}` UTC, à la précision près de la politique `{policy_K}`, que le jeton n'indique pas » (règle d'EX-9.20) ; suivi, si T-11 a réussi sur ce jeton, de ` (horodatage qualifié {eIDAS\|ZertES} selon le réviseur ({source}))` | `, time-stamped no later than {upper_bound_K} UTC according to {authority_K} (unit {tsu_K})` ; “`{gen_time_K}` UTC, within the accuracy of policy `{policy_K}`, not stated in the token” ; ` ({eIDAS\|ZertES} qualified time-stamp according to the reviewer ({source}))` |
| Bitcoin | K-9 réussie | `, antérieur à la création du bloc Bitcoin {retained_height_K} ({block_hash_K}, réseau {network}) sous {confirmations_K} blocs rattachés au point de contrôle Bitcoin {checkpoint_height} du réviseur` ; sur `regtest`, suivi de ` (réseau d'essai, sans valeur de preuve hors des essais)` | `, earlier than the creation of Bitcoin block {retained_height_K} ({block_hash_K}, {network} network) under {confirmations_K} blocks connected to the reviewer's Bitcoin checkpoint {checkpoint_height}` ; ` (test network, no evidential value outside tests)` |
| registre | K-8 réussie, `inclusion` `prouvee` | `, ancré au registre {chain_id} au bloc {block_number} (heure déclarée par le bloc : {block_time} UTC) par AttestationRegistry {contract}` | `, anchored in registry {chain_id} in block {block_number} (time declared by the block: {block_time} UTC) by AttestationRegistry {contract}` |
| clôture | toujours | avec la clause jeton : ` ; une réécriture postérieure à cet instant serait détectée` ; sinon, avec la clause Bitcoin : ` ; une réécriture postérieure à la création de ce bloc serait détectée` ; sinon : ` ; une réécriture postérieure à l'inclusion de cette ancre serait détectée` | `; a rewrite after that instant would be detected` ; `; a rewrite after that block was created would be detected` ; `; a rewrite after that anchor was included would be detected` |

Valeurs : `{tree_size}` et `{key_id}` sont ceux du point, `{checkpoint_hash}`
le `checkpoint_hash` recalculé (K-2) ; `{provenance_point}` est la provenance
de la clé du point par la table d'EX-6.8, colonne « Une clé, cas mixte » :
« fournie par le fichier d'ancres » si N-3 a comparé cette clé (EX-12.6),
« inscrite au registre » si R-10 réussie dans un contrôle 8 réussi prouve une
inscription de sa clé publique, « déclarée par le dossier » sinon ; les valeurs
de la clause jeton sont celles de `facts.checkpoint.timestamp` (EX-9.22, forme
d'EX-9.19), celles de la clause Bitcoin de `facts.checkpoint.bitcoin`
(EX-10.16, forme d'EX-10.14 ; `{checkpoint_height}` est `checkpoint.height`),
celles de la clause registre de `facts.checkpoint.registry` (EX-11.25 ;
`{chain_id}` est `registry.chain_id` du fichier d'ancres, celui que R-4 a
comparé, non le `chain_id` déclaré de la partie). « Cet instant » est
`{upper_bound_K}` (ou `{gen_time_K}` sans précision). « Serait détectée » a le
sens de la section 7.9 : avec ce point et ces ancres, une version réécrite de
l'événement ou de la période ne passe plus K-2, K-5 et K-7 (ou K-9, ou K-8 et
R-11) ; personne ne veille.

Révision 0.4 : sans `accuracy`, le remplacement se fait à la lettre, sans
autre signe ; la clause jeton s'écrit donc, sans second « UTC » ni virgule
avant « selon » : `, horodaté au plus tard le {gen_time_K} UTC, à la
précision près de la politique {policy_K}, que le jeton n'indique pas selon
{authority_K} (unité {tsu_K})` ; en anglais `, time-stamped no later than
{gen_time_K} UTC, within the accuracy of policy {policy_K}, not stated in the
token according to {authority_K} (unit {tsu_K})` ; suivie, le cas échéant, de
la mention qualifiée. Les deux implémentations produisent ce texte.

Quand FK est présent, les éléments de F7 relatifs aux contrôles 4 et 5 se
lisent sur le manifeste et s'écrivent : `la date de son manifeste (contrôles 4
et 5)` (`the date of its manifest (controls 4 and 5)`), `un horodatage de son
manifeste par une autorité (contrôle 4)` (`a time-stamp of its manifest by an
authority (control 4)`), `un ancrage de son manifeste dans Bitcoin (contrôle
5)` (`an anchoring of its manifest in Bitcoin (control 5)`) ; les autres
éléments ne changent pas. Sans FK, F7 est celui de la table ci-dessus, et
l'énoncé de tout dossier sans la partie, ou dont les K- n'ont pas abouti, est
celui de la version 0.1 (EX-6.18).

**EX-6.19 (fragment FP, attestation de périmètre ; révision 0.3)** FP
n'apparaît que pour un verdict `valide` ou `incomplet` et si la partie
`attestation-perimetre.json` est déclarée présente. L'attestation est
**retenue** si AT-1 à AT-5 sont `reussi` et AT-6 `reussi` ou `non_execute`
avec la raison `partie_absente` ou `ancre_absente` ; AT-7, qui ne peut pas
échouer, n'y entre pas. Retenue, FP est formé, sans autre caractère, de la
tête, d'une clause d'inscription et de la clôture :

| Élément | Condition | Français | Anglais |
|---|---|---|---|
| tête | toujours | `le périmètre de capture est déclaré, non prouvé, par l'attestation {digest} valable du {from} au {until}, signée par {signataires} ({nb} signatures, seuil de {required} sur {size} du jeu déclaré par le dossier)` | `the capture perimeter is declared, not proven, by attestation {digest} valid from {from} to {until}, signed by {signers} ({nb} signatures, threshold {required} of {size} of the set declared by the dossier)` |
| inscription | AT-6 réussie | `, inscrite au journal par l'événement seq {seq_i} (clé {cle_i} {provenance})` ; suivi, si AT-7 a réussi, de ` sous une version de politique de même nom que celle de cet événement`, et sinon (AT-7 `piece_hors_dossier`) de `, sans preuve qu'elle était en vigueur pour cet événement (version de politique différente)` | `, recorded in the journal by event seq {seq_i} (key {cle_i} {provenance})` ; ` under a policy version with the same name as this event's` ; `, with no proof that it was in force for this event (different policy version)` |
| inscription | AT-6 `non_execute`, `partie_absente` | `, non inscrite au journal (ni sa date ni son rang ne sont établis)` | `, not recorded in the journal (neither its date nor its rank is established)` |
| inscription | AT-6 `non_execute`, `ancre_absente` | `, dont l'inscription jointe n'est pas signée par la clé de l'événement prouvé (ni sa date ni son rang ne sont établis)` | `, whose attached inscription is not signed by the proven event's key (neither its date nor its rank is established)` |
| clôture | toujours | `, et qui ne déclare aucune exception de capture` (aucune), `, et qui déclare 1 exception de capture` (une), `, et qui déclare {k} exceptions de capture` (plusieurs) | `, and which declares no capture exception` ; `, and which declares 1 capture exception` ; `, and which declares {k} capture exceptions` |

Non retenue, FP est `l'attestation de périmètre jointe n'est pas retenue
(vérification(s) en échec : {ids})` (anglais `the attached perimeter
attestation is not retained (failed check(s): {ids})`), `{ids}` étant les
AT- en échec, dans l'ordre du rapport, jointes par `,␣` ; s'il n'y en a
aucune, FP est `l'attestation de périmètre jointe n'est pas retenue
(vérification(s) non exécutée(s) : {ids})` (anglais `the attached perimeter
attestation is not retained (check(s) not run: {ids})`), `{ids}` étant
alors les AT-1 à AT-6 non exécutées faute de prérequis (5.5).

Valeurs : `{digest}` est `D_P` recalculé (AT-2) ; `{from}` et `{until}`
sont `validity.from` et `validity.until` au format des instants d'EX-6.11 ;
`{signataires}` et `{signers}` sont les adresses de `signed.signatures`,
dans leur ordre, jointes comme `{approbateurs}` (EX-6.8) ; `{nb}` est leur
nombre (`1 signature` quand il vaut 1) ; `{required}` et `{size}` sont ceux
de `approver_set.threshold` ; `{seq_i}` est le `seq` de l'événement
d'inscription ; `{cle_i}` est son `recorder_key_id`, qui est celui de
l'événement prouvé, et `{provenance}` la provenance de cette clé au sens
d'EX-6.8 (`fournie par le fichier d'ancres`, `inscrite au registre` ou
`déclarée par le dossier` ; anglais `given by the anchors file`,
`registered in the registry`, `declared by the dossier`), jamais « fournie
par le fichier d'ancres » quand N-3 ne l'a pas comparée ; `{k}` est le
nombre d'éléments de `not_captured`. AT-7 ne compare que des noms : une
version de politique réannoncée sous le même nom avec un autre contenu la
fait réussir, et FP ne dit alors que « même nom », jamais que l'attestation
était en vigueur. Aucun
texte libre de l'attestation (`name`, `declaration`, `summary`,
`description`) n'entre dans l'énoncé : il pourrait contenir n'importe quelle
affirmation. Quand FP est présent, F7 ne change pas : le périmètre n'est
jamais compté parmi ce que le dossier prouve.

Exemple, dossier `valide-seq-12-attestation-inscrite` de CT-1 (journal
rejoué de CT-7 §7.5), fragment français tel qu'il s'insère avant F7 ou F8 :

```text
 ; le périmètre de capture est déclaré, non prouvé, par l'attestation 0x4481a2e47712539c4ca50f2eea3d6062ec11a70d497c153c1a6f707606657cfd valable du 2026-11-01T00:00:00Z au 2027-01-31T23:59:59.999Z, signée par 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 et 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc (2 signatures, seuil de 2 sur 3 du jeu déclaré par le dossier), inscrite au journal par l'événement seq 12 (clé rec-test-02 (pièce d'essai, sans valeur de preuve hors des essais) déclarée par le dossier) sous une version de politique de même nom que celle de cet événement, et qui déclare 1 exception de capture
```

et anglais :

```text
; the capture perimeter is declared, not proven, by attestation 0x4481a2e47712539c4ca50f2eea3d6062ec11a70d497c153c1a6f707606657cfd valid from 2026-11-01T00:00:00Z to 2027-01-31T23:59:59.999Z, signed by 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 and 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc (2 signatures, threshold 2 of 3 of the set declared by the dossier), recorded in the journal by event seq 12 (key rec-test-02 (test piece, no evidential value outside tests) declared by the dossier) under a policy version with the same name as this event's, and which declares 1 capture exception
```

Pour `valide-seq-7-complet-attestation` (sans inscription), FP porte la
clause `, non inscrite au journal (ni sa date ni son rang ne sont établis)`
à la place de la clause d'inscription, et l'énoncé est celui de
`valide-seq-7-complet` (annexe A.7) avec ce fragment inséré avant le point
final ; avec une signature substituée, FP est ` ; l'attestation de
périmètre jointe n'est pas retenue (vérification(s) en échec : AT-3)`, et
rien d'autre ne change.

**EX-6.9** Pour un verdict `invalide`, l'énoncé est formé de trois
fragments, le deuxième seulement si `blocking_unexecuted` n'est pas vide :

| Fragment | Français | Anglais |
|---|---|---|
| I0 | `Dossier invalide : vérification(s) en échec : {ids}` | `Invalid dossier: failed check(s): {ids}` |
| I1 | `␣; vérification(s) non exécutée(s) sans raison admise : {ids}` | `; check(s) not run without an admitted reason: {ids}` |
| I2 | `␣; le vérificateur n'affirme rien sur cet événement.` | `; the verifier asserts nothing about this event.` |

Les identifiants sont ceux de `failed_checks` et de `blocking_unexecuted`,
joints par `,␣`. Quand `failed_checks` est vide, I0 devient `Dossier
invalide : vérification(s) non exécutée(s) sans raison admise : {ids}`
(`Invalid dossier: check(s) not run without an admitted reason: {ids}`) et
I1 est omis.

**EX-6.10** Une entrée inutilisable (code 2) n'a pas d'énoncé.

**EX-6.11** Formats des valeurs de l'énoncé et du rapport :

- hachages, identifiants de 32 octets et adresses : hexadécimal minuscule
  complet, préfixe `0x` (CT-1 §3) ; le hachage d'un bloc Bitcoin est écrit
  dans l'ordre d'affichage usuel, octets inversés par rapport à la sortie de
  dSHA, qui est l'ordre où ce hachage figure dans `hashPrevBlock` de l'en-tête
  suivant (R2-F28, R2-F44, R2-F48) ;
- instants : RFC 3339 en UTC, `AAAA-MM-JJThh:mm:ssZ`, avec une fraction de
  seconde seulement si elle est non nulle, sans zéro final ; `{period_start}`
  et `{period_end}` sont les secondes UNIX du manifeste écrites ainsi ;
- entiers : décimal sans séparateur ;
- `{seq}`, `{hash}`, `{org_id}`, `{journal_id}` : ceux de `evenement.json` ;
  `{period_hash}` : `periodHash` recalculé ; `{p}`, `{n}` : `seq` des voisins ;
- `{cle_evenement}` : `recorder_key_id` de l'événement prouvé ;
  `{cle_manifeste}` : celui de `manifeste.sig` ;
- `{decision}` : `approval.decision` de l'événement prouvé (`approuve`,
  `refuse` ou `expire`, CT-1 §5) ;
- `{request_hash}` (complément du 2026-11-16) : `approval.request_hash` de
  l'événement prouvé, hachage de 32 octets de l'événement de demande que les
  approbateurs ont signé avec la décision (CT-1 §5, §6.3) ; le vérificateur
  ne prouve pas que cette demande est l'appel prouvé (7.2) ;
- `{ticket}` (complément du 2026-11-16) : `approval.ticket` de l'événement
  prouvé, recopié tel quel. C'est une chaîne de 1 à 128 caractères (E-1),
  que les signatures des approbateurs couvrent (CT-1 §6.3) ; le schéma de
  CT-1 ne lui impose que sa longueur, et le vérificateur ne contrôle pas la
  forme que CT-3 EX-7.1 fixe au service. C'est une valeur signée par les
  approbateurs, non une affirmation du vérificateur ; dans le rapport
  lisible, elle est neutralisée comme toute chaîne issue d'une entrée
  (EX-8.5) ;
- `{nb}` : nombre d'adresses de `approval.approvers` ; `{required}` et
  `{size}` : `approval.threshold.required` et `approval.threshold.size`,
  déclarés par le dossier (A-3 vérifie que `size` est le nombre de membres du
  jeu déclaré) ;
- les valeurs des propositions F4, F5 et F6 sont celles que les sections 9.7,
  10.7 et 11.6 rapportent, aux formats de ces sections.

### 6.6 Borne

**EX-6.12** Quand au moins un des huit contrôles est `non_execute`, le rapport
porte une borne (CT-1 §11.3), dans la langue de sortie : `verdict borné :␣`
(anglais `bounded verdict:␣`) suivi, pour chaque contrôle non exécuté, dans
l'ordre de 1 à 8, de `contrôle {N} non exécuté ({raison})` (anglais
`control {N} not run ({raison})`), joints par `,␣`. Sinon la borne est nulle.
Ce que la borne laisse sans preuve est dit par le fragment F7 de l'énoncé. Les
vérifications K- non exécutées n'entrent pas dans la borne, qui ne nomme que
les contrôles (révision 0.2, EX-5.8) ; ce qu'un point de contrôle du journal a
prouvé ou non est dit par FK et par `facts.checkpoint`. Les vérifications AT-
n'entrent pas non plus dans la borne (révision 0.3, EX-5.11).

La raison que donne la borne est un code de la liste fermée de 6.2. Son nom
ne suffit pas toujours à dire la cause. La table 6.2 en donne la portée. La
puce « La borne » de 7.1 dit les cas que ce nom ne laisse pas deviner, et
comment les lire.

### 6.7 Faits rapportés

**EX-6.13** Le rapport JSON ne range sous `facts` que des valeurs établies par
des contrôles réussis : `recorder_keys` est nul si le contrôle 6 n'a pas réussi,
`approval` si le 7, `timestamp` si le 4, `bitcoin` si le 5, `registry` si le 8.
Les champs de `timestamp`, `bitcoin` et `registry` sont ceux qu'exigent EX-9.19,
EX-10.14 et EX-11.21. Une valeur lue dans le dossier sans être prouvée n'y
figure jamais ; les valeurs qu'une vérification en échec a lues figurent dans
son `detail`, comme diagnostic. Les champs `event`, `org_id`, `journal_id` et
`period` servent à désigner l'événement ; ils sont lus dans `evenement.json` et
`manifeste.json` quand ceux-ci sont exploitables, et ne sont pas des faits
prouvés quand le verdict est `invalide` (comme dans CT-1, rien n'est repris de
l'index à la place d'une partie inexploitable). Dans un rapport `invalide`,
`facts` garde, pour situer l'écart, les valeurs des contrôles réussis ; ce ne
sont pas des affirmations (7.4). Un programme qui lit le rapport NE DOIT
employer `facts` que si `verdict` vaut `valide` ou `incomplet`. Révision 0.2 :
`facts.checkpoint` est la seule exception à la règle du contrôle réussi : ses
valeurs sont établies par des vérifications K- réussies (EX-6.17), chacune dans
un contrôle qui n'a pas échoué. Révision 0.3 : `facts.perimeter` est une seconde
exception : ses valeurs sont établies par les vérifications AT- réussies
(EX-6.20), et déclarées par l'attestation ; `provenance` vaut toujours
`declaree`.

**EX-6.22 (désignation de l'événement ; révision 0.4)** `event` (`seq`,
`hash`, `ts`, `tool`), `org_id` et `journal_id` sont lus dans `evenement.json`
exploitable (EX-5.13), jamais dans l'index ni dans une autre partie. Chacun des
trois membres est jugé à part, contre le format que lui donne le schéma
`rapport-verification-v0` : `event` vaut `null` si `seq`, `hash` ou `ts`
manque ou ne suit pas son format (`seq` entier de 0 à 2⁵³ − 1, `hash`
hexadécimal minuscule de 32 octets, `ts` horodatage de CT-1 §3 à date
existante) ; sinon `event.tool` reprend `execution.tool` si c'est une chaîne,
et vaut `null` sinon (membre absent ou d'un autre type), sans annuler `event` ;
`org_id` vaut `null` si la valeur lue n'est pas un hexadécimal minuscule de 32
octets, sans effet sur `journal_id`, et réciproquement. `evenement.json` inexploitable :
les trois sont `null` (EX-5.15). Motif : le rapport reste conforme à son
schéma (EX-8.5) sans rien inventer, et une valeur bien formée n'est pas
effacée à cause de sa voisine.

**EX-6.15** Les avertissements (`warnings`) sont rapportés dans l'ordre du
rapport de la vérification qui les lève (son `check`, ordre de la section
5.2), puis par identifiant (`AV-T-1` avant `AV-T-2`…), puis, pour un même
identifiant et une même vérification, dans l'ordre de leur objet : attestations
dans l'ordre du fichier `.ots`, CRL dans l'ordre du fichier d'ancres puis du
champ `crls` du jeton, extensions dans l'ordre du jeton, certificats et
entrées dans l'ordre de leur partie. Deux implémentations conformes rendent
donc la même liste, dans le même ordre (V-1, V-8). Complément du
2026-11-19 : « par identifiant » se lit par famille, dans l'ordre T, O, R,
N, K, AT, puis par numéro ; c'est l'ordre de deux avertissements de familles
différentes levés par une même vérification (AV-T-5 et AV-K-2 sur K-7).

**EX-6.17 (`facts.checkpoint`, révision 0.2)** Le rapport porte toujours
`facts.checkpoint` : `null` sans partie `points-de-controle.json` vérifiée,
sans exception. Il n'est pas nul si et seulement si les contrôles 1, 3 et 6
sont `reussi`, K-1 à K-5 `reussi` et K-6 `reussi` ou `non_execute`
(`piece_hors_dossier`). Il porte alors `tree_size`, `last_seq`,
`checkpoint_ts` (déclaratif, horloge de l'enregistreur), `checkpoint_hash`
recalculé, `key_id` et `key_source` (provenance de la clé du point, EX-6.16),
`leaf_index` de l'événement, `consistency` (`first_size`, `second_size`,
`path_length`), `last_hash_checked` (vrai si K-6 a été exécutée), puis
`timestamp` (forme d'EX-9.19, non nul si K-7 `reussi`, EX-9.22), `bitcoin`
(forme d'EX-10.14, non nul si K-9 `reussi`, EX-10.16), `registry` (EX-11.25,
non nul si K-8 `reussi` ; son champ `inclusion` vaut `prouvee` ou
`declarative`), `rewrite_window_end` (l'`upper_bound` du jeton du point, ou
`null` sans K-7 réussie ou sans `accuracy`) et `rewrite_window_ms`
(`upper_bound` moins le `ts` de l'événement, en millisecondes, calculée
exactement sur des entiers de 64 bits, sans saturation (révision 0.9), ou
`null` ; négatif quand l'horloge de l'enregistreur avançait sur celle de l'autorité, ce
qu'AV-T-4 signale). Dans un rapport `invalide`, `facts.checkpoint` suit la
même règle que les autres faits : aide au diagnostic, jamais une affirmation
(7.4). Le schéma `rapport-verification-v0` définit `checkpoint` comme membre
facultatif de `facts`, pour qu'un rapport de la version 0.1 reste valide ; un
vérificateur de la révision 0.2 l'écrit toujours (EX-8.9).

**EX-6.20 (`facts.perimeter`, révision 0.3)** Le rapport porte toujours
`facts.perimeter` : `null` sans partie `attestation-perimetre.json`
déclarée présente, ou quand l'attestation n'est pas retenue (EX-6.19). Il
n'est pas nul si et seulement si l'attestation est retenue. Il porte alors
`provenance` (`declaree`), `digest` (`D_P` recalculé), `org_id`,
`journal_ids`, `valid_from`, `valid_until` et `issued_at` (déclaratifs),
`signers` (adresses recouvrées, AT-3), `required`, `size` et `set_source`
(jeu déclaré), `agents` (nombre d'agents), `capture_channels` (union des
canaux, dans l'ordre `mandataire_mcp`, `passerelle`, `icap`, `miroir`,
`sdk`, `opentelemetry`), `exceptions` (nombre d'éléments de
`not_captured`), `egress_default_policy`, `egress_rules_sha256`, et
`inscription` : `null` sans AT-6 réussie, sinon `seq`, `hash` recalculé,
`ts` (déclaratif), `key_id` (la clé de l'inscription, celle de l'événement
prouvé), `policy_version`, `policy_sha256` et `same_policy_version` (vrai si
AT-7 a réussi : même nom de version, sans preuve que l'attestation était en
vigueur). Dans un rapport `invalide`, `facts.perimeter` suit la règle
d'EX-6.13 : aide au diagnostic, jamais une affirmation. Le schéma
`rapport-verification-v0` définit `perimeter` comme membre facultatif de
`facts`, pour qu'un rapport des révisions 0.1 et 0.2 reste valide ; un
vérificateur de la révision 0.3 l'écrit toujours.

Exemple, dossier `valide-seq-12-attestation-inscrite` :

<!-- schema: faits_perimetre -->
```json
{
  "provenance": "declaree",
  "digest": "0x4481a2e47712539c4ca50f2eea3d6062ec11a70d497c153c1a6f707606657cfd",
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_ids": [
    "0x0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b",
    "0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164"
  ],
  "valid_from": "2026-11-01T00:00:00.000Z",
  "valid_until": "2027-01-31T23:59:59.999Z",
  "issued_at": "2026-10-30T16:00:00.000Z",
  "signers": [
    "0x70997970c51812dc3a010c7d01b50e0d17dc79c8",
    "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
  ],
  "required": 2,
  "size": 3,
  "set_source": "comptes Hardhat 1 à 3 (vecteurs CT-1)",
  "agents": 2,
  "capture_channels": [
    "mandataire_mcp",
    "passerelle",
    "icap"
  ],
  "exceptions": 1,
  "egress_default_policy": "refus_par_defaut",
  "egress_rules_sha256": "0xf36e414b01b7813795a3220703368246d2904119c701835cfbef527c2bfb23ae",
  "inscription": {
    "seq": 12,
    "hash": "0x5aac251a7fa898317e6fd40eae4594234960cf682e4a182cf2de0a9f65b0ef90",
    "ts": "2026-11-05T10:05:00.000Z",
    "key_id": "rec-test-02",
    "policy_version": "2026-11-05",
    "policy_sha256": "0x5016ffc47d07a5ec0dae8c464a0a5cf466cd4f425fadbf293dafbd36617f63d9",
    "same_policy_version": true
  }
}
```

### 6.8 Compatibilité avec les dossiers CT-1

**EX-6.14** Sur un dossier CT-1, sans fichier d'ancres ou avec un fichier
d'ancres conforme qui ne donne, pour l'organisation et le journal du dossier,
aucune clé d'enregistreur ou les mêmes clés que `cles.json`, le vérificateur
rend le même code de retour que la version CT-1 de
`scripts/verify/dossier.mjs`, et `failed_checks` est égal, dans le même ordre,
à la liste `controles_en_echec` de l'`attendu.json` du dossier. Les
contrôles 4, 5 et 8 y sont `non_execute`, raison `hors_perimetre_version` ; le
contrôle 7 l'est avec la raison `partie_absente` quand l'événement ne porte
pas d'approbation. Le libellé des lignes du rapport lisible change (section
8.5) et la sortie JSON de la version CT-1, qui n'avait pas de schéma, est
remplacée par le rapport de la section 8.6 ; le code de retour et la liste
des vérifications en échec ne changent pas. Un fichier d'ancres non conforme
rend le code 2 (EX-4.10) ; un fichier d'ancres qui donne, pour le triplet
(`org_id`, `journal_id`, `key_id`) d'une clé de `cles.json` qui signe un
événement du dossier ou le manifeste, une autre `public_key` fait échouer N-3
(EX-12.4), donc le contrôle 6, et rend un dossier CT-1 invalide : c'est le
comportement voulu, le dossier contredisant alors une ancre du réviseur. Une
clé dont le `key_id` ne figure pas dans le fichier d'ancres n'est pas
comparée. Elle ne fait rien échouer, même si le fichier donne d'autres clés
pour ce journal, et garde la provenance `dossier` (EX-6.8).

**EX-6.18 (compatibilité avec les dossiers de la version 0.1 ; révision 0.2)**
Sur un dossier dont l'index a douze parties, ou treize dont la treizième est
déclarée absente, le vérificateur de la révision 0.2 rend le même code de
retour, les mêmes statuts, le même énoncé, la même borne et les mêmes
`failed_checks`, `blocking_unexecuted`, vérifications non exécutées et
avertissements qu'en version 0.1 ; le rapport JSON ne diffère que par
`verifier.schemas` (neuf schémas, 8.6), `facts.checkpoint` (`null`) et, si la
treizième partie est déclarée absente, par la ligne correspondante
d'`absent_parts`. Les cinquante dossiers de `spec/vecteurs/ct-6/dossiers`
antérieurs à la révision 0.2 et les quarante de CT-1 gardent ainsi leur
`attendu.json` ; la CI le vérifie (V-9, annexe A.7). Révision 0.9 : R-11
figure au rapport quand la partie `points-de-controle.json` est déclarée
présente, ou quand `registre.json`, lu par la lecture stricte d'EX-4.16,
porte une entrée `ancre_point_de_controle` ; un `registre.json` que R-1
refuse ne fait pas figurer R-11.

**EX-6.21 (compatibilité avec les dossiers de la révision 0.2 ; révision
0.3)** Sur un dossier dont l'index a douze ou treize parties, ou quatorze
dont la quatorzième est déclarée absente, le vérificateur de la révision
0.3 rend le même code de retour, les mêmes statuts, le même énoncé, la même
borne et les mêmes `failed_checks`, `blocking_unexecuted`, vérifications non
exécutées et avertissements qu'en révision 0.2 ; le rapport JSON ne diffère
que par `verifier.schemas` (dix schémas, EX-8.11), `facts.perimeter`
(`null`) et, si la quatorzième partie est déclarée absente, par la ligne
correspondante d'`absent_parts`. Sur un dossier qui porte la partie, tout
ce qui précède est encore vrai, sauf : les AT- figurent dans `checks` et
dans la liste `checks` des contrôles 6 et 7, AV-AT- dans `warnings`, FP
dans l'énoncé et `facts.perimeter` est rempli ; le code de retour, le
verdict, `failed_checks` (hors D-2), `blocking_unexecuted`, les statuts des
huit contrôles et la borne sont ceux du même dossier sans la partie.

### 6.9 Vérifications du verdict (V-)

Ces vérifications portent sur le rapport, pas sur le dossier : CT-9 les
exécute en comparant le rapport du vérificateur à l'`attendu.json` de chaque
vecteur. Elles ne figurent pas dans `checks`.

| Id | Règle | Exigences |
|---|---|---|
| V-1 | Chaque vérification que la section 5 fait figurer au rapport (EX-5.6) figure une fois dans `checks`, dans l'ordre de la section 5.2, avec un statut et, si elle est `non_execute`, une raison de la liste fermée et `admitted` conforme à la table 6.2. | EX-5.6, EX-6.1, EX-6.2, EX-6.3 |
| V-2 | Le statut et la raison de chacun des huit contrôles suivent EX-6.4 et EX-6.5. | EX-6.4, EX-6.5, EX-6.6 |
| V-3 | Le verdict, `failed_checks` et `blocking_unexecuted` suivent EX-6.7 ; les AT- n'y figurent jamais (EX-5.11). | EX-6.7 |
| V-4 | Le code de retour et `exit_code` correspondent au verdict (section 8.3). | EX-8.4 |
| V-5 | L'énoncé, dans les deux langues, est égal octet pour octet à celui que construisent les fragments de la section 6.5, et la borne à celle de EX-6.12. | EX-6.8 à EX-6.12 |
| V-6 | Aucun contrôle n'est `reussi` sans que ses parties requises soient présentes, ses ancres fournies et ses vérifications exécutées et réussies (sauf `piece_hors_dossier`, les AT-, sans effet quel que soit leur statut (EX-5.11), et les vérifications sans effet sur le statut, EX-6.4) ; `facts` ne contient que des valeurs de contrôles réussis. | EX-6.6, EX-6.13 |
| V-7 | Sur chacun des dossiers de `spec/vecteurs/ct-1/dossiers` (quarante en version 0.1 de cette spécification, quatre-vingt-dix-sept depuis la révision 0.5 de CT-1), le code de retour et `failed_checks` sont ceux de leur `attendu.json`. | EX-6.14 |
| V-8 | Deux exécutions sur les mêmes entrées donnent le même rapport JSON, octet pour octet, aux chemins de `inputs` près ; une exécution sans réseau (`unshare -n`) donne le même rapport qu'une exécution avec réseau. | EX-3.2, EX-3.3, EX-8.7 |
| V-9 | (révision 0.2) Sur chacun des cinquante dossiers de `spec/vecteurs/ct-6/dossiers` antérieurs à la révision 0.2, le code de retour, `failed_checks`, les statuts des contrôles, les vérifications non exécutées, les avertissements, l'énoncé et la borne sont ceux de leur `attendu.json`, et `facts.checkpoint` est `null` ; sur les dossiers qui portent la partie (EX-A.16), les K- figurent après A-4, FK et `facts.checkpoint` suivent EX-6.16 et EX-6.17, et les K- non exécutées ne changent aucun statut de contrôle. | EX-5.7, EX-5.8, EX-6.16, EX-6.17, EX-6.18 |
| V-10 | (révision 0.3) Sur chaque dossier qui porte la partie `attestation-perimetre.json`, le code de retour, le verdict, `failed_checks`, `blocking_unexecuted`, les statuts des huit contrôles et la borne sont égaux à ceux du même dossier sans la partie (sauf un échec de D-2 sur la partie) ; les AT- figurent après K- et avant T- ; FP, `facts.perimeter` et AV-AT- suivent EX-6.19, EX-6.20 et 5.5 ; aucun texte du rapport n'applique « prouvé » ou « vérifié » au périmètre. | EX-5.10, EX-5.11, EX-6.19, EX-6.20, EX-6.21, EX-7.3 |

### 6.10 Pièces d'essai (complément du 2026-11-19)

Complément du 2026-11-19, décision du porteur (pièces d'essai). Jusque-là,
seul le réseau `regtest` était signalé (AV-O-3) : une autorité
d'horodatage, un registre, des clés d'enregistreur ou des approbateurs
d'essai passaient « réussi » sans réserve, et `--exiger` les tenait pour
satisfaits (ancien texte de 7.5). Ce complément fait signaler chaque pièce
d'essai que les données désignent avec certitude, et fait qu'un contrôle
exigé dont la seule preuve est une pièce d'essai donne le verdict
`incomplet`. Raison : ce qui ne repose que sur des pièces d'essai ne prouve
rien hors des tests, et une exigence n'est pas remplie par ce qui ne prouve
rien. Ne changent pas : les vérifications, leurs statuts et ceux des huit
contrôles, l'énoncé, les schémas, le format du rapport, les codes de retour
et leur sens ; sans `--exiger`, aucun verdict (ce dernier point est remplacé
par le complément du 2026-11-23, en fin de section : une pièce d'essai suffit
désormais à rendre le code 3).

**EX-6.23 (pièces d'essai et leur signe)** Une pièce est une pièce d'essai
quand une valeur exacte des données la désigne dans cette table, jamais
d'après un nom, un libellé ou un texte libre (`name`, `label`, `source`,
`prepared_by`, `key_id`, `commonName` d'un certificat, `chain_id` autre que
ceux de la table). La table est fermée ; chaque implémentation porte ses
valeurs telles quelles.

| Sorte | Signe dans les données | Valeurs |
|---|---|---|
| Réseau Bitcoin d'essai | `bitcoin.network` du fichier d'ancres | `regtest` (AV-O-3, 10.7, inchangé) |
| Autorité d'horodatage d'essai | SHA-256 du DER du certificat de l'autorité que T-7 retient (`certificate` de son entrée de `tsa_authorities`) | les seize certificats publiés sous `spec/vecteurs/ct-6/rfc3161/cles/` et l'AC d'exemple de 12.3, ci-dessous |
| Registre d'essai | `registry.chain_id` du fichier d'ancres, que R-4 compare au `chainId` de chaque certificat de commit | `noortrace-2124-dev`, identifiant BFT du réseau de développement (CT-4 section 4 ; `chain/README.md`, « Identifiants ») |
| Clé d'enregistreur d'essai | `public_key` de la clé dans `cles.json` | clés de `rec-test-01` et `rec-test-02` (CT-1 §13) et de `rec-test-03` (A.5), dont les graines sont publiées, ci-dessous |
| Clé de chaîne d'essai | `chain_key` que le fichier d'ancres donne pour la clé du manifeste (N-4) | clés de chaîne de `rec-test-01` à `rec-test-03` (annexe A, A.5), dont les graines sont publiées, ci-dessous |
| Approbateur d'essai | adresse de `approval.approvers` de l'événement prouvé | les vingt comptes du mnémonique Hardhat par défaut (`test test test test test test test test test test test junk`, chemin `m/44'/60'/0'/0/i`, i = 0 à 19), dont les clés privées sont publiques ; CT-1 §13 emploie les comptes 1 à 3 |

Certificats d'essai (SHA-256 du DER, dans l'ordre des noms de fichier) :
`ac-test.pem` 0x56ae2b379606d0aee499f5d790f35cc9a41ee6dbc63e511f5f2c5ac73399b568,
`intermediaire-8200.pem` 0xf9e8f8ac115234297bfd817696c83a4eab398ee1c028931d09b34be6b4335037,
`tsa-8192.pem` 0xf34bca8cb29c2632ec209abf39fb912c0eaadc7bbf237deaeb41e51310f98739,
`tsa-8200.pem` 0x77be4a251aa3cdd0ce67e07eb4b3be46b906d9f10a1687a22d8f4a2cc13ef078,
`tsa-cle-longueur-non-minimale.pem` 0x243795c7795d2372773329da9efba1de71ddf175d0f0d5ec9b744618e62e7327,
`tsa-cn-utf8-invalide.pem` 0xb3bed2e9b5a52e4a9423dc420194d2c1b0b090bb625fac40e14ed07d3200f597,
`tsa-critique-faux.pem` 0x8bcda2d914e55fe43e07f96102b2ebfee03cba768c55f18dace7f295a3c93332,
`tsa-ed25519-auto-signe.pem` 0xa39159bef83a32855479074287e8030987fc103259c63eac85437c860a7f7e6e,
`tsa-ed25519.pem` 0x3b2070b9e823b69157f06e7ab4c8d2f8d43e6e1e9033b4280a0ac6d57c3580bd,
`tsa-eku-non-critique.pem` 0xe91135578a497e9f25f34c961e1b860e844f9a15bdf657e08e255c820699d002,
`tsa-expiree.pem` 0xe1d773f9b29af5614c521969b98ffdcb3a484ec98e2f2ff843f001c637d89d3a,
`tsa-exposant.pem` 0x08666cf01c0ef9fc7bc5279264c186a414fe5774cb05280931c3ec9e53c66b14,
`tsa-extension-mal-formee.pem` 0x17b014380b0c82f5a903597ff629c3605625d621588098c62fc48c5f0fee5123,
`tsa-par-intermediaire-8200.pem` 0x3ac1e377b94a494fabfe27654bec6917ebe83ab5dc75a7642f74ff8966173a9b,
`tsa-sans-cn.pem` 0x69ada0c156e7ecd5b363da0a77b947e550368832e02c535cfe991b5b02041e84,
`tsa-test.pem` 0x0059fa87b4b02432ab3c2cbedbabaefe0e4b4839352921385c6fb1df1035c3a9 ;
AC d'exemple de 12.3 0x89873f3fcb40f2b42c29e5457dea05ef5e41281451afccbec2934a80eb7a5539.
Clés d'enregistreur : `rec-test-01`
0xe2116fdce7f27ff208971b6c821f9691a4a9a29bc407224eaf0c4b60c1174045,
`rec-test-02` 0xfd08757fa4798c3c8757bbf5a0db49580cbcb80075ddb30f13f881b0f47aacb3,
`rec-test-03` 0x7fcebb9e8efd62d13a17c830ad33739c1de7fe9f1458701cb739ae15e9e62cd6.
Clés de chaîne : 0xaa2a59656361352e96ef2eed355316ef8b29dab7,
0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49,
0xe2bdcef6264103ab6c88fa3c1b5a2ceacd995b22. Approbateurs (comptes 0 à 19) :
0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266, 0x70997970c51812dc3a010c7d01b50e0d17dc79c8,
0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc, 0x90f79bf6eb2c4f870365e785982e1f101e93b906,
0x15d34aaf54267db7d7c367839aaf71a00a2c6a65, 0x9965507d1a55bcc2695c58ba16fb37d819b0a4dc,
0x976ea74026e726554db657fa54763abd0c3a0aa9, 0x14dc79964da2c08b23698b3d3cc7ca32193d9955,
0x23618e81e3f5cdf7f54c3d65f7fbc0abf5b21e8f, 0xa0ee7a142d267c1f36714e4a8f75612f20a79720,
0xbcd4042de499d14e55001ccbb24a551f3b954096, 0x71be63f3384f5fb98995898a86b02fb2426c5788,
0xfabb0ac9d68b0b445fb7357272ff202c5651694a, 0x1cbd3b2770909d4e10f157cabc84c7264073c9ec,
0xdf3e18d64bc6a983f673ab319ccae4f1a57c7097, 0xcd3b766ccdd6ae721141f452c550ca635964ce71,
0x2546bcd3c84621e976d8185a91a922ae77ecec30, 0xbda5747bfd65f08deb54cb465eb87d40e51b197e,
0xdd2fd4581271e230360230f9337d5c0430bf44c0, 0x8626f6940e2eb28930efb4cef49b2d1f2c9c1199.

Sortes pour lesquelles les données ne portent aucun signe sûr, et qui ne
sont donc pas signalées : le fichier d'ancres lui-même (ni `label`, ni
`source`, ni `prepared_by` ne sont autre chose que du texte libre ; chacune
de ses ancres est jugée par la table) ; une autorité d'horodatage, un
registre ou un jeu de validateurs d'essai créés hors des vecteurs publiés
(serveur d'horodatage interne de CT-5 §7 dont la clé est créée à
l'installation, autre réseau de développement, validateurs que
`chain/scripts/dev-net.sh` crée sur place), dont aucune valeur n'est fixée
par un texte. Le jeu de validateurs du réseau de développement est couvert
par son identifiant de chaîne. Proposition pour une version suivante du
format d'ancres (`ancres-confiance-v1`, non écrite ici) : un membre
obligatoire `purpose`, `"essai"` ou `"production"`, à la racine du fichier
et sur chaque entrée de `tsa_authorities` et sur `registry`, que le
réviseur remplit et que le vérificateur rapporterait ; à `"essai"`, il
lèverait l'avertissement de la sorte.

**EX-6.24 (avertissements de pièce d'essai)** Sur le modèle d'AV-O-3, le
vérificateur lève, pour une pièce d'essai qu'emploie un contrôle ou une
vérification réussis, l'avertissement de cette table. Son détail nomme la
pièce et dit qu'elle est sans valeur de preuve hors des essais (complément
du 2026-11-23 : ce sont les mots de l'énoncé et de la page ; le détail
français disait « sans valeur probante hors des tests », l'anglais ne change
pas). Comme tout avertissement, il ne change aucun statut (EX-6.1) ; il ne
compte que pour `--exiger` (EX-6.25) et pour le verdict (EX-6.26).

| Avertissement | Condition | `check` | Détail (français ; anglais) |
|---|---|---|---|
| AV-O-3 | inchangé (10.7) : O-5 exécutée sur `regtest` | `O-5` ; `K-9` (EX-10.16) | inchangé |
| AV-T-5 | contrôle 4 `reussi` avec une autorité retenue d'essai ; K-7 `reussi` avec une autorité retenue d'essai pour le jeton du point (relayé comme les autres AV-T-, EX-9.22) | `T-7` ; `K-7` | « autorité {name} : certificat d'essai {SHA-256}, sans valeur de preuve hors des essais » ; « authority {name}: test certificate {SHA-256}, no evidential value outside tests » |
| AV-R-4 | contrôle 8 `reussi` avec le registre d'essai | `R-4` | « registre {chain_id} : réseau de développement, sans valeur de preuve hors des essais » ; « registry {chain_id}: development network, no evidential value outside tests » |
| AV-N-1 | contrôle 6 `reussi` : clé de l'événement d'essai (`E-8`), clé du manifeste d'essai si ce n'est pas la clé de l'événement (`P-5`) ; K-3 `reussi` : clé du point d'essai si ce n'est aucune des deux (`K-3`) ; N-4 `reussi` : clé de chaîne d'essai (`N-4`) | celui de la condition | « clé d'enregistreur {key_id} (événement \| manifeste \| point de contrôle) : clé d'essai publiée, sans valeur de preuve hors des essais » ; « recorder key {key_id} (event \| manifest \| checkpoint): published test key, no evidential value outside tests » ; pour N-4 : « clé de chaîne {chain_key} de {key_id} : clé d'essai publiée, sans valeur de preuve hors des essais » ; « chain key {chain_key} of {key_id}: published test key, no evidential value outside tests » |
| AV-N-2 | contrôle 7 `reussi` : un avertissement par adresse d'essai de `approval.approvers`, dans leur ordre | `E-9` | « approbateur {adresse} : compte d'essai publié, sans valeur de preuve hors des essais » ; « approver {address}: published test account, no evidential value outside tests » |

**EX-6.25 (contrôle sans valeur de preuve ; complète EX-6.7, règle 2)** Un
contrôle `reussi` est sans valeur de preuve quand ce qu'il établit repose
sur une pièce d'essai, c'est-à-dire quand le rapport porte : pour le
contrôle 4, AV-T-5 de `check` T-7 ; pour le 5, AV-O-3 de `check` O-5 ; pour
le 6, AV-N-1 de `check` E-8 ou P-5 ; pour le 7, au moins un AV-N-2, les
adresses de `facts.approval.approvers` qui ne sont pas dans la liste
d'EX-6.23 étant moins nombreuses que `facts.approval.required` ; pour le 8,
AV-R-4, ou AV-N-1 de `check` N-4. Les contrôles 1, 2 et 3 n'emploient
aucune pièce de la table. Les mêmes avertissements levés par K-3, K-7 ou K-9
ne rendent aucun contrôle sans valeur de preuve : ils portent sur le point
de contrôle du journal (fragment FK), non sur ce que le contrôle établit.
Un contrôle que `--exiger` nomme et qui est sans valeur de preuve n'est pas
satisfait : le verdict est `incomplet`, code 3, comme pour un contrôle exigé
qui n'a pas réussi, sauf si le dossier est invalide. Le statut du contrôle
reste `reussi` dans `controls` ; la ligne `Résultat` le nomme à part
(EX-8.6, point 11). Le rapport suffit à le recalculer. Complément du
2026-11-23 : la règle de seuil du contrôle 7 et l'exclusion des
avertissements levés par K-3, K-7 et K-9 ne valent plus que pour la marque
« sans valeur de preuve » d'un contrôle (ce que la page de vérification
affiche contrôle par contrôle, et ce que la ligne `Résultat` nomme sous
`--exiger`) ; pour le verdict, EX-6.26 compte toute pièce d'essai.

Compatibilité. Aucun format ne change : les identifiants nouveaux suivent
le motif du schéma du rapport (`AV-(T|O|R|N|K|AT)-n`), et un rapport,
un énoncé ou un dossier produits avant ce complément se lisent comme avant ;
un rapport ancien ne porte pas ces avertissements, ce qui ne dit pas que
ses pièces ne sont pas d'essai. Sans `--exiger`, ce complément ne changeait
aucun verdict ni code ; avec `--exiger`, un dossier vérifié avec des pièces
d'essai passait du code 0 au code 3 ; le complément du 2026-11-23,
ci-dessous, étend ce passage au verdict rendu sans `--exiger`. Ce complément
ne changeait pas l'énoncé : il nommait une autorité, un registre ou des clés
d'essai comme les autres (7.1), les avertissements et le code 3 les
signalant ; il proposait, hors de lui, de dire aussi dans l'énoncé, comme
AV-O-3 le fait pour le contrôle 5, chaque pièce d'essai. Cette proposition
est adoptée par le complément du 2026-11-23 (EX-6.8) : l'énoncé de tout
dossier d'essai change par la mention qui suit chaque pièce d'essai nommée,
et par elle seule (V-5) ; un énoncé produit avant se lit comme avant et ne
porte pas la mention, ce qui ne dit pas que ses pièces ne sont pas d'essai.

Complément du 2026-11-23, décision du porteur (dossiers d'essai). Le
complément du 2026-11-19 laissait le verdict `valide`, code 0, à un dossier
qui porte des pièces d'essai tant que rien n'était exigé : la page de
vérification affichait « Valide, avec des réserves » sur le dossier complet
des vecteurs. Le porteur le refuse : un dossier fait de pièces d'essai, et
même un dossier par ailleurs réel dont une seule pièce est une pièce d'essai,
n'affiche jamais « Valide ». Raison : une pièce d'essai est publiée avec sa
clé ou sa graine ; n'importe qui peut produire un dossier qui la porte ; un
tel dossier ne prouve rien hors des essais, et un verdict « Valide » sur lui
tromperait son lecteur.

**EX-6.26 (une pièce d'essai suffit)** Un rapport qui porte au moins un
avertissement de pièce d'essai d'EX-6.24 (AV-O-3, AV-T-5, AV-R-4, AV-N-1 ou
AV-N-2, quelle que soit sa `check`, K-3, K-7 et K-9 compris) n'a jamais le
verdict `valide`. Si aucune vérification n'a échoué ni n'est non exécutée
sans raison admise (ce qui donnait le code 0), le verdict est `incomplet`,
code 3, avec ou sans `--exiger` (EX-6.7, règle 2). Si le dossier est
invalide, rien ne change : code 1. Une seule pièce suffit, quel que soit le
reste du dossier et quel que soit le seuil : un approbateur d'essai de trop
dans `approval.approvers`, une clé d'essai sur le point de contrôle (K-3),
une autorité d'essai sur le jeton du point (K-7) rendent le code 3. La règle
de seuil d'EX-6.25 pour le contrôle 7 et l'exclusion des K- ne valent plus
que pour la marque « sans valeur de preuve » d'un contrôle, pas pour le
verdict. Le rapport JSON dit pourquoi le verdict est `incomplet` dans
`incomplete_reasons` (EX-8.12) : `exigence_non_remplie` (un contrôle exigé
non réussi, ou réussi sans valeur de preuve), `piece_essai` (au moins un
avertissement d'EX-6.24), ou les deux ; la ligne `Résultat` du rapport
lisible le dit en clair (EX-8.6, point 11) ; la page de vérification, qui ne
calcule aucun statut, le lit (section 18, point 20). Ne changent pas : la
table d'EX-6.23, les avertissements d'EX-6.24 et leur ordre, les
vérifications et leurs statuts, les statuts des huit contrôles dans
`controls`, les faits, les schémas des dossiers et du fichier d'ancres,
l'ordre des lignes du rapport lisible ; l'énoncé (7.1) ne change que par la
mention qui suit chaque pièce d'essai qu'il nomme (EX-6.8, décision du
porteur prise ensuite le même jour). Les codes restent
0, 1, 2 et 3, et seulement eux (EX-8.4). Le code 0 ne se rend plus sur aucun
dossier publié des vecteurs, chacun portant une clé de CT-1 §13 ou un compte
Hardhat : il est éprouvé sur un dossier construit au moment de l'essai avec
des clés tirées au hasard, jamais écrites dans le dépôt (A.7, EX-A.11). Une
clé dont la graine est publiée mais qu'aucune valeur d'EX-6.23 ne désigne
passerait pour réelle : la table est fermée, et une telle clé ne doit servir
dans aucun dossier. Compatibilité : un rapport produit avant ce complément
n'a pas le membre `incomplete_reasons` et se lit comme avant (EX-8.12) ; un
dossier ou un fichier d'ancres produits avant lui se vérifient sans
changement de format, et leur verdict suit cette règle. **Complément du 2026-12-27 (confiance non ancrée ; audit du 2026-12-01, constats V-1 et V-2)** Un rapport n'a jamais le verdict `valide` si le réviseur n'a pas fourni lui-même de quoi le fonder, c'est-à-dire dans l'un de ces deux cas : (a) un des huit contrôles est `non_execute` avec la raison `ancre_absente` ; (b) le contrôle 6 est `reussi` et la provenance de la clé de l'événement ou de celle du manifeste (EX-6.8, `facts.recorder_keys.event_key_source`, `manifest_key_source`) est `dossier`. Si rien n'a échoué, le verdict est alors `incomplet`, code 3, avec ou sans `--exiger`, et `incomplete_reasons` porte `confiance_non_ancree` (EX-8.12) ; la ligne `Résultat` le dit par le membre « confiance non ancrée par le réviseur : », suivi, dans cet ordre et séparés par « , », de « contrôle(s) non exécuté(s) faute d'ancre : » et des numéros en ordre croissant (cas a), puis de « clé d'enregistreur prise dans le dossier, non dans les ancres » (cas b) ; en anglais « trust not anchored by the reviewer: », « control(s) not run for want of an anchor: », « recorder key taken from the folder, not from the anchors ». Ce membre vient après celui des pièces d'essai. Si le dossier est invalide, rien ne change : code 1. Raison : sans ancre du réviseur, les signatures ne sont vérifiées qu'avec les clés que le dossier déclare lui-même ; un dossier fabriqué de toutes pièces avec des clés tirées au hasard recevait `valide`, code 0, et un dossier signé par une clé d'essai recevait `valide` face à des ancres qui ne connaissaient pas cette clé, alors qu'il recevait `incomplet` sans ancres. Les raisons `hors_perimetre_version`, `partie_absente` et `piece_hors_dossier` ne sont pas concernées : `--exiger` reste le moyen d'exiger un contrôle. Le code 0 reste éprouvé par EX-A.11, dont le dossier est vérifié avec ses propres ancres. Ne changent pas : les vérifications, leurs statuts, les avertissements, les faits, l'énoncé, les schémas des dossiers et du fichier d'ancres.

## 7. Ce que le vérificateur prouve et ne prouve pas

Cette section se lit seule. Elle dit ce qu'un réviseur peut affirmer après
une vérification, et ce qu'il ne peut pas affirmer. Chaque ligne est une
phrase qu'il peut répéter telle quelle pour dire ce que vaut l'énoncé, qui
reste la seule phrase du rapport à citer (7.1). Les identifiants entre
parenthèses (T-10, EX-9.13, H3, A-1…) renvoient au détail, et chaque phrase
se comprend sans eux. Les vérifications D-, E-, C-, M-, P-, A- et K- sont
celles de CT-1 §11.4 (K- : glose en tête de 7.9) ; la table 5.1 dit ce que chaque contrôle en tire.

« Prouver » a ici un sens précis : établir, par un calcul que n'importe qui
peut refaire hors ligne, à partir du dossier et du fichier d'ancres du
réviseur, sous les hypothèses de la section 7.8. Refaire le calcul ne dit pas
que ses règles sont les bonnes. Celles du contrôle 8 viennent du code privé
de noorcore et d'expériences sur le réseau de développement. Un réviseur qui
n'a pas accès à ce code les tient de NOORTRACE (7.8, qui en donne la liste).
Un fait externe que l'annexe B dit « non recoupable » repose sur la note,
R1 à R4, qui le rapporte. Une preuve vaut pour l'événement nommé dans
l'énoncé, avec les ancres nommées, et pour rien d'autre.

**EX-7.1** Aucune sortie du vérificateur (énoncé, borne, résumé de contrôle,
détail de vérification, texte d'aide) NE DOIT affirmer une propriété que
cette section range parmi ce qui n'est pas prouvé.

### 7.1 Ce qu'il faut lire dans un rapport

- Le verdict : `valide`, `invalide`, `incomplet`, ou aucun verdict (code 2).
  « Valide » ne veut pas dire que les huit contrôles ont réussi. Il veut dire
  que rien n'a échoué et que toute non-exécution, d'un contrôle ou d'une
  vérification, a une raison admise (6.4). Un dossier sans aucune preuve de
  date peut être « valide », code 0 (le dossier CT-1 de 8.5 l'était avant le
  complément du 2026-11-23 ; signé par une clé d'essai, il rend désormais le
  code 3). Avant
  de conclure, lisez la borne (ligne `Borne`, champ `bound` ; puce
  « La borne » ci-dessous) et la fin de l'énoncé (« ce dossier ne prouve
  rien sur … »). Ou relancez le vérificateur avec `--exiger` et les
  contrôles dont vous avez besoin : si l'un d'eux n'a pas réussi, ou ne
  repose que sur une pièce d'essai (6.10), le verdict est « incomplet »,
  code 3, sauf si le dossier est invalide (7.5). Complément du 2026-11-23 :
  dès qu'une pièce du dossier est une pièce d'essai, le verdict est
  « incomplet », code 3, exigence ou non (EX-6.26) ; le membre
  `incomplete_reasons` et la ligne `Résultat` disent pourquoi.
- Le statut de chacun des huit contrôles : réussi, échoué, ou non exécuté avec
  sa raison.
- (révision 0.2) Le point de contrôle du journal, s'il y en a un : la ligne
  `Pt de contrôle` du rapport lisible, `facts.checkpoint`, les vérifications
  K-1 à K-9 et le fragment FK de l'énoncé (« l'événement est couvert par le
  point de contrôle du journal … ; une réécriture postérieure à cet instant
  serait détectée »). La section 7.9 dit ce qu'il prouve de nouveau et ce
  qu'il ne prouve pas. Sans FK, des K-1 à K-6 réussies établissent seulement
  qu'un point signé par la clé de l'enregistreur couvre l'événement et que
  son arbre est un préfixe de celui du manifeste. Comme cette clé est celle
  qui pourrait réécrire, cela n'ajoute rien à ce que le dossier prouve sur la
  date ni sur la fenêtre de réécriture, qui restent celles des ancres du
  manifeste : les statuts des K- disent pourquoi FK manque.
- La borne (ligne `Borne`, champ `bound`) : elle nomme chaque contrôle non
  exécuté et sa raison (EX-6.12). La raison que donne la borne est un code
  de la liste fermée de 6.2, et son nom ne suffit pas à dire la cause.
  `ancre_absente` couvre aussi un fichier d'en-têtes Bitcoin fourni qui ne
  contient pas la hauteur de votre point de contrôle Bitcoin, ne contient celle
  d'aucun bloc attesté, ne couvre pas la fenêtre de difficulté ou n'atteint
  pas `min_confirmations` (EX-10.9, règles 3 et 5 ; O-4 ; O-6).
  `partie_absente` couvre aussi une `preuve.ots` présente qui n'a que des
  attestations en attente. Pour le contrôle 4, `ancre_absente` couvre aussi,
  sans aucune autorité d'horodatage dans votre fichier d'ancres, un jeton qui
  ne porte aucun certificat (T-4). Révision 0.4 : dès que votre fichier porte
  une autorité d'horodatage, ou que le jeton porte des certificats, un `sid`
  qui ne désigne aucun d'eux fait échouer T-4 et rend le dossier invalide
  (EX-9.10) ; si vous tenez le certificat de l'unité pour authentique,
  ajoutez-le à vos `intermediates` et relancez. `hors_perimetre_version`
  sur une partie absente ne repose que sur l'index, que personne ne signe
  (7.3). Le détail des vérifications du contrôle dit quelle est la cause :
  pour le contrôle 4, T-4, T-7, ou T-10 quand un certificat du chemin n'a
  ni liste de révocation retenue ni déclaration de non-révocation de date
  postérieure ou égale à `genTime` (EX-9.16) ; pour le contrôle 5,
  O-4 à O-7 (7.3).
- Les avertissements (`AV-…`) : ils ne changent aucun statut. Un statut
  « réussi » dit que la règle tient, pas ce qu'elle vaut (EX-6.1). AV-O-3
  signale que la chaîne d'en-têtes a été examinée sur `regtest` (O-5) : un
  contrôle 5 réussi sur ce réseau ne prouve rien. L'énoncé le répète par
  « (réseau d'essai, sans valeur de preuve hors des essais) », et le résumé
  du contrôle 5 par « (réseau d'essai) ». Complément du 2026-11-19 : une autorité
  d'horodatage, un registre, une clé d'enregistreur ou de chaîne, un
  approbateur d'essai que les données désignent par une valeur exacte
  (EX-6.23) lèvent AV-T-5, AV-R-4, AV-N-1 ou AV-N-2 (6.10) ; une pièce
  d'essai qu'aucune de ces valeurs ne désigne ne lève rien. Complément du
  2026-11-23 : l'énoncé fait suivre chacune de ces pièces, là où il la
  nomme, de « (pièce d'essai, sans valeur de preuve hors des essais) »
  (EX-6.8 ; puce « L'énoncé »). L'exemple de 8.5
  emploie de telles ancres : son verdict n'est pas probant. Que vos ancres
  ne soient pas des ancres de test relève de H3.
- L'énoncé : c'est la seule phrase du rapport à citer comme affirmation.
  Citez-la toujours avec les identifiants qui disent sur quoi elle porte, et
  qui ne sont pas des affirmations : la ligne `Index` (SHA-256 de
  `dossier.json`), la ligne `Ancres` (SHA-256 de votre fichier d'ancres), les
  lignes `En-têtes`, `Pièces` et `2e manifeste` quand ces entrées sont
  fournies (`inputs` ; la ligne `Pièces` ne donne que le répertoire et le
  nombre de pièces lues), et le nom de qui a préparé votre fichier d'ancres.
  Ce nom est son champ `prepared_by`, que le rapport ne reprend pas :
  lisez-le dans le fichier dont la ligne `Ancres` donne l'empreinte. Sans
  ces identifiants, son lecteur ne peut ni retrouver les ancres avec
  lesquelles elle vaut, ni voir si ce sont des ancres de test. L'énoncé ne
  porte ni l'empreinte de votre fichier d'ancres ni son auteur. Il nomme
  l'autorité d'horodatage et la source du jeu de validateurs par les
  libellés de votre fichier (`name`, `source`), que le vérificateur ne
  contrôle pas. Il ne vaut qu'avec vos ancres (H3). Une autorité
  d'horodatage, un registre, une clé ou un approbateur d'essai qu'EX-6.23
  désigne y est suivi de « (pièce d'essai, sans valeur de preuve hors des
  essais) » (complément du 2026-11-23, EX-6.8) ; un jeu de validateurs de
  test, qu'aucune valeur ne désigne, y paraît comme les autres ; les
  avertissements de 6.10 les signalent, le dossier rend le code 3 (EX-6.26),
  et un contrôle exigé qui ne repose que sur eux n'est pas satisfait (7.5). Les
  résumés de contrôle, les détails et les avertissements servent à le lire,
  non à être cités comme affirmations. Il dit ce qui est prouvé. Il
  rapporte aussi, chacune avec sa qualification, des heures qui ne le sont
  pas (« heure inscrite par le mineur », « borne sous hypothèse », « heure
  déclarée par le bloc »). Puis il dit ce qui n'est pas prouvé. Deux de ses
  expressions se lisent toujours avec 7.2 : « inclus dans la période du …
  au … close par le manifeste », et « le contrat `PeriodRegistry` 0x… »
  avec « `AttestationRegistry` 0x… ». Quand vous le citez à un lecteur non
  spécialiste, joignez-lui ces deux lectures. Aucune heure du registre n'est
  comparée aux dates de la période : une heure déclarée antérieure à la
  période n'est pas signalée. Les deux valeurs sont déclarées : l'heure du
  bloc par son proposant (R3 F8), les bornes de la période par
  l'enregistreur. Leur écart ne contredit aucune vérification, et leur
  accord ne prouverait aucune date. AV-T-4, lui, compare `ts` à `genTime`
  augmenté de la précision du jeton, instant que l'autorité d'horodatage
  signe et dont le contrôle 4, quand il réussit, tire sa date. Un écart
  entre l'heure du registre et la période peut venir de l'horloge du
  proposant comme de bornes fausses. Si cela vous importe, comparez
  vous-même `facts.registry.entries[].block_time` à `period`.

### 7.2 Verdict « valide », les huit contrôles réussis

Le vérificateur prouve :

- L'événement du dossier est exactement celui dont l'empreinte est dans la
  racine de sa période (contrôles 1 et 3).
- Il respecte le format de CT-1 (contrôle 1).
- Il est relié par leurs empreintes aux voisins que le dossier fournit : le
  précédent et le suivant, ou le seul des deux que le dossier contient
  (contrôle 2). Le dossier du premier événement du journal peut n'en
  fournir aucun. L'énoncé dit lequel de ces cas s'applique (6.5). « Le
  dossier ne fournit pas de suivant » ne dit pas qu'aucun événement n'a
  suivi : le vérificateur ne peut pas le savoir (C-1). Un voisin peut
  appartenir à la période adjacente quand l'événement est le premier ou le
  dernier de la sienne (P-3).
- La clé d'enregistreur nommée a signé l'événement, ses voisins et le
  manifeste de la période (contrôle 6).
- Les adresses nommées ont signé la décision liée à l'événement, et elles
  sont au moins aussi nombreuses que le seuil déclaré (contrôle 7). L'énoncé
  dit laquelle : une approbation (« porte l'approbation de la demande … »),
  un refus (« porte le refus de la demande … ») ; une demande expirée
  (« porte une demande d'approbation expirée sans signature ») ne porte
  aucune signature. Ce que les approbateurs ont signé est la demande
  (`request_hash`, `ticket` : CT-1 §6.3), non l'appel prouvé (complément du
  2026-11-16).
- Le manifeste de la période existait sous cette forme au plus tard à
  l'instant du jeton augmenté de sa précision (`genTime` + `accuracy`), selon
  l'autorité d'horodatage nommée. Le certificat de l'unité qui a signé le
  jeton mène à une autorité de votre fichier d'ancres ; chaque certificat de
  ce chemin, sauf celui de l'autorité elle-même, était valide à cet instant et
  n'était pas révoqué selon une liste de révocation dont la signature a été
  vérifiée (venue de votre fichier d'ancres ou du champ `crls` du jeton), ou
  selon une déclaration de votre fichier d'ancres (T-10 ; le détail de T-10
  dit laquelle) ; le certificat de l'autorité n'était révoqué par aucune
  liste de révocation de votre fichier d'ancres (contrôle 4). Le
  vérificateur n'impose aucune date maximale à la liste ou à la déclaration
  qui prouve la non-révocation d'un certificat du chemin. Il suffit que sa
  date (`thisUpdate` d'une liste, `not_revoked_at` d'une déclaration) soit
  postérieure ou égale à `genTime` (EX-9.16). Une AC peut retirer de ses
  listes l'entrée d'un certificat révoqué dès que cette entrée a figuré sur
  une liste régulière émise après la fin de validité du certificat
  (RFC 5280 §3.3, https://www.rfc-editor.org/rfc/rfc5280.txt, copie du
  digest R1). Une liste émise après cette fin de validité peut donc ne plus
  porter un certificat pourtant révoqué. « Non révoqué » veut alors
  seulement dire « absent de cette liste », ou, pour une déclaration,
  « déclaré non révoqué par votre fichier d'ancres à cet instant ». Aucun
  avertissement ne signale une liste ou une déclaration tardive. Le rapport
  donne la date de chaque preuve (`facts.timestamp.revocation[].issued_at`) :
  comparez-la à `gen_time` et à la fin de validité (`notAfter`) du
  certificat que désigne `certificate_sha256`. CT-5 capture ces listes peu
  après `genTime` (EX-13.12), mais le vérificateur ne contrôle pas cet
  écart. Quand le certificat que votre fichier d'ancres donne pour
  l'autorité est celui de l'unité elle-même, et non celui d'une AC au-dessus
  d'elle (unité
  « épinglée », section 2), ce certificat est aussi celui qui a signé le
  jeton, et il était dans ses dates à `genTime` (EX-9.13). Si le jeton ne
  porte pas de précision, il ne prouve aucune date limite chiffrée : l'énoncé
  donne `genTime` « à la précision près de la politique …, que le jeton
  n'indique pas » (EX-9.20). Cette précision se lit dans la politique de
  l'autorité, hors du vérificateur. Si le jeton en porte une, elle peut aller
  jusqu'à une journée plus 999 ms et 999 µs, soit 86 400,999999 s (T-9,
  EX-9.15 règle 2). La date de l'énoncé l'inclut déjà, et le rapport donne
  `accuracy`.
- Le même manifeste existait avant la création du bloc Bitcoin nommé. Ce bloc
  est relié à votre point de contrôle Bitcoin par la chaîne d'en-têtes fournie, dont
  la preuve de travail a été recalculée au-dessus du point de contrôle Bitcoin
  (contrôle 5). Sur un réseau d'essai (`regtest`, avertissement AV-O-3),
  cette ligne ne vaut rien. « Sous k blocs » (k confirmations) compte le
  bloc attesté lui-même : k − 1 blocs le suivent dans la chaîne fournie
  (k = t − h + 1, EX-10.10). Le travail n'est
  recalculé que pour les en-têtes situés au-dessus de votre point de
  contrôle Bitcoin. Ceux qui sont à sa hauteur ou en dessous sont tenus par le seul
  chaînage des hachages jusqu'à lui (EX-10.9). Si le bloc attesté est à la
  hauteur de votre point de contrôle Bitcoin ou en dessous, il vaut donc ce que vaut
  votre point de contrôle Bitcoin (H3), non un travail. Parmi les k blocs, seuls ceux
  qui sont au-dessus du point de contrôle Bitcoin portent alors un travail recalculé
  (`cumulative_work`, EX-10.14). C'est ainsi que se lit « dont le travail se
  rattache au point de contrôle ». Cas limite : un fichier d'en-têtes qui
  s'arrête à votre point de contrôle Bitcoin (t = c, ce que EX-10.9 admet) ne porte
  aucun travail recalculé. `cumulative_work` vaut alors 0, et la profondeur
  que vous exigez (`min_confirmations`) est atteinte par des blocs tenus par
  le seul chaînage. Ce que la ligne prouve tient encore, parce que le bloc
  attesté est votre point de contrôle Bitcoin ou l'un de ses ancêtres. Mais elle vaut
  alors entièrement ce que vaut votre point de contrôle Bitcoin (H3), et k ne mesure
  aucun travail. Aucun avertissement ne le signale : lisez `cumulative_work`
  (`facts.bitcoin`). L'énoncé n'affirme pas pour autant un travail qui n'a
  pas été recalculé (EX-7.1) : « dont le travail se rattache » se lit comme
  ci-dessus.
- Donc l'événement existait sous cette forme au plus tard à cet instant, et
  avant la création de ce bloc : son empreinte est dans la racine, et la
  racine est dans le manifeste (contrôles 1, 3, 4 et 5).
- Une version modifiée de l'événement, d'un autre événement de la période ou
  du manifeste ne passerait plus les contrôles 4 et 5 avec ce jeton et cette
  preuve, car toute modification change la racine ou le manifeste, donc
  `periodHash`. Une modification de cet événement ou du manifeste se verrait
  dans ce dossier. Celle d'un autre événement de la période se verrait dans
  le dossier de cet autre événement, dont la feuille ne remonterait plus à
  la racine horodatée. Dans celui-ci, elle ne se verrait que pour le voisin
  précédent, dont l'empreinte est le `prev_hash` de l'événement
  (contrôle 2). Un voisin suivant réécrit et signé de nouveau par qui tient
  la clé de l'enregistreur peut encore passer les huit contrôles.
- Un quorum des validateurs de votre fichier d'ancres a signé les blocs du
  registre où les contrats de votre fichier d'ancres ont enregistré la clôture
  de la période (`periodHash`) et son ancre (`anchorFingerprint`)
  (contrôle 8).
- Dans l'énoncé, « le contrat `PeriodRegistry` 0x… » et
  « `AttestationRegistry` 0x… » désignent les adresses que votre fichier
  d'ancres donne pour les rôles `period_registry` et `attestation_registry`
  (R-8). Que le code à ces adresses soit celui de ces contrats est
  l'hypothèse H7, non vérifiée. Sans elle, l'énoncé établit seulement que ces
  adresses ont émis les événements `PeriodSubmitted` et `Anchored`.
- Quand l'énoncé le dit (« clé de chaîne inscrite au bloc … »), la clé de
  chaîne qui a signé l'ancre est celle sous laquelle la clé du manifeste a été
  inscrite au registre (contrôle 8, R-10).
- Quand l'énoncé le dit (« que le réviseur tient pour la clé de chaîne
  de … »), cette clé de chaîne est celle que votre fichier d'ancres donne
  pour la clé du manifeste (contrôle 8, N-4).
- (révision 0.2) Quand l'énoncé porte le fragment FK : ce que dit la section
  7.9, et rien de plus.

Le vérificateur ne prouve pas :

- Que l'événement a eu lieu à l'heure `ts` qu'il porte. `ts` vient de
  l'horloge de l'enregistreur.
- Que l'événement n'existait pas avant une date donnée. Seule une date limite
  est prouvée : « au plus tard ».
- Que l'événement a eu lieu entre les deux instants « du … au … » de
  l'énoncé. Ce sont les bornes `period_start` et `period_end` que le
  manifeste déclare sous la signature de la clé d'enregistreur. « Inclus dans
  la période … close par le manifeste … » veut dire que l'événement est une
  feuille de l'arbre de ce manifeste, et que son `ts` déclaré tombe entre ces
  bornes (contrôle 3, P-2). Cela ne date pas l'événement : `ts` et les bornes
  sont des déclarations de l'enregistreur. Les seules limites de temps
  prouvées sont celles des contrôles 4 et 5, quand ils réussissent.
- Que l'agent a fait ce que l'événement décrit, ni que l'outil a produit les
  effets déclarés. `effects` est une déclaration de l'enregistreur (CT-1 §15).
- Qui a lancé l'agent, et pour le compte de qui. `delegation` est une
  déclaration de l'enregistreur.
- Quelle entreprise désigne l'organisation. `org_id` est un identifiant de
  32 octets ; le relier à une entreprise se fait hors du vérificateur.
- Que tous les actes de l'agent ont été journalisés. Un acte qui ne passe pas
  par l'enregistreur n'y figure pas (CT-2 §21).
- Que l'enregistreur était sain avant l'instant du jeton. Qui tenait sa clé a
  pu signer de faux événements dans la période. Jusqu'à l'instant du jeton
  (et, pour le contrôle 5, jusqu'à la création du bloc), il a aussi pu
  réécrire et signer de nouveau toute la période (3.4). Le vérificateur ne
  compare pas l'instant du jeton à la fin de la période : un jeton obtenu
  longtemps après elle allonge d'autant cette fenêtre, sans échec ni
  avertissement. Pour mesurer cet écart, comparez `upper_bound`
  (`facts.timestamp`), ou `gen_time` quand `upper_bound` est nul (jeton sans
  précision), à `period_end` (`period`). Qui tient cette clé dépend de sa
  classe de garde (CT-2 §11.2). L'opérateur, c'est-à-dire le client qui
  exploite l'agent et l'enregistreur et qui exporte le dossier, peut en
  disposer dans les classes C et D (3.4). Dans les classes A et B, il ne
  peut pas l'exporter, mais il garde l'usage du signataire que son
  enregistreur emploie (CT-2 EX-11.4, §11.5). Les contrôles 1, 2, 3 et 6 ne
  vous protègent donc pas de lui, quelle que soit la classe, avant l'instant
  du jeton (ou, pour le contrôle 5, avant la création du bloc). La classe de
  garde n'est ni dans le dossier, ni dans le rapport, ni dans l'énoncé, et le
  vérificateur ne la contrôle pas. Elle se constate hors de lui, par les
  mêmes voies que la clé : le procès-verbal d'inscription de la clé (CT-2
  EX-11.13) et la cérémonie des clés (CT-7) (12.5, ligne `recorders`). Ce
  n'est pas une hypothèse des phrases que le vérificateur prouve : elles
  restent vraies quel que soit le détenteur de la clé. La classe dit
  seulement qui, outre l'opérateur, peut se servir de la clé. Elle dit aussi
  si la clé peut être copiée, et donc servir encore après le retrait de son
  accès (CT-2 §18.5). C'est pourquoi elle ne figure pas en 7.8. Révision 0.2 :
  quand l'énoncé porte le fragment FK avec sa clause jeton, la fenêtre de
  réécriture indétectable se termine à la plus précoce des bornes datées
  vérifiées : `rewrite_window_end` (K-7) ou l'instant du jeton de clôture
  (contrôle 4, `facts.timestamp.upper_bound`). En fonctionnement normal,
  c'est celle du point. Après cet instant, la réécriture reste possible mais
  devient détectable (7.9). `facts.checkpoint.rewrite_window_ms` rapporte
  `rewrite_window_end − ts` pour cet événement, calculé à partir du `ts`
  déclaré (7.9) ; quand le jeton de clôture est le plus précoce, comparez
  vous-même `facts.timestamp.upper_bound` à `ts`.
- Que la clé d'enregistreur appartient à l'organisation, au-delà de ce que
  disent les mentions de l'énoncé. « Fournie par le fichier d'ancres » :
  c'est la clé que vous avez déclarée pour cette organisation, ce journal et
  ce `key_id` (H3). « Inscrite au registre » : un événement
  `RecorderRegistered` pour cette organisation, ce journal et cette clé a été
  émis à l'adresse `recorder_registry` de votre fichier d'ancres, dans un bloc
  signé par un quorum de votre jeu de validateurs (R-8, R-10). La mention
  désigne cet événement émis, pas une inscription dont le vérificateur aurait
  contrôlé l'autorisation. Que le contrat n'admette que les inscriptions
  autorisées par l'organisation dépend du code déployé à cette adresse, que
  le vérificateur ne contrôle pas (H7). Rien
  n'est prouvé ni sur la date de l'inscription ni sur une révocation de la clé
  après son inscription (11.8). Sans l'une de ces deux mentions, l'énoncé dit
  « déclarée par le dossier ». Votre fichier d'ancres ne confirme une clé que
  sous son `key_id` (N-3). Une clé que le dossier nomme sous un `key_id`
  absent de votre fichier n'est pas comparée, même si votre fichier donne
  d'autres clés pour ce journal. Ce n'est pas un échec. L'énoncé la dit alors
  « déclarée par le dossier », ou « inscrite au registre » si le contrôle 8
  la confirme. Il en va de même pour la clé de chaîne (N-4, `key_id` du
  manifeste). Le vérificateur ne lit jamais votre fichier comme la liste
  fermée des clés d'un journal. Son format ne permet pas de dire qu'une
  liste est complète (12.2). Une clé que votre fichier ne nomme pas n'y est
  ni confirmée ni contredite. Ce qui vous protège est la provenance, que
  l'énoncé écrit pour chaque clé employée (6.5). Si vous tenez votre liste
  pour complète, une clé employée que l'énoncé ne dit pas fournie par le
  fichier d'ancres est une clé dont votre fichier ne donne pas le `key_id`
  pour cette organisation et ce journal. `--exiger 6` n'exige pas la
  provenance « fournie par le fichier d'ancres » : lisez-la dans l'énoncé ou
  dans `facts.recorder_keys`.
- Que les approbateurs nommés avaient le droit d'approuver. Leur jeu est
  déclaré par le dossier ; il n'est pas comparé au jeu inscrit au registre.
- Que les personnes qui tiennent ces adresses ont lu ce qu'elles
  approuvaient.
- Que l'appel prouvé est celui que la demande approuvée portait (même outil,
  mêmes arguments), ni que l'approbation n'a servi qu'à un seul appel : les
  approbateurs signent `request_hash` et `ticket` (CT-1 §6.3) ; le lien entre
  la demande et l'appel relayé est tenu par le noyau de l'enregistreur
  (CT-2 EX-7.21, vérifications RL-1 à RL-4), que l'opérateur exploite. A-4
  ne vérifie que le `hash` et le statut de la demande, et seulement quand
  elle est l'un des voisins de l'événement prouvé ; il ne compare ni son
  outil ni ses arguments à ceux de l'appel (complément du 2026-11-16 ; la
  jonction de la demande au dossier d'un appel relayé, comparée par A-4, est
  à l'ordre du jour de la prochaine révision de CT-1, CT-1 section 15).
- Que l'autorité d'horodatage est qualifiée. Quand l'énoncé dit
  « horodatage qualifié … selon le réviseur », c'est votre fichier d'ancres
  qui le déclare ; le vérificateur ne lit aucune liste de confiance. La norme le dit aussi : la mention « qualifié » dans un jeton
  n'est qu'une prétention de l'autorité (ETSI EN 319 421 §8.1, note 2,
  R1 F3.16).
- Que l'heure du jeton est juste si l'autorité ment. Seul le bloc Bitcoin
  donne une limite indépendante d'elle.
- Que l'autorité de votre fichier d'ancres était elle-même valide et non
  révoquée à l'instant du jeton : seuls sa clé et son nom servent (EX-9.13),
  et sa révocation n'est vue que si une liste de révocation de votre fichier
  d'ancres la porte (EX-9.16). C'est à vous de le vérifier quand vous la
  choisissez (12.5). Si votre autorité est l'unité elle-même, épinglée, ses
  dates sont toutefois comparées à l'instant du jeton (EX-9.13).
- L'heure précise du bloc Bitcoin. L'heure de son en-tête est choisie par le
  mineur ; le protocole n'en prouve pas la précision (R2-F37 à R2-F39). La
  « borne sous hypothèse » de l'énoncé n'est pas prouvée non plus. Elle
  suppose qu'au moins six des onze blocs qui suivent portent l'heure honnête
  de leur création, à la dérive d'horloge près. Cette hypothèse est déduite
  par cette spécification (EX-10.13).
- Que le bloc Bitcoin est dans la chaîne la plus longue d'aujourd'hui. Il est
  relié à votre point de contrôle Bitcoin par la chaîne d'en-têtes fournie, sans
  comparaison avec le réseau.
- Une date tirée du registre. L'horodatage d'un bloc du registre est choisi
  par son proposant (R3 F8).
- Que les blocs du registre sont authentiques si au moins un quorum de ses
  validateurs s'est entendu pour en signer de faux.
- Que le code exécuté aux adresses des contrats est celui publié dans ce
  dépôt (non vérifié, R3 NV7).
- Qu'aucun autre manifeste n'a été produit pour la même heure. Ni, par le
  contrôle 8, qu'aucune autre clôture de la même période n'a été inscrite :
  que le contrat la refuse relève de H7, et qu'un faux bloc ne la fasse pas
  passer, de H6 (3.4).
- Que la période suit sans trou la période précédente, sauf si le manifeste
  précédent a été fourni (`--second-manifeste`) et que P-5 a vérifié la
  continuité : `prev_period_hash`, couvert par la signature du manifeste
  prouvé, désigne alors ce manifeste. Un manifeste suivant fourni à part ne
  prouve rien : n'importe qui peut en écrire un dont `prev_period_hash` vaut
  `periodHash`, et sa signature n'est pas vérifiée.
- Le contenu des autres événements de la période : la racine les couvre, mais
  ils ne sont ni montrés ni vérifiés. Les voisins et les décisions
  d'approbation que le dossier fournit font exception. Leur forme, leur
  empreinte et leurs signatures sont vérifiées (contrôles 1, 2, 6 et 7).
  Leur place dans la racine horodatée n'est pas prouvée. Seul le voisin
  précédent est engagé par l'événement, dont le `prev_hash` est son
  empreinte (C-2).
- Le contenu des pièces (arguments, résultats, documents), sauf celui des
  pièces fournies à part, dont l'empreinte a été vérifiée (E-6).
- Que la conclusion a une valeur probante quand vos ancres sont des ancres
  de test : seules les pièces d'essai qu'EX-6.23 désigne sont signalées
  (6.10, 7.1).

### 7.3 Verdict « valide », avec des contrôles non exécutés

- Le vérificateur prouve exactement ce que disent les fragments de l'énoncé,
  et rien de plus.
- Un contrôle non exécuté ne prouve rien, ni pour ni contre le dossier.
- Une vérification non exécutée à l'intérieur d'un contrôle réussi (A-4,
  événement de demande hors du dossier ; T-11, aucun statut qualifié
  déclaré ; R-3, `validateurs.json` absent ; R-10, aucune inscription jointe ;
  N-3, votre fichier d'ancres donne des clés pour l'organisation et le
  journal du dossier, mais aucune sous le `key_id` d'une clé qui signe un
  événement du dossier ou le manifeste) ne retire rien à ce que le contrôle
  prouve. L'énoncé ne dit simplement pas ce qu'elle aurait établi.
- Contrôles 4 et 5 non exécutés : rien n'est prouvé sur la date. L'événement a
  pu être écrit ou réécrit à tout moment avant la vérification, par quiconque
  tenait la clé de l'enregistreur.
- Contrôle 4 seul non exécuté : la seule limite de temps vient de Bitcoin.
  Aucun horodatage par une autorité n'est prouvé, ni donc aucun effet
  juridique attaché à un horodatage qualifié.
- Contrôle 5 seul non exécuté : la seule limite de temps vient de l'autorité
  d'horodatage. Si elle ment, rien ne le révèle. Quand le contrôle 5 réussit,
  il ne le révèle pas davantage : il ajoute une seconde limite, indépendante
  d'elle, sans rien dire de l'heure du jeton.
- Contrôle 7 non exécuté parce que `approbations.json` est absent :
  l'événement ne déclare aucune approbation (`approval` nul), et rien n'est
  prouvé sur une approbation. Avec `--exiger 7` ou `--exiger tous`, un tel
  événement rend toujours `incomplet` (code 3) ; pour un événement sans
  approbation, exigez `1,2,3,4,5,6,8`. Un événement qui déclare une
  approbation sans `approbations.json` fait échouer A-1 (CT-1 §11.4 :
  `approbations.json` présent si et seulement si `approval` n'est pas nul) et
  rend le dossier invalide : l'exportateur ne peut pas retirer cette partie
  pour taire une décision.
- Contrôle 8 non exécuté : rien n'est prouvé sur l'inscription au registre.
- Raison `hors_perimetre_version` pour une partie absente : l'index, que
  l'exportateur écrit et que personne ne signe, déclare la partie absente
  « hors périmètre CT-1 ». Le verdict est borné comme pour `partie_absente`
  (CT-1 §11.3) ; rien ne prouve que le dossier ne pouvait pas être complété.
- Raison `hors_perimetre_version` pour une pièce présente : elle emploie une
  construction que cette version du vérificateur ne vérifie pas, par exemple
  une opération OpenTimestamps hors du profil de la section 10. Révision 0.4 :
  pour un jeton, elle n'est admise que si la clé de l'unité est d'un type que
  la version 0 ne vérifie pas et que son certificat se rattache à une
  autorité de votre fichier d'ancres (EX-9.24) ; la signature du jeton n'a
  pas été vérifiée et aucune date n'est établie, comme sans jeton.
- Raison `ancre_absente` : il manque une donnée que vous pouvez fournir
  vous-même. Ce peut être une ancre de votre fichier (autorité, point de
  contrôle Bitcoin, `registry`), une autorité d'horodatage quand le jeton ne
  porte aucun certificat (T-4 ; révision 0.4 : avec une autorité fournie, un
  certificat de l'unité introuvable fait échouer T-4, EX-9.10), une CRL ou une
  déclaration de non-révocation (T-10), ou un fichier d'en-têtes Bitcoin qui
  contient votre point de contrôle Bitcoin (EX-10.9, règle 3), couvre la fenêtre de
  difficulté (règle 5) et atteint `min_confirmations` (O-6), que vous pouvez
  produire depuis votre nœud. Avec elle, la même pièce pourrait réussir ou
  échouer.
- Contrôle 5 non exécuté, raison `partie_absente`, alors que `preuve.ots` est
  présente : ou bien la preuve n'est pas encore reliée à un bloc Bitcoin, elle
  ne porte que des attestations en attente, et une mise à niveau par
  l'exportateur (CT-5) le permettrait ; ou bien aucun fichier d'en-têtes
  Bitcoin n'a été fourni (`--entetes-bitcoin`). Le détail de O-5 et de O-7 dit
  lequel.
- Une absence peut venir d'un choix de l'exportateur, qui écrit l'index et
  assemble les pièces. Il peut déclarer absente une partie réservée requise
  par un contrôle (4.2, table 5.1), avec la raison « hors périmètre CT-1 »
  ou une autre. Il peut aussi retirer du jeton ses certificats, que la
  signature du jeton ne couvre pas (EX-9.12). Une pièce qui aurait fait
  échouer le dossier n'est alors plus examinée, ou seulement en partie : par
  exemple un jeton d'une autorité que votre fichier d'ancres ne contient pas
  (T-7). Le verdict passe ainsi d'« invalide » à « valide » borné. Rien de
  faux n'est affirmé : l'énoncé dit ce qui n'est pas prouvé. Pour qu'une
  absence ne passe pas pour un succès, exigez les contrôles dont vous avez
  besoin (`--exiger`, code 3). Ce remède ne vaut pas pour ce qui n'entre pas
  dans le statut d'un contrôle. Si la partie `validateurs.json` est déclarée
  absente, ou si `registre.json` ne contient aucune entrée `inscription`,
  R-3 ou R-10 ne s'exécute pas, sans effet sur le contrôle 8 (EX-11.20). Une
  telle pièce, qui aurait échoué, n'est plus examinée. Le contrôle 8 reste
  réussi : il n'entre pas dans la borne, et `--exiger 8` est satisfait. Le
  verdict passe alors d'« invalide » à « valide », sans que la borne le
  montre. Rien de ce que dit l'énoncé n'en devient faux. Sans inscription,
  il ne dit plus « inscrite au registre » ni « clé de chaîne inscrite au
  bloc … ». Repérez ces absences à la ligne « Parties absentes »
  (`absent_parts`), à l'avertissement AV-R-1 et à la provenance des clés
  (énoncé, `facts.recorder_keys`).

- (révision 0.2) Vérifications K-7, K-8 ou K-9 non exécutées dans un dossier
  qui porte la partie `points-de-controle.json` : K-1 à K-6, réussies,
  établissent seulement qu'un point signé par la clé de l'enregistreur couvre
  l'événement et que son arbre est un préfixe de celui du manifeste. Comme
  cette clé est celle qui pourrait réécrire, cela n'ajoute rien à ce que le
  dossier prouve sur la date ni sur la fenêtre de réécriture, qui reste celle
  des ancres horaires (7.2), c'est-à-dire des ancres du manifeste de période
  obtenues à la clôture : jeton RFC 3161 (contrôle 4), preuve OpenTimestamps
  (contrôle 5), registre (contrôle 8). Elle court au plus jusqu'à l'instant du
  jeton de clôture quand le contrôle 4 réussit, sinon jusqu'à la création du
  bloc Bitcoin quand le contrôle 5 réussit (instant non prouvé). Le registre
  (contrôle 8) ne date rien et ne fournit aucun instant de fin de la fenêtre.
  `partie_absente` :
  l'exportateur n'a pas fourni cette ancre du point (CT-5 §10), ou la preuve
  n'est pas encore reliée à Bitcoin ; `ancre_absente` : votre fichier d'ancres
  ne contient pas ce qu'il faut pour la vérifier (par exemple l'autorité du
  serveur d'horodatage interne, que CT-5 §10 publie pour vous, EX-13.19 ;
  avant de l'ajouter, lisez en 7.9 ce que vaut un jeton de ce serveur).
  L'énoncé ne porte alors pas de fragment FK, ou un fragment sans la clause
  correspondante. Un point sans aucune ancre vérifiée n'est qu'une attribution
  à la clé de l'enregistreur (CT-1 §10.9) : le rapport le dit par des K-7 à
  K-9 non exécutées et un `facts.checkpoint` dont `timestamp`, `bitcoin` et
  `registry` sont nuls. Ces non-exécutions n'entrent pas dans la borne
  (EX-5.8) : lisez les statuts des K-.

### 7.4 Verdict « invalide » (code 1)

- Au moins une vérification a échoué, ou n'a pas pu s'exécuter parce qu'une
  pièce dont elle dépend est inexploitable.
- Le vérificateur n'affirme alors rien sur l'événement. Les contrôles marqués
  réussis dans le même rapport aident à situer l'écart ; ce ne sont pas des
  affirmations.
- Il ne prouve pas que l'événement est faux. Il prouve que ce dossier ne
  l'établit pas : une erreur d'export et une falsification donnent le même
  verdict.
- La vérification en échec dit où le dossier contredit le calcul. Exemple :
  E-7 en échec, le hachage annoncé n'est pas celui de l'événement ; T-2 en
  échec, le jeton porte sur une autre donnée que ce manifeste.
- Les entrées à part (fichier d'en-têtes Bitcoin, second manifeste, pièces
  fournies à part) sont déclaratives comme le dossier, même quand c'est vous
  qui les fournissez (3.2, 4.1) : le vérificateur les contrôle par calcul.
  Une entrée lisible, conforme à son schéma quand elle en a un, qui contredit
  le calcul fait échouer sa vérification (O-5, P-5, E-6, EX-4.12) et rend le
  verdict « invalide ». Le verdict porte donc sur le dossier et sur les
  entrées à part fournies. La vérification en échec dit quelle entrée est en
  cause, et une nouvelle exécution du vérificateur sans cette entrée dit si
  le dossier seul est en défaut. De même, une contradiction avec votre
  fichier d'ancres (N-3, N-4, O-5, R-2, R-4, R-8, T-7, T-10) peut venir d'une
  erreur dans vos ancres. Ainsi, pour un jeton d'une autorité que votre
  fichier ne contient pas, le verdict dépend de vos ancres. Si votre fichier
  contient d'autres autorités, T-7 échoue et le dossier est « invalide »
  (révision 0.4 : si le certificat de l'unité est introuvable, c'est T-4 qui
  échoue, EX-9.10). Si
  vous n'avez pas de fichier d'ancres, ou s'il ne contient aucune autorité,
  le contrôle 4 est non exécuté (`ancre_absente`) et le verdict peut être
  « valide » borné (EX-4.9). Dans les deux cas, le dossier n'établit aucun
  horodatage par une autorité que vous acceptez. « Invalide » est le nom
  d'un verdict sur ce dossier, avec ces entrées et ces ancres : il ne dit
  pas que l'événement ou le jeton sont faux.

### 7.5 Verdict « incomplet » (code 3)

- Aucune vérification n'a échoué.
- Un contrôle que vous avez exigé avec `--exiger` n'a pas réussi, ou il a
  réussi mais ce qu'il établit repose sur une pièce d'essai : il est sans
  valeur de preuve (EX-6.25) ; ou (complément du 2026-11-23) le dossier
  repose sur au moins une pièce d'essai (EX-6.24, EX-6.26), exigence ou non.
- L'énoncé reste exact ; il prouve moins que ce que vous exigiez, ou ce
  dossier ne vaut pas comme preuve hors des essais.
- Complément du 2026-11-19, décision du porteur (pièces d'essai) : jusque-là,
  `--exiger 5` était satisfait par un contrôle 5 réussi sur `regtest`, et le
  code était 0. Il ne l'est plus : `--exiger 5` sur `regtest` rend le code
  3, comme `--exiger 4` avec une autorité d'horodatage d'essai, `--exiger 6`
  avec une clé d'enregistreur d'essai, `--exiger 7` quand les approbateurs
  d'essai sont nécessaires au seuil, et `--exiger 8` avec le registre de
  développement (6.10). Une pièce d'essai qu'aucune valeur d'EX-6.23 ne
  désigne n'est pas reconnue : ne déclarez d'ancres d'essai que pour des
  essais.
- Complément du 2026-11-23, décision du porteur (dossiers d'essai) : le code
  3 ne demande plus `--exiger`. Tout dossier des vecteurs publiés (`ct-1`,
  `ct-6`), signé par une clé de CT-1 §13 ou approuvé par un compte Hardhat,
  rend le code 3 ; `incomplete_reasons` dit `piece_essai`,
  `exigence_non_remplie`, ou les deux (EX-8.12), et la ligne `Résultat`
  nomme les avertissements de pièce d'essai (EX-8.6, point 11). Un dossier
  réel dont une seule pièce est d'essai rend aussi le code 3 : il ne vaut pas
  comme preuve hors des essais.

### 7.6 Code 2, entrée inutilisable

- Le vérificateur n'a pas vérifié le dossier. Il n'affirme rien, ni pour ni
  contre.
- La cause est nommée : usage, dossier illisible, schémas illisibles, fichier
  d'ancres inutilisable, entrée illisible, taille dépassée, erreur interne.
- Un fichier d'ancres défectueux donne le code 2, jamais un verdict : les
  ancres qu'il contient sont crues, non vérifiées (3.1), et son défaut ne
  dit rien du dossier. Ses certificats intermédiaires et ses listes de
  révocation ne sont pas crus pour autant : ils sont vérifiés comme ceux du
  jeton (T-7, T-10). Seule une liste complète qui porte le certificat de
  l'autorité à laquelle mène le chemin du jeton est prise telle quelle, sans
  vérification de sa signature, parce qu'elle ne peut que retirer la
  confiance (EX-9.16, 12.1). Une entrée à part illisible ou non conforme à
  son schéma donne aussi le code 2 (EX-4.12). Conforme, elle est
  déclarative et vérifiée comme le dossier : si elle contredit le calcul, le
  verdict est « invalide » (7.4).

### 7.7 Contrôle par contrôle

| Contrôle | Quand il réussit, il prouve | Il ne prouve pas | Qui ne peut plus tricher sur ce point |
|---|---|---|---|
| 1 | L'événement a la forme de CT-1 et l'empreinte qu'il annonce. | Que son contenu est vrai. | Quiconque modifie l'événement : la modification change son empreinte. |
| 2 | L'événement suit le voisin précédent et précède le suivant (ceux qui sont fournis), par leurs empreintes recalculées ; un voisin de la période adjacente, possible quand l'événement est le premier ou le dernier de la sienne, porte un `ts` déclaré hors d'elle (P-3 ; ce `ts` vient de l'horloge de l'enregistreur et n'est pas prouvé). | Que la chaîne est intacte au-delà des voisins fournis ; la racine du contrôle 3 couvre le reste de la période ; que les deux voisins appartiennent à la même période. | Quiconque insère, retire ou permute un événement entre ces voisins. |
| 3 | L'événement est la feuille d'indice `seq − first_seq` de l'arbre dont la racine est dans le manifeste ; le manifeste est signé par la clé déclarée. | Que le manifeste a été produit à l'heure qu'il annonce (`generated_at`) ; que l'événement a eu lieu entre `period_start` et `period_end`, bornes déclarées par le manifeste. | Quiconque présente l'événement dans une autre période ou à une autre place. |
| 4 | Le manifeste existait au plus tard à l'instant du jeton augmenté de sa précision, selon une autorité de votre fichier d'ancres. | Que l'autorité est qualifiée (c'est votre déclaration) ; que son heure est juste si elle ment ; que le certificat de l'autorité elle-même était dans ses dates (sauf unité épinglée, dont les dates sont contrôlées comme celles du certificat qui a signé le jeton) et non révoqué, sauf révocation portée par une CRL de votre fichier d'ancres ; une date chiffrée, si le jeton ne porte pas de précision ; la non-révocation d'un certificat du chemin au-delà de ce que dit la liste ou la déclaration retenue, dont la date n'a pas de limite haute (7.2). | L'opérateur, un enregistreur compromis après l'instant du jeton, le fournisseur NOORTRACE : une période réécrite ne passe plus avec ce jeton, et un nouveau jeton porterait un instant plus tardif. |
| 5 | Le manifeste existait avant la création d'un bloc Bitcoin relié à votre point de contrôle Bitcoin par la chaîne d'en-têtes fournie, sous k confirmations (bloc attesté compris : k − 1 blocs au-dessus de lui). Le travail n'est recalculé qu'au-dessus du point de contrôle Bitcoin, et peut ne l'être pour aucun bloc (7.2). | L'heure précise du bloc ; quoi que ce soit sur un réseau d'essai. | Les mêmes, et une autorité d'horodatage menteuse : la limite Bitcoin ne dépend pas d'elle. Pas un adversaire capable de miner autant de blocs que la chaîne fournie au-dessus du point de contrôle Bitcoin, à la difficulté du réseau. |
| 6 | La clé nommée a signé l'événement, ses voisins et le manifeste. Le `ts` de chaque événement et le `generated_at` du manifeste, tels que déclarés, tombent dans la période de validité que `cles.json` annonce pour la clé qui les signe (E-11, P-5), ce qui ne date pas la signature. | Que la clé appartient à l'organisation, sauf confirmation par le fichier d'ancres ou le registre, dans les limites dites en 7.2 ; que la validité annoncée est vraie ; l'instant de la signature : la période de validité est comparée aux instants déclarés, non au moment où la clé a signé. | Quiconque ne détient pas la clé privée de l'enregistreur et n'a pas l'usage de son signataire. L'opérateur peut en disposer (classes de garde C et D), ou s'en servir par le signataire de son enregistreur (classes A et B) (3.4). Le rapport ne dit pas la classe (7.2). |
| 7 | Les adresses nommées ont signé la décision que l'énoncé nomme (approbation ou refus), en nombre au moins égal au seuil déclaré ; une demande expirée ne porte aucune signature. | Qu'elles étaient habilitées ; que le jeu et le seuil déclarés sont ceux de l'organisation. | Quiconque ne détient pas les clés de ces adresses. |
| 8 | Un quorum du jeu de validateurs de votre fichier d'ancres a signé les blocs où les contrats de votre fichier d'ancres ont émis la clôture et l'ancre de ce `periodHash`. | Une date ; un fait d'état du registre (appartenance au `CuratorSet`, non-révocation d'une clé) ; que le code des contrats est celui de ce dépôt : `PeriodRegistry` et `AttestationRegistry` désignent dans l'énoncé les adresses que votre fichier d'ancres donne pour les rôles `period_registry` et `attestation_registry` (H7). | Quiconque contrôle moins d'un quorum des validateurs de ce jeu, y compris le fournisseur NOORTRACE s'il est dans ce cas. |

Révision 0.2, vérifications K- : quand elles réussissent dans un contrôle
réussi, elles prouvent ce que dit 7.9 ; qui ne peut plus tricher est le même
que pour le contrôle auquel la vérification K- est rattachée (EX-5.7). Pour
K-7, l'opérateur et l'enregistreur compromis ne peuvent plus tricher dès
l'instant du jeton du point, et non plus seulement dès celui du jeton de la
clôture, sous H4 pour l'autorité de ce jeton. Si cette autorité est un serveur
interne dont l'exploitant tient la clé ou l'horloge (CT-5 §7), H4 revient à
croire l'exploitant, et K-7 ne protège pas contre lui (CT-5 EX-7.3).

### 7.8 Hypothèses

Ces phrases supposent ce qui suit (détail en section 3.5) et, pour le
contrôle 8, que ses règles de calcul, tirées du code de noorcore, sont celles
du registre (paragraphe après la liste) :

- que le vérificateur exécuté est conforme à cette spécification : binaire
  reconstruit et comparé octet pour octet (section 14, à partir de la
  phase 2), ou implémentation de référence relue (3.1). Relire celle-ci
  suppose aussi de croire l'environnement Node qui l'exécute, que cette
  spécification n'épingle pas. Le rapport en donne la version (ligne
  `Vérificateur`, champ `verifier.runtime`). Cela suppose encore de croire
  la bibliothèque `ethers` que l'implémentation de référence importe, avec
  ses dépendances. `package-lock.json` en fixe la version, que le rapport ne
  donne pas ;
- qu'on ne sait ni trouver de collision de SHA-256 ou de Keccak-256, ni
  forger une signature sans la clé privée (H1, H2) ;
- que votre fichier d'ancres dit vrai (H3), pour les ancres qu'il donne. Ses
  intermédiaires et ses listes de révocation sont vérifiés, non crus, sauf
  une liste complète qui porte le certificat de l'autorité à laquelle mène
  le chemin du jeton (EX-9.16, 12.1) ;
- que l'autorité d'horodatage n'a pas menti sur l'heure (H4), pour la limite
  « au plus tard » tirée du jeton (contrôle 4), que le contrôle 5 ait réussi
  ou non. Le bloc Bitcoin donne une autre limite, qui ne dépend pas d'elle,
  mais il ne confirme ni ne corrige l'heure du jeton ;
- que personne n'a pu miner les blocs fournis au-dessus de votre point de
  contrôle Bitcoin (H5), pour ce qui repose sur le contrôle 5 ;
- qu'au plus f = ⌊(N − 1)/3⌋ des N validateurs de votre jeu sont fautifs,
  c'est-à-dire strictement moins d'un tiers : 1 sur 4, 0 sur 3, 1 sur 6
  (H6), pour ce qui repose sur le contrôle 8 ;
- que le code des contrats aux adresses de votre fichier d'ancres est celui de
  ce dépôt (H7). Sans H7, le contrôle 8 établit encore que ces adresses ont
  émis les événements `PeriodSubmitted`, `Anchored` et, s'il y en a,
  `RecorderRegistered`, dans des blocs signés par un quorum de votre jeu
  (H6).
  H7 est ce qui leur donne le sens d'une clôture, d'une ancre ou d'une
  inscription de clé admise par le contrat (`recorder_registry`, provenance
  « inscrite au registre »).

Les règles qui donnent son sens au contrôle 8 viennent du code de noorcore,
dépôt privé, et d'expériences sur le réseau de développement (section 0,
annexe B.3) : préimage de `BFTBlockHash`, condensé signé par chaque
validateur, hachage du jeu, formule du quorum, champs qu'un validateur
contrôle avant de signer. Elles ne sont pas recoupables publiquement. Un
réviseur qui n'a pas accès à ce code les tient de NOORTRACE. La
confrontation de l'annexe A.8 compare la racine des reçus et le décodage des
journaux à go-ethereum, outil public. Elle compare en revanche le hachage de
bloc et les enveloppes à des fonctions de noorcore. Plus généralement, un
fait que l'annexe B dit « non recoupable » repose sur la note, R1 à R4, qui
le rapporte.

La « borne sous hypothèse » du contrôle 5 repose sur sa propre hypothèse
(EX-10.13), hors de cette liste, parce qu'elle n'est pas prouvée (7.1) et
qu'aucune phrase de 7.2 n'en dépend.

Les phrases de 7.9 (révision 0.2) ne supposent rien de plus : H3 et H4 pour
l'autorité du jeton du point, H5 pour son bloc Bitcoin, H6 et H7 pour son
ancre au registre.

### 7.9 Point de contrôle du journal : ce que le verdict prouve de nouveau (révision 0.2)

Cette section se lit seule, comme la section 7. Elle ne vaut que pour un
dossier dont l'énoncé porte le fragment FK (EX-6.16) ; un dossier sans la
partie `points-de-controle.json`, ou dont l'énoncé ne porte pas FK parce que
les conditions d'EX-6.16 ne sont pas réunies (des K- non exécutées pour une
raison admise, ou une K-8 réussie sur une référence déclarative, sans R-11 ;
c'est ce qu'EX-6.16 appelle des K- qui « n'ont pas abouti »), prouve
exactement ce que disent 7.2 et 7.3. Une K- en échec, ou non exécutée pour
`prerequis_en_echec`, rend le dossier invalide (EX-5.8, EX-6.7) : c'est alors
7.4 qui s'applique, et le vérificateur n'affirme rien.

Les vérifications K- (CT-1 §11.4, rattachées aux contrôles par 5.4) : K-1 :
forme de la partie et cohérence du point avec le manifeste ; K-2 :
`checkpointHash` recalculé égal au `checkpoint_hash` déclaré ; K-3 :
signature du point sous la clé `key_id` de `cles.json`, `checkpoint_ts` dans
la validité de cette clé ; K-4 : l'événement est parmi les `tree_size`
premiers, et son `ts` n'est pas postérieur à `checkpoint_ts` ; K-5 : preuve de
cohérence vers la racine du manifeste ; K-6 : `last_hash` égal au hachage de
l'événement `last_seq` quand celui-ci est dans le dossier, sinon non exécutée
pour `piece_hors_dossier` ; K-7, K-8, K-9 : jeton, ancre au registre et
preuve OpenTimestamps du point.

Conditions de FK (EX-6.16) : contrôles 1, 3 et 6 réussis ; K-1 à K-5
réussies ; K-6 réussie ou non exécutée pour `piece_hors_dossier` ; et au moins
une ancre du point vérifiée : K-7, K-9, ou K-8 avec une inclusion prouvée par
R-11. Les valeurs que cite cette section se lisent dans le rapport aux chemins
complets `facts.checkpoint.rewrite_window_end`,
`facts.checkpoint.rewrite_window_ms` (EX-6.17),
`facts.checkpoint.timestamp.upper_bound` et
`facts.checkpoint.timestamp.gen_time` (forme d'EX-9.19, EX-9.22) ; pour la
clôture, `facts.timestamp.upper_bound` et `facts.timestamp.gen_time`. Dans
cette section, « l'instant du jeton du point » veut toujours dire
`rewrite_window_end`, c'est-à-dire `genTime` augmenté de la précision du
jeton, l'instant que FK cite après « horodaté au plus tard le » (sans
précision dans le jeton, FK cite `gen_time` et `rewrite_window_end` est nul).
La preuve dit que le point existait au plus tard à cet instant. Une réécriture
antérieure n'est pas exclue, y compris entre `genTime` et `genTime` augmenté
de la précision.

**EX-7.2** Aucune sortie du vérificateur NE DOIT dire qu'un événement est
« couvert par un point de contrôle » horodaté, ni nommer une fenêtre de
réécriture bornée au point datée, sans que K-7 ait réussi, ni dire que ce
point est attesté dans Bitcoin sans que K-9 ait réussi, ni qu'il est ancré au
registre sans que K-8 ait réussi avec une inclusion prouvée par R-11, chaque
fois dans les conditions d'EX-6.16.

Le vérificateur prouve, en plus de 7.2 :

- Le point de contrôle du journal de la partie engage, par sa racine, les
  `tree_size` premiers événements de la période, dont l'événement prouvé
  (indice de feuille `leaf_index < tree_size`, K-4), et son arbre est un
  préfixe de l'arbre du manifeste (preuve de cohérence RFC 9162 §2.1.4
  exécutée, K-5 ; CT-1 §10.7). L'événement est donc engagé par le point sans
  second chemin d'inclusion : sa feuille remonte à la racine du manifeste
  (contrôle 3), et les `tree_size` premières feuilles du manifeste sont celles
  du point.
- Le point est signé par la clé d'enregistreur nommée (K-3), sous la clé de
  `cles.json`, confirmée ou non par votre fichier d'ancres ou par le registre
  comme les autres clés (provenance dans FK). Cette signature n'est qu'une
  attribution : elle ne protège de rien contre qui détient la clé (CT-1 §10.9).
- Clause jeton (K-7) : le point, donc l'événement sous cette forme et la tête
  de chaîne `last_hash`, existait au plus tard à l'instant du jeton du point
  (`rewrite_window_end`, `genTime` augmenté de sa précision), selon l'autorité nommée,
  avec les mêmes garanties et les mêmes limites que le contrôle 4 (7.2, 7.7 :
  chemin de certificats à `genTime`, révocation, qualification déclarée par
  vous seulement). **C'est la fenêtre de réécriture bornée au point** : pour
  cet événement, `W = rewrite_window_end − ts`, rapportée en millisecondes
  (`facts.checkpoint.rewrite_window_ms`). Seul `rewrite_window_end` est
  prouvé : `rewrite_window_ms` est calculé à partir du `ts` que déclare
  l'enregistreur, qui est l'adversaire visé ; c'est une valeur rapportée, pas
  une preuve. C'est aussi un majorant de `W` calculé avec le même `ts`
  déclaré (les deux valeurs dépendent de ce `ts` ; seul `rewrite_window_end`
  est prouvé) : le point
  embarqué n'est pas forcément le premier qui couvre l'événement (ci-dessous),
  une ancre plus précoce a pu exister, et le `W` réel est alors plus court. Ce
  majorant ne se calcule qu'avec la clause jeton. Avec la configuration par défaut de CT-5 (un point toutes les
  60 s, une contresignature à chaque échéance de 300 s), la conception vise
  `W ≤ 300 s + d_jeton` (CT-1 §10.9), `d_jeton` étant le délai entre
  l'échéance de contresignature et `rewrite_window_end` (CT-5 EX-3.5). À chaque
  échéance, toutes les 300 s, CT-5 contresigne le premier point produit à
  partir de cette échéance. Ce point engage tous les événements antérieurs à
  l'échéance, de sorte qu'un événement attend au plus 300 s ; le décalage du
  point après l'échéance (au plus 1 s en cadence nominale, `d_point`) est
  compté dans `d_jeton` (CT-5 EX-4.3, EX-3.5). Le
  vérificateur ne vérifie pas cette cadence, il rapporte la valeur de ce
  dossier. Un jeton du point sans précision : la clause jeton donne `gen_time`
  et la précision de la politique, que le jeton n'indique pas ;
  `rewrite_window_end` et `rewrite_window_ms` sont alors nuls. Un grand écart
  entre `rewrite_window_end` et `checkpoint_ts` (plus de 3600 s, seuil fixe
  de la référence, `SEUIL_AV_K4_S`, signalé par AV-K-4 sans changer le
  verdict) signale une contresignature tardive (par exemple après une panne de
  l'autorité), ou un point ou un événement produit après coup (9.9). Une réécriture de l'événement, de l'un quelconque des
  `tree_size` premiers événements de la période ou du point, postérieure à
  cet instant, changerait la racine,
  `last_hash` ou `prev_checkpoint_hash`, donc `checkpoint_hash`, que ce jeton
  ne porte plus : elle ne passerait plus K-2, K-5 et K-7 avec cette partie.
  C'est le sens de « une réécriture postérieure à cet instant serait
  détectée » : détectable par quiconque détient ce dossier, non détectée par
  quelqu'un qui veillerait ; « quiconque détient ce dossier » désigne qui a
  conservé ce dossier, avec sa partie, et le confronte à la version
  présentée. Une version réécrite présentée seule peut être valide : sans la
  partie, avec la seule borne de la clôture ; avec un nouveau point
  contresigné plus tard, avec un `rewrite_window_end` postérieur. EX-6.16 définit « serait détectée » en ce sens :
  avec ce dossier, une version réécrite ne passe plus K-2, K-5 et K-7 (ou K-9,
  ou K-8 et R-11), et personne ne veille. Quand vous citez l'énoncé, joignez-lui
  cette lecture, comme 7.1 le demande pour « inclus dans la période » et pour
  les contrats.
- Clause Bitcoin (K-9) : le point existait avant la création du bloc nommé,
  sous `k` confirmations, indépendamment de toute autorité, avec les limites
  du contrôle 5 (7.2 : réseau d'essai sans valeur, travail recalculé au-dessus
  de votre point de contrôle Bitcoin seulement, heure du bloc non prouvée).
- Clause registre (K-8, R-11) : l'empreinte du point
  (`keccak256(org_id ‖ journal_id ‖ checkpoint_hash)`) a été émise par
  `Anchored` à l'adresse que votre fichier d'ancres donne pour
  `AttestationRegistry`, avec le `docType` d'un point de contrôle, dans un
  bloc signé par un quorum de votre jeu (contrôle 8, H6, H7), inclusion
  prouvée (l'ancre du point est dans un bloc vérifié par le contrôle 8) ; il en
  résulte, sous H6 et H7, un ordre de cette empreinte par rapport aux autres
  empreintes ancrées, et son unicité sur la chaîne. L'ordre est la place de
  cette empreinte (bloc, puis `log_index`) parmi les autres ancres : il sert à
  dire, quand deux versions sont présentées ensemble, laquelle a été ancrée la
  première. L'unicité porte sur l'empreinte `keccak256(org_id ‖ journal_id ‖
  checkpoint_hash)`, qui ne s'ancre qu'une fois (CT-4 §8.3) ; elle ne dit pas
  que ce point est le seul de la période. Aucune date : l'heure du
  bloc est celle de son proposant (7.2, 11.8). Aucune position dans la série
  des points du journal : une autre série de points a pu être ancrée par qui
  tient aussi la clé de chaîne (clé secp256k1 qui émet les ancres du journal,
  CT-2 EX-11.19) ; seul
  le contrôle de complétude au registre sur la série publiée le révèle (CT-5
  EX-10.7, hors du vérificateur).
- Fin de la fenêtre selon les clauses présentes : avec la clause jeton, la
  fenêtre de réécriture **indétectable** se termine, pour ce dossier, à
  `rewrite_window_end` : rien n'empêche une réécriture après cet instant, mais
  elle ne passe plus K-2, K-5 et K-7 avec cette partie. FK se termine alors
  par « ; une réécriture postérieure à cet instant serait détectée ». Quand
  les clauses jeton et Bitcoin sont toutes deux présentes, la borne datée est
  `rewrite_window_end`, tirée du jeton, et FK garde cette fin ; la clause
  Bitcoin ajoute une limite indépendante de toute autorité, mais l'instant de
  création du bloc n'est pas prouvé.
  FK peut aussi porter la clause Bitcoin seule ou la clause registre seule :
  avec la clause Bitcoin seule, la fenêtre de réécriture indétectable se
  termine à la création du bloc nommé, instant qui n'est pas prouvé, et FK se
  termine par « ; une réécriture postérieure à la création de ce bloc serait
  détectée » ; avec la clause registre seule, elle se termine à l'inclusion
  de l'ancre, aucune date n'est prouvée, et FK se termine par « ; une
  réécriture postérieure à l'inclusion de cette ancre serait détectée »
  (EX-6.16). Dans ces deux cas,
  `rewrite_window_end` et `rewrite_window_ms` sont nuls, et la seule borne
  datée reste celle du manifeste (contrôles 4 et 5).

Le vérificateur ne prouve pas :

- Que ce point est le **premier** qui couvre l'événement. L'exportateur choisit
  le point qu'il embarque par rang d'ancre (jeton, puis preuve `.ots`
  complète, puis registre, CT-1 §11.2, CT-5 EX-10.2, EX-13.18) : un point plus
  précoce, ancré au registre seulement, a pu exister, et le point choisi est
  alors un point plus tardif qui porte un jeton. Ce choix ne rend pas la borne
  fausse : la borne énoncée est celle de ce point ; c'est le point le plus
  précoce, ancré au registre seulement, qui l'aurait supprimée (pas de clause
  jeton). Comparez `tree_size` à `leaf_index + 1` et `checkpoint_ts` à `ts`
  (`facts.checkpoint`) : un grand écart dit qu'un point plus précoce a
  probablement existé, pas qu'il a été caché.
- Qu'il n'existe pas de version réécrite. La réécriture n'est détectable
  qu'avec un dossier qui porte la partie, ou avec la série et les ancres
  publiées (CT-5 §10.2, EX-10.7) : un dossier réexporté sans la partie
  `points-de-controle.json` est vérifié comme avant la révision 0.2, avec un
  verdict valide et la seule borne de la clôture. Le vérificateur n'offre pas,
  en version 0.2, d'option qui exige la borne au point ; `--exiger 4`
  n'exige que le jeton du manifeste. Le dossier v0 compte douze parties ; la
  révision 0.3 de CT-1 ajoute une treizième partie facultative,
  `points-de-controle.json`, toujours en treizième position : un index peut
  donc compter douze ou treize entrées. Rappel de 5.4 (EX-5.7) : avec un index de
  treize parties dont la treizième est déclarée absente, `points_de_controle`
  figure dans `absent_parts` (ligne « Parties absentes ») ; avec un index de
  douze parties, rien ne figure. Aucun des deux cas ne permet de distinguer
  une partie retirée d'un point jamais produit : seules la série publiée ou
  une comparaison avec un dossier antérieur le peuvent.
- Que les points ont été produits à la cadence prévue, qu'ils se chaînent,
  que `tree_size` et `checkpoint_ts` croissent, ni que l'ancrage n'a pas été
  interrompu : le dossier ne porte qu'un point, et la série se contrôle hors
  du vérificateur (CT-1 §10.9 ; CT-5 §10, EX-13.19). Qui détient la clé peut
  cesser de produire ou d'ancrer des points : la fenêtre redevient celle des
  ancres horaires, et un dossier isolé ne le montre pas.
- L'heure du point : `checkpoint_ts` est l'horloge de l'enregistreur,
  déclarative comme `ts` et `generated_at` (CT-1 §10.5). Seul le jeton du point
  date le point ; `rewrite_window_end` vient du jeton, jamais de
  `checkpoint_ts`. K-4 compare `ts ≤ checkpoint_ts`, deux valeurs déclarées,
  et AV-K-2 signale un `checkpoint_ts` postérieur au jeton.
- Quoi que ce soit avant l'instant du jeton du point : jusqu'à cet instant,
  qui détenait la clé a pu réécrire et signer de nouveau les événements que le
  point engage, et le point lui-même (3.4). La fenêtre de réécriture
  indétectable se termine à `rewrite_window_end`, sans que la réécriture
  devienne impossible : avant l'instant, tout est possible et indétectable ;
  après, tout reste possible et devient détectable.
- Que l'autorité qui a contresigné le point est qualifiée, ni qu'un serveur
  d'horodatage interne (CT-5 §7) dit l'heure juste : un jeton d'un serveur
  interne prouve qu'une clé contrôlée par l'exploitant a signé ce condensé et
  cette heure déclarée (CT-5 R1-F55) ; c'est votre fichier d'ancres qui
  l'accepte, sous le nom que vous lui donnez, et l'énoncé ne dit « qualifié »
  que si vous l'avez déclaré (T-11, CT-5 R1-F43). Si vous n'acceptez pas ce
  serveur, ne le mettez pas dans vos ancres : K-7 est alors non exécutée
  (`ancre_absente`) et l'énoncé ne porte pas la clause jeton. Si vous
  l'ajoutez, la clause jeton nomme cette autorité sous votre libellé, sans
  « qualifié ». Contre l'exploitant, qui tient la clé et l'horloge de ce
  serveur, ce jeton ne borne rien (CT-5 EX-7.3) ; il ne vaut que contre un
  enregistreur compromis qui n'a pas la clé du serveur. N'ajoutez donc ce
  serveur que si votre modèle de menace exclut l'exploitant, et donnez-lui un
  libellé qui le dit, par exemple « interne, non qualifié ».
- Que l'ancre du point au registre a été incluse, quand `inclusion` vaut
  `declarative` (K-8 sans R-11) : la référence de la partie (`block_number`,
  `transaction_hash`…) est alors une déclaration de l'exportateur, signalée par
  AV-K-1, et FK ne porte pas la clause registre. Le `chain_id` de la référence
  n'est jamais vérifié (section 17).
- Une borne « pas avant » : comme en 7.2, seule une date limite « au plus
  tard » est prouvée (CT-5 R2, conséquence 22).
- Que la copie du point en stockage à verrou d'objet (CT-2 §12.6, CT-5) a eu
  lieu, ni quand : le dossier n'en porte rien, et une telle copie serait de
  toute façon déclarative pour un réviseur (CT-5 R2-F36).

### 7.10 Attestation de périmètre : ce que le verdict ne prouve pas (révision 0.3)

Cette section se lit seule. Elle ne vaut que pour un dossier dont l'énoncé
porte le fragment FP (EX-6.19). Un dossier sans la partie
`attestation-perimetre.json` ne dit rien du périmètre de capture : ni qu'il
est complet, ni qu'il ne l'est pas.

Ce que vous pouvez affirmer, quand FP dit « déclaré, non prouvé » :

- Les adresses nommées, membres du jeu d'approbateurs que le dossier
  déclare, en nombre au moins égal à son seuil, ont signé ce texte
  d'attestation, qui n'a pas changé depuis (AT-2 à AT-4 ; H1, H2).
- L'attestation nomme l'organisation et le journal de l'événement, et sa
  validité couvre l'instant que l'événement déclare (AT-5).
- Avec la clause d'inscription : un événement signé par la clé de
  l'événement prouvé, dont la provenance est celle que l'énoncé nomme, de
  rang et d'instant déclaré au plus ceux de l'événement prouvé, annonce un
  ensemble de politique qui porte le condensé de cette attestation (AT-6) ;
  avec « sous une version de politique de même nom que celle de cet
  événement », l'événement prouvé porte le même nom de version de politique
  que cette annonce (AT-7).

Ce que vous ne pouvez pas affirmer :

- Que le périmètre déclaré est exact, qu'aucun agent n'a contourné la
  capture, que les règles de sortie dont l'empreinte est donnée sont
  celles qui s'appliquaient, que l'inventaire est complet. Une signature
  établit qui a signé et que le texte n'a pas changé (R7-F53), pas que le
  texte est vrai ; une déclaration de l'exploitant n'est pas un essai mené
  par un évaluateur indépendant (R7-F51, R7-F52).
- Que le jeu déclaré est le `CuratorSet` de l'organisation à la date des
  signatures, ni que les personnes nommées tiennent les clés : déclaratif,
  comme pour le contrôle 7 (section 17).
- La date de l'attestation : `issued_at` est déclaré ; l'inscription n'est
  datée que par les ancres de son propre dossier. Sans inscription reliée,
  FP le dit : « ni sa date ni son rang ne sont établis ».
- Que l'inscription appartient à la chaîne de l'événement prouvé : AT-6 ne
  la relie par aucun hachage, seuls `seq` et `ts` sont comparés ; son
  appartenance se prouve par son propre dossier.
- Que l'attestation était en vigueur pour l'événement : AT-7 compare des
  noms de version, et un même nom peut être réannoncé avec un autre contenu
  tant que CT-2 ne l'interdit pas (proposition PA-9 de CT-7).
- Une conformité réglementaire : CT-7 (section 8) établit des
  correspondances techniques, pas un avis juridique.

**EX-7.3** (révision 0.3) Aucune sortie du vérificateur NE DOIT appliquer
« prouvé », « vérifié », « conforme » ou leurs équivalents anglais au
périmètre de capture ; le seul verbe de l'énoncé pour le périmètre est
« déclaré ». Une attestation non retenue NE DOIT changer ni le verdict ni le
code de retour (EX-5.11).

## 8. Interface

### 8.1 Commande

```text
noortrace-verifier <répertoire> [--ancres <fichier>] [--entetes-bitcoin <fichier>]
                   [--pieces <répertoire>] [--second-manifeste <fichier>]
                   [--exiger <contrôles>] [--langue fr|en] [--json] [--detail]
noortrace-verifier --version
noortrace-verifier --aide

node scripts/verify/dossier.mjs <répertoire> [mêmes options] [--schemas <répertoire>]
npm run verify:dossier -- <répertoire> [mêmes options]
```

**EX-8.1** Le binaire s'appelle `noortrace-verifier`. L'implémentation de
référence est `scripts/verify/dossier.mjs`. Les deux acceptent les mêmes
options et rendent les mêmes codes de retour. Seule l'implémentation de
référence accepte `--schemas` ; le binaire embarque les schémas de sa version
et n'en lit aucun sur le disque.

Révision 0.6 : la page de vérification (section 18) n'a pas d'autre interface
que celle-ci ; elle exécute le binaire compilé en WebAssembly avec les
arguments d'EX-18.8 et affiche ses sorties (EX-18.10).

### 8.2 Options

| Option | Valeur | Effet | Défaut |
|---|---|---|---|
| `<répertoire>` | chemin | le dossier ; exactement un | obligatoire |
| `--ancres` | fichier | fichier d'ancres du réviseur (section 4.4) | aucun |
| `--entetes-bitcoin` | fichier | chaîne d'en-têtes Bitcoin (EX-4.5) | aucune |
| `--pieces` | répertoire | pièces nommées par leur `sha256` (EX-4.6) | aucune |
| `--second-manifeste` | fichier | manifeste précédent ou suivant du même journal (EX-4.7) | aucun |
| `--exiger` | numéros de contrôles de 1 à 8 séparés par `,`, ou `tous` | un contrôle exigé qui n'a pas réussi, ou (complément du 2026-11-19) qui est sans valeur de preuve (EX-6.25), rend le verdict `incomplet` (code 3) ; `tous` inclut le contrôle 7, non exécuté pour un événement sans approbation | aucun |
| `--langue` | `fr` ou `en` | langue de la sortie lisible et des textes du rapport JSON | `fr` |
| `--json` | — | rapport JSON sur la sortie standard, au lieu du rapport lisible | rapport lisible |
| `--detail` | — | rapport lisible : toutes les vérifications, pas seulement celles qui n'ont pas réussi | non |
| `--schemas` | répertoire | implémentation de référence seulement : répertoire des schémas | `spec/schemas` |
| `--version` | — | imprime le nom, la version, l'environnement d'exécution et le SHA-256 de chaque schéma embarqué, puis sort | — |
| `--aide`, `--help` | — | imprime l'aide, puis sort | — |

**EX-8.2** Une option inconnue, une option répétée, une option sans sa
valeur, une valeur hors de son domaine, zéro ou plusieurs répertoires rendent
le code 2, type d'erreur `usage`. `--option=valeur` et `--option valeur` sont
équivalents. `--version` et `--aide` (ou `--help`) sont exclusives : elles ne
se combinent qu'avec `--langue` (et, pour l'implémentation de référence,
`--schemas`) ; avec un répertoire, avec toute autre option ou l'une avec
l'autre, elles rendent le code 2, type `usage` (avec `--json`, ce rapport
d'erreur est en JSON, EX-8.5). Seules, elles impriment leur texte sur la
sortie standard et sortent avec le code 0.
Révision 0.4 : le domaine de `--exiger` est exactement `tous` (en minuscules),
ou une liste de numéros distincts, chacun écrit d'un seul chiffre de `1` à
`8`, séparés par une seule virgule, sans espace, signe, zéro de tête ni
virgule en tête, en fin ou doublée. Toute autre valeur (`4,4`, `04`, `+4`,
` 4`, `4, 5`, `4,,5`, `TOUS`, `0`, `9`) est hors du domaine : code 2, type
`usage`. L'ordre d'écriture est indifférent : les contrôles exigés sont
rapportés dans l'ordre croissant (`inputs.required_controls`, ligne
`Résultat`), et `tous` vaut `1,2,3,4,5,6,7,8`. Les deux implémentations
appliquent cette règle.

**EX-8.3** `--langue` change les textes, jamais les identifiants, les statuts,
les raisons, le verdict ni le code de retour. Le rapport JSON porte l'énoncé
dans les deux langues, quelle que soit `--langue` ; ses autres textes
(`summary`, `detail`, `bound`, `error.message`) sont dans la langue choisie.
Aucune variable d'environnement (`LANG`, `LC_ALL`, fuseau horaire) ne change
la sortie.

### 8.3 Codes de retour

| Code | Verdict | Sens | Affirmation sur le dossier |
|---|---|---|---|
| 0 | `valide` | Aucune vérification en échec ; toute non-exécution a une raison admise ; tout contrôle exigé par `--exiger` a réussi ; aucune pièce d'essai (EX-6.24). | Oui : l'énoncé. |
| 1 | `invalide` | Au moins une vérification en échec, ou non exécutée sans raison admise. | Oui : ce dossier ne prouve pas l'événement. |
| 2 | aucun | Entrée inutilisable : usage incorrect, dossier, schémas, fichier d'ancres ou entrée à part illisibles, limite de taille dépassée, erreur interne du vérificateur. | Aucune. |
| 3 | `incomplet` | Comme 0, mais un contrôle exigé par `--exiger` n'a pas réussi, ou le dossier repose sur au moins une pièce d'essai (EX-6.24) : l'énoncé reste exact, mais ce dossier ne vaut pas comme preuve hors des essais. | Oui : l'énoncé, qui prouve moins que l'exigence, ou ne vaut pas hors des essais. |

**EX-8.4** Le vérificateur rend les codes de cette table, et seulement eux.
Complément du 2026-11-19 : « ou repose sur une pièce d'essai » renvoyait à
EX-6.25 ; complément du 2026-11-23 : « aucune pièce d'essai » et « le dossier
repose sur au moins une pièce d'essai » renvoient à EX-6.26 ; les codes et
leur verdict ne changent pas. Les codes 0, 1 et 2 gardent le sens qu'ils ont
dans la version CT-1 de
`scripts/verify/dossier.mjs`, à ceci près qu'un dossier de CT-1 signé par
une clé d'essai rend 3 et non plus 0. Le code 3 n'apparaissait, jusqu'au
complément du 2026-11-23, qu'avec `--exiger` ; il apparaît aussi, désormais,
sur tout dossier qui porte une pièce d'essai (EX-6.26). Un
réviseur qui a besoin d'une date prouvée obtient un code non nul sans
confondre « incomplet » et « faux », ce que `ots verify` confond (code 1 dans
les deux cas, R4 F6.05). Une erreur interne rend le code 2, type
`erreur_interne`, et non un verdict : dans les deux cas rien n'est affirmé, et
le type d'erreur les distingue. Révision 0.9 : le vérificateur ne laisse pas
l'exécutif l'arrêter (épuisement de mémoire) sur une entrée dans les limites
d'EX-4.13 : une borne d'EX-15.1 dépassée pendant l'analyse rend un statut,
jamais un arrêt sans rapport.

**EX-8.5** Le vérificateur écrit le rapport, lisible ou JSON, sur la sortie
standard, et rien d'autre ; il écrit les messages d'erreur et les
avertissements sur la sortie d'erreur. Avec `--json`, la sortie standard est
toujours un document JSON conforme au schéma `rapport-verification-v0`, y
compris pour le code 2. Révision 0.9 : toute chaîne issue d'une entrée (index,
parties, certificats et CRL du jeton, pièces, fichier d'ancres, fichier
d'en-têtes, chemins, message d'une erreur du système) recopiée dans le rapport
lisible ou sur la sortie d'erreur est neutralisée : les caractères U+0000 à
U+001F, U+007F à U+009F, U+2028, U+2029, U+202A à U+202E, U+2066 à U+2069,
U+FEFF et tout substitut isolé y sont remplacés par leur échappement
`\uXXXX` (hexadécimal minuscule), et toute suite d'octets qui n'est pas de
l'UTF-8 valide par `\xXX` ; le rapport lisible ne porte de saut de ligne
qu'à la fin des lignes d'EX-8.6. Le rapport JSON les porte échappées par
construction (RFC 8259 §7), sans autre neutralisation.

### 8.4 Langue

Les deux langues ont les mêmes lignes, dans le même ordre. Libellés des
statuts : `[réussi]`, `[ÉCHEC]`, `[non exécuté]` en français ; `[passed]`,
`[FAILED]`, `[not run]` en anglais. Libellés des huit contrôles :

| N° | Français | Anglais |
|---|---|---|
| 1 | hachage canonique de l'événement | canonical hash of the event |
| 2 | chaînage avec les voisins | chaining with the neighbours |
| 3 | inclusion dans la racine du manifeste | inclusion in the manifest root |
| 4 | jeton d'horodatage RFC 3161 sur periodHash | RFC 3161 time-stamp token on periodHash |
| 5 | preuve OpenTimestamps et en-têtes Bitcoin | OpenTimestamps proof and Bitcoin headers |
| 6 | signatures de l'enregistreur | recorder signatures |
| 7 | signatures des approbateurs et seuil | approver signatures and threshold |
| 8 | inclusion au registre, bloc certifié par un quorum | registry inclusion, quorum-certified block |

Les libellés des vérifications T-, O-, R- et N- sont ceux des tables 9.5,
10.4, 11.4 et 12.4, en français ou en anglais. Ceux des vérifications de CT-1
résument les règles de sa table 11.4, qui n'a pas de version anglaise :
l'implémentation les traduit. V-5 ne compare que l'énoncé et la borne, pas les
libellés.

Libellés des vérifications AT- (révision 0.3) :

| Id | Français | Anglais |
|---|---|---|
| AT-1 | forme de l'attestation de périmètre | form of the perimeter attestation |
| AT-2 | condensé de l'attestation | attestation digest |
| AT-3 | signatures de l'attestation | attestation signatures |
| AT-4 | signataires membres du jeu déclaré, seuil | signers in the declared set, threshold |
| AT-5 | organisation, journal et validité de l'attestation | organisation, journal and validity of the attestation |
| AT-6 | inscription de l'attestation au journal | attestation recorded in the journal |
| AT-7 | politique en vigueur pour l'événement | policy in force for the event |

### 8.5 Sortie lisible

**EX-8.6** Le rapport lisible comporte ces lignes, dans cet ordre ; les
étiquettes des lignes à valeur unique (`Vérificateur`, `Répertoire`, `Index`,
`Ancres`, `Événement`, `Borne`, `Résultat`, `Énoncé`…) sont complétées par
des espaces jusqu'à quatorze caractères avant les deux-points, comme dans
CT-1 :

1. le titre ;
2. `Vérificateur` : nom, version, environnement d'exécution ;
3. `Répertoire` ; `Index` : SHA-256 de `dossier.json` ;
4. `Ancres` : chemin et SHA-256, ou `aucun fichier d'ancres` ; puis, si elles
   sont fournies, `En-têtes`, `Pièces` et `2e manifeste` ;
5. `Événement`, `Journal` et `Période`, quand les parties qui les portent sont
   exploitables ; puis, révision 0.2, `Pt de contrôle` quand la partie
   `points-de-controle.json` est déclarée présente et que K-1 et K-2 ont
   réussi (EX-8.8) ; puis, révision 0.3, `Périmètre` quand la partie
   `attestation-perimetre.json` est déclarée présente (EX-8.10) ;
6. `Contrôles de l'architecture :` puis une ligne par contrôle :
   `  [statut] N  libellé — résumé`, et pour un contrôle non exécuté
   `— non exécuté (raison) : résumé` ;
7. `Vérifications non réussies :` (toutes les vérifications avec `--detail`,
   sous le titre `Vérifications :`) puis, pour chacune, `  [statut] id
   [contrôles] libellé` et, en dessous, son détail suivi de la raison entre
   parenthèses ;
8. `Avertissements :` puis, pour chaque avertissement des sections 9 à 11,
   `  AV-… (vérification) détail` ;
9. `Parties absentes :` si l'index en déclare ;
10. `Borne` si la borne n'est pas nulle ;
11. `Résultat` : `VALIDE — aucune vérification en échec, aucune vérification
    non exécutée sans raison admise`, `INVALIDE — vérification(s) en échec :
    {ids}` suivi de ` ; vérification(s) non exécutée(s) sans raison admise :
    {ids}` s'il y en a, ou `INCOMPLET — contrôle(s) exigé(s) non réussi(s) :
    {numéros}` ; complément du 2026-11-19 : les contrôles exigés sans
    valeur de preuve (EX-6.25) suivent, après ` ; `, sous `contrôle(s)
    exigé(s) sans valeur de preuve (pièce d'essai) : {numéros}` (en anglais,
    après `; `, `required control(s) without evidential value (test
    piece): {numbers}`), et ce second membre ouvre seul la ligne quand tous
    les contrôles exigés ont réussi ; complément du 2026-11-23 : quand le
    rapport porte une pièce d'essai (EX-6.26), le membre `repose sur des
    pièces d'essai : {avertissements}` (en anglais `rests on test pieces:
    {warnings}`) ferme la ligne, après ` ; ` (` ; ` et `; `), {avertissements}
    donnant chaque avertissement d'EX-6.24 suivi de sa vérification entre
    parenthèses, `AV-N-1 (E-8)`, une fois par couple, dans l'ordre du
    rapport ; il ouvre seul la ligne quand aucune exigence n'est non remplie ;
12. `Énoncé` : l'énoncé dans la langue de sortie, sauf pour le code 2.

Pour le code 2, le rapport lisible se réduit à la ligne `Erreur : {message}`
sur la sortie d'erreur, comme dans CT-1. Révision 0.9 : dans toutes ces
lignes, une chaîne issue d'une entrée est neutralisée comme EX-8.5 le dit ;
une ligne du rapport lisible ne porte jamais un saut de ligne venu d'une
entrée.

Dossier `valide-seq-7-complet` des vecteurs de CT-6 (annexe A, EX-A.11),
vérifié avec `ancres-test.json` et `chaine.json` par l'implémentation de
référence. Les valeurs sont celles des vecteurs publiés ; l'énoncé est égal à
celui de l'`attendu.json` du dossier (V-5). Dans cet exemple et les suivants,
les chemins absolus que le vérificateur imprime sont abrégés en `…/` (racine
du dépôt), et la version de Node est celle de la machine qui a produit
l'exemple. Le contrôle 4 réussit alors que T-11 n'est
pas exécutée : l'ancre de test ne déclare aucun statut qualifié, et T-11 est
sans effet sur le statut (EX-9.18). Les heures déclarées par les blocs du
registre (octobre 2026) précèdent les dates fictives du manifeste (novembre
2026) : c'est une particularité des vecteurs (EX-A.9), sans effet sur le
verdict. Cet exemple n'emploie que des données de test : une autorité
d'horodatage de test, le réseau Bitcoin `regtest` (contrôle 5 sans valeur
probante, AV-O-3), et le registre et le jeu de validateurs du réseau de
développement, déclarés par une ancre de test. Il montre la forme d'un
rapport aux huit contrôles réussis, pas un verdict probant. Complément du
2026-11-19 : chacune de ces pièces, avec les clés d'enregistreur, la clé de
chaîne et les approbateurs d'essai de CT-1 §13, lève son avertissement de
pièce d'essai (6.10) ; avec `--exiger 4,5`, le même dossier rend le code 3,
et la ligne `Résultat` dit « INCOMPLET — contrôle(s) exigé(s) sans valeur de
preuve (pièce d'essai) : 4, 5 ». Ce que vaut le
contrôle 8 dépend du jeu de validateurs que le réviseur déclare (H3, H6).

```text
$ node scripts/verify/dossier.mjs spec/vecteurs/ct-6/dossiers/valide-seq-7-complet --ancres spec/vecteurs/ct-6/ancres/ancres-test.json --entetes-bitcoin spec/vecteurs/ct-6/ots/entetes/chaine.json
Vérification hors ligne d'un dossier de preuve NOORTRACE (format v0, CT-1 et CT-6)
Vérificateur  : scripts/verify/dossier.mjs 0.1.0 (node v22.22.0)
Répertoire    : …/spec/vecteurs/ct-6/dossiers/valide-seq-7-complet
Index         : dossier.json, SHA-256 0x314e835f7f808e4dfe79be546284d666022093f14c7d19633bf7dfecd0d9b7f7
Ancres        : …/spec/vecteurs/ct-6/ancres/ancres-test.json, SHA-256 0x2be4619fb82ce615244c78a054e71930322bc0bed894521dca5f8d6a3b6dc617
En-têtes      : …/spec/vecteurs/ct-6/ots/entetes/chaine.json, SHA-256 0x4c2b5496dc33b2395ee6e768595f23b56d06f9e725e7a56b789b19985430b9ba
Événement     : seq 7, hash 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14, ts 2026-11-05T09:31:48.006Z, outil sap.payments.create
Journal       : org_id 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab, journal_id 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164
Période       : 2026-11-05T09:00:00Z à 2026-11-05T10:00:00Z, periodHash 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914
Contrôles de l'architecture :
  [réussi]      1  hachage canonique de l'événement — hachage canonique recalculé égal à hash
  [réussi]      2  chaînage avec les voisins — chaîné aux voisins seq 6 et 8
  [réussi]      3  inclusion dans la racine du manifeste — feuille 6 de l'arbre de 9 du manifeste 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914
  [réussi]      4  jeton d'horodatage RFC 3161 sur periodHash — selon AC de test CT-6 (unité TSA de test CT-6), au plus tard 2026-11-05T10:00:06Z ; aucun statut qualifié déclaré
  [réussi]      5  preuve OpenTimestamps et en-têtes Bitcoin — bloc Bitcoin 1001 du réseau regtest, 20 confirmations (réseau d'essai)
  [réussi]      6  signatures de l'enregistreur — rec-test-01 (événement), rec-test-02 (manifeste), clés fournies par le fichier d'ancres
  [réussi]      7  signatures des approbateurs et seuil — apr-2201 : 2 signatures, seuil 2 sur 3 ; A-4 hors dossier
  [réussi]      8  inclusion au registre, bloc certifié par un quorum — noortrace-2124-dev : inscriptions blocs 16648 et 16652, ancre bloc 16660, clôture bloc 16668, 3 validateurs sur 4 à chaque bloc
Vérifications non réussies :
  [non exécuté] A-4  [7] request_hash = hash recalculé de l'événement de demande (status retenue) quand il est dans le dossier
                      événement de demande (request_hash 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d) absent du dossier : non vérifiable (piece_hors_dossier)
  [non exécuté] T-11 [4] statut qualifié déclaré par l'ancre
                      l'ancre /tsa_authorities/0 ne déclare aucun statut qualifié (ancre_absente)
Avertissements :
  AV-N-1 (E-8) clé d'enregistreur rec-test-01 (événement) : clé d'essai publiée, sans valeur de preuve hors des essais
  AV-N-2 (E-9) approbateur 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 : compte d'essai publié, sans valeur de preuve hors des essais
  AV-N-2 (E-9) approbateur 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc : compte d'essai publié, sans valeur de preuve hors des essais
  AV-N-1 (P-5) clé d'enregistreur rec-test-02 (manifeste) : clé d'essai publiée, sans valeur de preuve hors des essais
  AV-T-5 (T-7) autorité AC de test CT-6 : certificat d'essai 0x56ae2b379606d0aee499f5d790f35cc9a41ee6dbc63e511f5f2c5ac73399b568, sans valeur de preuve hors des essais
  AV-O-3 (O-5) réseau regtest : réseau d'essai, sans valeur de preuve hors des essais
  AV-R-4 (R-4) registre noortrace-2124-dev : réseau de développement, sans valeur de preuve hors des essais
  AV-N-1 (N-4) clé de chaîne 0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49 de rec-test-02 : clé d'essai publiée, sans valeur de preuve hors des essais
Résultat      : INCOMPLET — repose sur des pièces d'essai : AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5), AV-T-5 (T-7), AV-O-3 (O-5), AV-R-4 (R-4), AV-N-1 (N-4)
Énoncé        : L'événement seq 7 (hachage 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14) du journal 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164 de l'organisation 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab est bien formé, chaîné à ses voisins seq 6 et 8 et inclus dans la période du 2026-11-05T09:00:00Z au 2026-11-05T10:00:00Z close par le manifeste 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 ; l'événement est signé par la clé d'enregistreur rec-test-01 (pièce d'essai, sans valeur de preuve hors des essais) et le manifeste par la clé rec-test-02 (pièce d'essai, sans valeur de preuve hors des essais), clés fournies par le fichier d'ancres ; l'événement porte l'approbation de la demande 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d (ticket apr-2201), signée par 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 (pièce d'essai, sans valeur de preuve hors des essais) et 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc (pièce d'essai, sans valeur de preuve hors des essais) (2 signatures, seuil de 2 sur 3 du jeu déclaré par le dossier) ; selon AC de test CT-6 (pièce d'essai, sans valeur de preuve hors des essais) (unité TSA de test CT-6), le manifeste d'empreinte 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 existait au plus tard le 2026-11-05T10:00:06Z UTC ; le manifeste d'empreinte 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 existait avant la création du bloc Bitcoin 1001 (0x474467b4a5679ac228b840b99c9943f84f1c439537db877bac325061ac7d3026, réseau regtest), sous 20 blocs dont le travail se rattache au point de contrôle 1000 du réviseur ; heure inscrite par le mineur : 2026-11-05T13:50:00Z UTC, précision non garantie par le protocole ; borne sous hypothèse : 2026-11-05T14:50:00Z UTC (réseau d'essai, sans valeur de preuve hors des essais) ; sur le registre noortrace-2124-dev (pièce d'essai, sans valeur de preuve hors des essais), la clôture de cette période (organisation 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab, journal 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164) figure au bloc 16668 (heure déclarée par le bloc : 2026-10-22T22:20:56Z UTC), émise par le contrat PeriodRegistry 0x4ee6ecad1c2dae9f525404de8555724e3c35d07b, et son ancre 0x3690909bba236fc912813a9bfe222ea7cc9606f707b9b1b756a719c8802af8f6 au bloc 16660 (heure déclarée 2026-10-22T22:20:49Z UTC), émise par AttestationRegistry 0xf4b146fba71f41e0592668ffbf264f1d186b2ca8 pour l'émetteur 0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49, clé de chaîne inscrite au bloc 16652 pour la clé d'enregistreur rec-test-02 (pièce d'essai, sans valeur de preuve hors des essais), que le réviseur tient pour la clé de chaîne de rec-test-02 (pièce d'essai, sans valeur de preuve hors des essais) ; chacun de ces blocs est signé par 3 des 4 validateurs du jeu 0xa47d27f6d6b0231de99fb6b587c266ef2ec50ba94a9976506c6ff98f9968b751 que le réviseur déclare (validators.json du réseau de développement, clés publiques seulement).
$ echo $?
3
```

Le même dossier, en anglais :

```text
$ node scripts/verify/dossier.mjs spec/vecteurs/ct-6/dossiers/valide-seq-7-complet --ancres spec/vecteurs/ct-6/ancres/ancres-test.json --entetes-bitcoin spec/vecteurs/ct-6/ots/entetes/chaine.json --langue en
Offline verification of a NOORTRACE evidence dossier (format v0, CT-1 and CT-6)
Verifier      : scripts/verify/dossier.mjs 0.1.0 (node v22.22.0)
Directory     : …/spec/vecteurs/ct-6/dossiers/valide-seq-7-complet
Index         : dossier.json, SHA-256 0x314e835f7f808e4dfe79be546284d666022093f14c7d19633bf7dfecd0d9b7f7
Anchors       : …/spec/vecteurs/ct-6/ancres/ancres-test.json, SHA-256 0x2be4619fb82ce615244c78a054e71930322bc0bed894521dca5f8d6a3b6dc617
Headers       : …/spec/vecteurs/ct-6/ots/entetes/chaine.json, SHA-256 0x4c2b5496dc33b2395ee6e768595f23b56d06f9e725e7a56b789b19985430b9ba
Event         : seq 7, hash 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14, ts 2026-11-05T09:31:48.006Z, tool sap.payments.create
Journal       : org_id 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab, journal_id 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164
Period        : 2026-11-05T09:00:00Z to 2026-11-05T10:00:00Z, periodHash 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914
Architecture controls:
  [passed]      1  canonical hash of the event — recomputed canonical hash equals hash
  [passed]      2  chaining with the neighbours — chained to neighbours seq 6 and 8
  [passed]      3  inclusion in the manifest root — leaf 6 of the 9-leaf tree of manifest 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914
  [passed]      4  RFC 3161 time-stamp token on periodHash — according to AC de test CT-6 (unit TSA de test CT-6), no later than 2026-11-05T10:00:06Z; no qualified status declared
  [passed]      5  OpenTimestamps proof and Bitcoin headers — Bitcoin block 1001 on network regtest, 20 confirmations (test network)
  [passed]      6  recorder signatures — rec-test-01 (event), rec-test-02 (manifest), keys given by the anchors file
  [passed]      7  approver signatures and threshold — apr-2201: 2 signatures, threshold 2 of 3; A-4 outside the dossier
  [passed]      8  registry inclusion, quorum-certified block — noortrace-2124-dev: registrations blocks 16648 and 16652, anchor block 16660, closing block 16668, 3 of 4 validators in each block
Checks not passed:
  [not run]     A-4  [7] request_hash = recomputed hash of the request event (status retenue) when it is in the dossier
                      request event (request_hash 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d) not in the dossier: cannot be checked (piece_hors_dossier)
  [not run]     T-11 [4] qualified status declared by the anchor
                      the anchor /tsa_authorities/0 declares no qualified status (ancre_absente)
Warnings:
  AV-N-1 (E-8) recorder key rec-test-01 (event): published test key, no evidential value outside tests
  AV-N-2 (E-9) approver 0x70997970c51812dc3a010c7d01b50e0d17dc79c8: published test account, no evidential value outside tests
  AV-N-2 (E-9) approver 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc: published test account, no evidential value outside tests
  AV-N-1 (P-5) recorder key rec-test-02 (manifest): published test key, no evidential value outside tests
  AV-T-5 (T-7) authority AC de test CT-6: test certificate 0x56ae2b379606d0aee499f5d790f35cc9a41ee6dbc63e511f5f2c5ac73399b568, no evidential value outside tests
  AV-O-3 (O-5) regtest network: a test network, no evidential value outside tests
  AV-R-4 (R-4) registry noortrace-2124-dev: development network, no evidential value outside tests
  AV-N-1 (N-4) chain key 0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49 of rec-test-02: published test key, no evidential value outside tests
Result        : INCOMPLETE — rests on test pieces: AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5), AV-T-5 (T-7), AV-O-3 (O-5), AV-R-4 (R-4), AV-N-1 (N-4)
Statement     : Event seq 7 (hash 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14) of journal 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164 of organisation 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab is well-formed, chained to its neighbours seq 6 and 8 and included in the period from 2026-11-05T09:00:00Z to 2026-11-05T10:00:00Z closed by manifest 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914; the event is signed by recorder key rec-test-01 (test piece, no evidential value outside tests) and the manifest by key rec-test-02 (test piece, no evidential value outside tests), keys given by the anchors file; the event carries the approval of request 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d (ticket apr-2201), signed by 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 (test piece, no evidential value outside tests) and 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc (test piece, no evidential value outside tests) (2 signatures, threshold 2 of 3 of the set declared by the dossier); according to AC de test CT-6 (test piece, no evidential value outside tests) (unit TSA de test CT-6), the manifest with digest 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 existed no later than 2026-11-05T10:00:06Z UTC; the manifest with digest 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 existed before Bitcoin block 1001 (0x474467b4a5679ac228b840b99c9943f84f1c439537db877bac325061ac7d3026, regtest network) was created, under 20 blocks whose work connects to the reviewer's checkpoint 1000; time written by the miner: 2026-11-05T13:50:00Z UTC, accuracy not guaranteed by the protocol; bound under assumption: 2026-11-05T14:50:00Z UTC (test network, no evidential value outside tests); on registry noortrace-2124-dev (test piece, no evidential value outside tests), the closing of this period (organisation 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab, journal 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164) is in block 16668 (time declared by the block: 2026-10-22T22:20:56Z UTC), emitted by contract PeriodRegistry 0x4ee6ecad1c2dae9f525404de8555724e3c35d07b, and its anchor 0x3690909bba236fc912813a9bfe222ea7cc9606f707b9b1b756a719c8802af8f6 in block 16660 (declared time 2026-10-22T22:20:49Z UTC), emitted by AttestationRegistry 0xf4b146fba71f41e0592668ffbf264f1d186b2ca8 for issuer 0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49, chain key registered in block 16652 for recorder key rec-test-02 (test piece, no evidential value outside tests), which the reviewer holds as the chain key of rec-test-02 (test piece, no evidential value outside tests); each of these blocks is signed by 3 of the 4 validators of set 0xa47d27f6d6b0231de99fb6b587c266ef2ec50ba94a9976506c6ff98f9968b751 declared by the reviewer (validators.json du réseau de développement, clés publiques seulement).
$ echo $?
3
```

Dossier CT-1 `valide-seq-7` tel que publié, sans fichier d'ancres : verdict
borné ; code 0, comme avant CT-6 (EX-6.14), jusqu'au complément du
2026-11-23 ; code 3 depuis, les clés `rec-test-01` et `rec-test-02` et les
approbateurs étant des pièces d'essai (EX-6.26) :

```text
$ node scripts/verify/dossier.mjs spec/vecteurs/ct-1/dossiers/valide-seq-7
Vérification hors ligne d'un dossier de preuve NOORTRACE (format v0, CT-1 et CT-6)
Vérificateur  : scripts/verify/dossier.mjs 0.1.0 (node v22.22.0)
Répertoire    : …/spec/vecteurs/ct-1/dossiers/valide-seq-7
Index         : dossier.json, SHA-256 0x618063a0dc01a7397bd0a21f62b99b29476cf38950e3705e9d09a63ac68f07f0
Ancres        : aucun fichier d'ancres
Événement     : seq 7, hash 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14, ts 2026-11-05T09:31:48.006Z, outil sap.payments.create
Journal       : org_id 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab, journal_id 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164
Période       : 2026-11-05T09:00:00Z à 2026-11-05T10:00:00Z, periodHash 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914
Contrôles de l'architecture :
  [réussi]      1  hachage canonique de l'événement — hachage canonique recalculé égal à hash
  [réussi]      2  chaînage avec les voisins — chaîné aux voisins seq 6 et 8
  [réussi]      3  inclusion dans la racine du manifeste — feuille 6 de l'arbre de 9 du manifeste 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914
  [non exécuté] 4  jeton d'horodatage RFC 3161 sur periodHash — non exécuté (hors_perimetre_version) : jeton-rfc3161.der absent (hors périmètre CT-1)
  [non exécuté] 5  preuve OpenTimestamps et en-têtes Bitcoin — non exécuté (hors_perimetre_version) : preuve.ots absent (hors périmètre CT-1)
  [réussi]      6  signatures de l'enregistreur — rec-test-01 (événement), rec-test-02 (manifeste), clés déclarées par le dossier
  [réussi]      7  signatures des approbateurs et seuil — apr-2201 : 2 signatures, seuil 2 sur 3 ; A-4 hors dossier
  [non exécuté] 8  inclusion au registre, bloc certifié par un quorum — non exécuté (hors_perimetre_version) : registre.json, certificat-commit.json, validateurs.json absents (hors périmètre CT-1)
Vérifications non réussies :
  [non exécuté] A-4  [7] request_hash = hash recalculé de l'événement de demande (status retenue) quand il est dans le dossier
                      événement de demande (request_hash 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d) absent du dossier : non vérifiable (piece_hors_dossier)
Avertissements :
  AV-N-1 (E-8) clé d'enregistreur rec-test-01 (événement) : clé d'essai publiée, sans valeur de preuve hors des essais
  AV-N-2 (E-9) approbateur 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 : compte d'essai publié, sans valeur de preuve hors des essais
  AV-N-2 (E-9) approbateur 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc : compte d'essai publié, sans valeur de preuve hors des essais
  AV-N-1 (P-5) clé d'enregistreur rec-test-02 (manifeste) : clé d'essai publiée, sans valeur de preuve hors des essais
Parties absentes : jeton-rfc3161.der (hors périmètre CT-1), preuve.ots (hors périmètre CT-1), registre.json (hors périmètre CT-1), certificat-commit.json (hors périmètre CT-1), validateurs.json (hors périmètre CT-1)
Borne         : verdict borné : contrôle 4 non exécuté (hors_perimetre_version), contrôle 5 non exécuté (hors_perimetre_version), contrôle 8 non exécuté (hors_perimetre_version)
Résultat      : INCOMPLET — repose sur des pièces d'essai : AV-N-1 (E-8), AV-N-2 (E-9), AV-N-1 (P-5) ; confiance non ancrée par le réviseur : clé d'enregistreur prise dans le dossier, non dans les ancres
Énoncé        : L'événement seq 7 (hachage 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14) du journal 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164 de l'organisation 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab est bien formé, chaîné à ses voisins seq 6 et 8 et inclus dans la période du 2026-11-05T09:00:00Z au 2026-11-05T10:00:00Z close par le manifeste 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 ; l'événement est signé par la clé d'enregistreur rec-test-01 (pièce d'essai, sans valeur de preuve hors des essais) et le manifeste par la clé rec-test-02 (pièce d'essai, sans valeur de preuve hors des essais), clés déclarées par le dossier ; l'événement porte l'approbation de la demande 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d (ticket apr-2201), signée par 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 (pièce d'essai, sans valeur de preuve hors des essais) et 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc (pièce d'essai, sans valeur de preuve hors des essais) (2 signatures, seuil de 2 sur 3 du jeu déclaré par le dossier) ; ce dossier ne prouve rien sur sa date (contrôles 4 et 5) ni sur son inscription au registre (contrôle 8).
$ echo $?
3
```

Le même dossier avec `--exiger 4,5,8` rend le code 3 ; seule la ligne
`Résultat` change :

```text
Résultat      : INCOMPLET — contrôle(s) exigé(s) non réussi(s) : 4, 5, 8
```

Dossier CT-1 `invalide-hash-faux` (le champ `hash` de `evenement.json`
réécrit, contenu et signature intacts, l'index recalculé pour que D-1 et D-2
passent) : code 1. La ligne `Événement` reprend
le `hash` écrit dans le fichier (`0xdae5…7705`), qui est faux : c'est ce que
E-7 signale.

```text
$ node scripts/verify/dossier.mjs spec/vecteurs/ct-1/dossiers/invalide-hash-faux
Vérification hors ligne d'un dossier de preuve NOORTRACE (format v0, CT-1 et CT-6)
Vérificateur  : scripts/verify/dossier.mjs 0.1.0 (node v22.22.0)
Répertoire    : …/spec/vecteurs/ct-1/dossiers/invalide-hash-faux
Index         : dossier.json, SHA-256 0xa0168e7b7f318b299e17e978bc14f2f513c17b3b51870c5c6bf8bdc7aaea5c39
Ancres        : aucun fichier d'ancres
Événement     : seq 7, hash 0xdae5709042b9fd82eefadfaa9f2e6095a20d9b0f77b249a082cd286d424b7705, ts 2026-11-05T09:31:48.006Z, outil sap.payments.create
Journal       : org_id 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab, journal_id 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164
Période       : 2026-11-05T09:00:00Z à 2026-11-05T10:00:00Z, periodHash 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914
Contrôles de l'architecture :
  [ÉCHEC]       1  hachage canonique de l'événement — vérification(s) en échec : E-7
  [réussi]      2  chaînage avec les voisins — chaîné aux voisins seq 6 et 8
  [réussi]      3  inclusion dans la racine du manifeste — feuille 6 de l'arbre de 9 du manifeste 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914
  [non exécuté] 4  jeton d'horodatage RFC 3161 sur periodHash — non exécuté (hors_perimetre_version) : jeton-rfc3161.der absent (hors périmètre CT-1)
  [non exécuté] 5  preuve OpenTimestamps et en-têtes Bitcoin — non exécuté (hors_perimetre_version) : preuve.ots absent (hors périmètre CT-1)
  [réussi]      6  signatures de l'enregistreur — rec-test-01 (événement), rec-test-02 (manifeste), clés déclarées par le dossier
  [réussi]      7  signatures des approbateurs et seuil — apr-2201 : 2 signatures, seuil 2 sur 3 ; A-4 hors dossier
  [non exécuté] 8  inclusion au registre, bloc certifié par un quorum — non exécuté (hors_perimetre_version) : registre.json, certificat-commit.json, validateurs.json absents (hors périmètre CT-1)
Vérifications non réussies :
  [ÉCHEC]       E-7  [1] hash recalculé depuis l'objet égal à hash
                      evenement : hash recalculé 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14 différent de hash 0xdae5709042b9fd82eefadfaa9f2e6095a20d9b0f77b249a082cd286d424b7705 ; voisin précédent : hash 0x097ae3f842959999b67d2ceb971d94c58279b42b04a5fca1bd47d09914080009 ; voisin suivant : hash 0x74f7dd908e35792023f6238ff1bc8999a0a24a7b025d65d58a810ac5701f9eb5 ; approbation[0] : hash 0x097ae3f842959999b67d2ceb971d94c58279b42b04a5fca1bd47d09914080009
  [non exécuté] A-4  [7] request_hash = hash recalculé de l'événement de demande (status retenue) quand il est dans le dossier
                      événement de demande (request_hash 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d) absent du dossier : non vérifiable (piece_hors_dossier)
Avertissements :
  AV-N-1 (E-8) clé d'enregistreur rec-test-01 (événement) : clé d'essai publiée, sans valeur de preuve hors des essais
  AV-N-2 (E-9) approbateur 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 : compte d'essai publié, sans valeur de preuve hors des essais
  AV-N-2 (E-9) approbateur 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc : compte d'essai publié, sans valeur de preuve hors des essais
  AV-N-1 (P-5) clé d'enregistreur rec-test-02 (manifeste) : clé d'essai publiée, sans valeur de preuve hors des essais
Parties absentes : jeton-rfc3161.der (hors périmètre CT-1), preuve.ots (hors périmètre CT-1), registre.json (hors périmètre CT-1), certificat-commit.json (hors périmètre CT-1), validateurs.json (hors périmètre CT-1)
Borne         : verdict borné : contrôle 4 non exécuté (hors_perimetre_version), contrôle 5 non exécuté (hors_perimetre_version), contrôle 8 non exécuté (hors_perimetre_version)
Résultat      : INVALIDE — vérification(s) en échec : E-7
Énoncé        : Dossier invalide : vérification(s) en échec : E-7 ; le vérificateur n'affirme rien sur cet événement.
$ echo $?
1
```

### 8.6 Sortie JSON

**EX-8.7** Avec `--json`, le vérificateur écrit un document conforme à
`spec/schemas/rapport-verification-v0.schema.json` (JSON Schema 2020-12,
`$id` `https://noortrace.example/schemas/v0/rapport-verification.schema.json`) :
un rapport (codes 0, 1, 3) ou un rapport d'erreur (code 2). Deux exécutions
sur les mêmes entrées, avec la même implémentation à la même version,
écrivent le même document octet pour octet, aux chemins de `inputs` près ; la
mise en forme (indentation, ordre des clés) suit l'ordre du schéma.

| Clé | Contenu |
|---|---|
| `format`, `version` | `noortrace/rapport-verification`, `0`. |
| `verifier` | `name`, `implementation` (`binaire_go` ou `reference_javascript`), `version`, `runtime` (version de Go ou de Node) et `schemas` : identifiant et SHA-256 de chacun des neuf schémas que la révision 0.2 embarque (huit en version 0.1), quelles que soient les options, dans cet ordre : `evenement`, `manifeste`, `dossier`, `point-de-controle` (CT-1 révision 0.3, depuis la révision 0.2), `registre`, `validateurs`, `ancres-confiance`, `entetes-bitcoin`, `rapport-verification`. La version de Go est rapportée parce que le comportement de la bibliothèque standard varie entre versions : lecture des certificats et vérification des signatures par `crypto/x509`, et `encoding/asn1` (avis GO-2025-4011 et GO-2026-5972, R4 F3.14) ; GO-2026-6809, qui change le résultat de `Certificate.Verify`, ne touche pas T-7, dont la validation de chemin est faite par le code du vérificateur (EX-14.4). Dix schémas en révision 0.3 (EX-8.11). |
| `language` | `fr` ou `en`. |
| `inputs` | Chemin et SHA-256 de chaque entrée lue (`dossier.index_sha256` : SHA-256 de `dossier.json`), `null` pour une entrée non fournie ; `required_controls` : les contrôles de `--exiger`. |
| `event`, `org_id`, `journal_id`, `period` | Désignation de l'événement et de sa période (EX-6.13) ; `period.period_hash` est le `periodHash` recalculé. |
| `controls` | Les huit contrôles, dans l'ordre : `number`, `status`, `reason` (`null` sauf `non_execute`), `checks` (vérifications rattachées présentes dans le rapport), `anchors_used` (pointeurs JSON, RFC 6901, vers les ancres employées dans le fichier d'ancres : `/tsa_authorities/0`, `/bitcoin`, `/registry/validator_sets/0`, `/recorders/1`…), `summary` (résumé dans la langue choisie). |
| `checks` | Les vérifications dans l'ordre de la section 5.2 (K-1 à K-9 après A-4 quand la partie `points-de-controle.json` est présente, R-11 après R-10 ; révision 0.2) : `id`, `controls` (contrôles servis, vide pour D-1 et D-2), `status`, `reason` et `admitted` (`null` sauf `non_execute`), `detail`. Révision 0.3 : AT-1 à AT-7 après les K- et avant T-1 quand la partie `attestation-perimetre.json` est présente. |
| `failed_checks`, `blocking_unexecuted` | EX-6.7. |
| `absent_parts` | Les parties déclarées absentes dans l'index, avec leur raison, comme dans CT-1. |
| `warnings` | Les avertissements des sections 9 à 11 et, révision 0.2, AV-K- (sections 9.9 et 11.9) (`id` AV-…, `check`, `detail`), dans l'ordre de EX-6.15 ; un avertissement ne change aucun statut. Révision 0.3 : AV-AT- (section 5.5). |
| `facts` | Les valeurs établies par les contrôles réussis (EX-6.13) : clés d'enregistreur et leur provenance (`source` : `dossier`, `ancres`, `registre`, ou `mixte` quand les deux clés diffèrent de provenance ; `event_key_source` et `manifest_key_source`, provenance de chaque clé, EX-6.8), approbation (`decision`, `ticket`, `approvers`, vide pour `expire`, `required`, `size`, `set_source`), et, pour les contrôles 4, 5 et 8, les valeurs que EX-9.19, EX-10.14 et EX-11.21 exigent ; `checkpoint` (révision 0.2, EX-6.17) : le point de contrôle du journal qui couvre l'événement, ou `null` ; dans un rapport `invalide`, aide au diagnostic seulement (EX-6.13). Révision 0.3 : `perimeter` (EX-6.20) : l'attestation de périmètre retenue, déclarée, ou `null`. |
| `verdict`, `exit_code` | Section 8.3 ; le schéma impose leur concordance. |
| `incomplete_reasons` | Complément du 2026-11-23 (EX-8.12) : pourquoi le verdict est `incomplet`, liste tirée de `exigence_non_remplie` (un contrôle exigé non réussi, ou réussi sans valeur de preuve, EX-6.25) puis `piece_essai` (au moins un avertissement d'EX-6.24, EX-6.26), puis (complément du 2026-12-27) `confiance_non_ancree` (EX-6.26, complément du 2026-12-27), dans cet ordre ; vide pour `valide` et `invalide` ; absent d'un rapport antérieur au complément. |
| `statement` | L'énoncé, `fr` et `en`, quelle que soit `--langue`. |
| `bound` | La borne (EX-6.12) ou `null`. |
| `error` | Rapport d'erreur seulement : `kind` (`usage`, `dossier_illisible`, `schemas_illisibles`, `ancres_inutilisables`, `entree_illisible`, `taille_depassee`, `erreur_interne`), `message`, `check` (la vérification N- en cause, ou `null`). |

**EX-8.8** (révision 0.2) La ligne `Pt de contrôle` (anglais `Checkpoint`) du
rapport lisible suit `Période` et n'apparaît que si la partie
`points-de-controle.json` est déclarée présente et que K-1 et K-2 ont réussi :
`taille {tree_size}, last_seq {last_seq}, empreinte {checkpoint_hash}` (`size
{tree_size}, last_seq {last_seq}, digest {checkpoint_hash}`), suivi de ` ;
horodaté au plus tard {upper_bound_K} (K-7)` (`; time-stamped no later than
{upper_bound_K} (K-7)`) quand K-7 a réussi. L'étiquette est abrégée pour tenir
dans les quatorze caractères d'EX-8.6. Les vérifications K- figurent dans
`Vérifications non réussies` et `Vérifications` comme les autres, avec leurs
contrôles entre crochets.

**EX-8.9** (révision 0.2) Le rapport JSON porte `facts.checkpoint` (EX-6.17)
après `facts.registry`, et `verifier.schemas` liste neuf schémas :
l'implémentation de référence lit `point-de-controle-v0.schema.json` dans le
répertoire des schémas et le place dans son registre, parce que
`dossier-v0.schema.json` le référence par son `$id` ; le binaire l'embarque. Un
rapport de la version 0.1 reste valide contre le schéma
`rapport-verification-v0` étendu (membre `checkpoint` facultatif, identifiants
K- et R-11 admis, avertissements AV-K- admis, rôle `ancre_point_de_controle`).

**EX-8.10** (révision 0.3) La ligne `Périmètre` (anglais `Perimeter`) du
rapport lisible suit `Pt de contrôle` (ou `Période`) et n'apparaît que si la
partie `attestation-perimetre.json` est déclarée présente. Attestation
retenue : `déclaré, non prouvé : attestation {digest}, du {from} au
{until}, {nb} signatures, seuil de {required} sur {size}` (`declared, not
proven: attestation {digest}, from {from} to {until}, {nb} signatures,
threshold {required} of {size}`), suivi de ` ; inscrite au seq {seq_i}`
(`; recorded at seq {seq_i}`) quand AT-6 a réussi, de ` ; inscription non
reliée à la clé de l'événement` (`; inscription not tied to the event's
key`) quand AT-6 n'est pas exécutée avec la raison `ancre_absente`, et de
` ; non inscrite` (`; not recorded`) sans inscription. Non retenue :
`attestation non retenue ({ids} en échec)` (`attestation not retained
({ids} failed)`), ou, sans AT- en échec, `attestation non retenue ({ids}
non exécutée(s))` (`attestation not retained ({ids} not run)`), `{ids}`
comme en 5.5. Les AT- figurent dans `Vérifications non réussies` et
`Vérifications` comme les autres, avec leur contrôle entre crochets ; leur
statut `[ÉCHEC]` est suivi de « (sans effet sur le verdict) » (« (no effect
on the verdict) »).

**EX-8.11** (révision 0.3) `verifier.schemas` liste dix schémas, dans cet
ordre : `evenement`, `manifeste`, `dossier`, `point-de-controle`,
`attestation-perimetre`, `registre`, `validateurs`, `ancres-confiance`,
`entetes-bitcoin`, `rapport-verification` ; l'implémentation de référence
lit `attestation-perimetre-v0.schema.json` dans le répertoire des schémas
et le place dans le registre de validation, le binaire l'embarque.
EX-8.9 est complétée en conséquence : « neuf schémas » s'y lit « neuf
schémas en révision 0.2, dix en révision 0.3 (EX-8.11) ».

**EX-8.12** (complément du 2026-11-23, décision du porteur : dossiers
d'essai) Le rapport des codes 0, 1 et 3 porte, après `exit_code`, le membre
`incomplete_reasons` : une liste de valeurs de l'énumération fermée
`exigence_non_remplie`, `piece_essai`, chacune au plus une fois, dans cet
ordre. Elle est non vide si et seulement si `verdict` vaut `incomplet` ;
`exigence_non_remplie` y figure si et seulement si `--exiger` nomme un
contrôle qui n'est pas `reussi` ou qui est sans valeur de preuve (EX-6.25) ;
`piece_essai` si et seulement si `warnings` porte au moins un avertissement
d'EX-6.24 (EX-6.26) ; un rapport `invalide` porte la liste vide, quelles que
soient ses pièces. Le schéma `rapport-verification-v0` déclare le membre
facultatif et impose sa concordance avec `verdict` : un rapport produit avant
ce complément ne le porte pas et reste conforme ; un lecteur (la page de
vérification, section 18, point 20) traite un rapport sans ce membre comme
avant le complément, d'après `inputs.required_controls` et `controls`. Le
rapport d'erreur (code 2) ne le porte pas. Les deux implémentations le
rendent à l'identique (section 0). Complément du 2026-12-27 : l'énumération reçoit une troisième valeur, `confiance_non_ancree`, après `piece_essai` ; elle figure dans la liste si et seulement si le verdict est `incomplet` et que l'un des deux cas du complément du 2026-12-27 d'EX-6.26 est vrai ; le schéma porte `maxItems` 3.

Rapport JSON du dossier complet de la section 8.5, avec les mêmes valeurs
que le rapport lisible (chemins abrégés de même ; révision 0.2 :
`verifier.schemas` à neuf entrées, dont les empreintes sont celles des
fichiers de `spec/schemas` à la date de la révision, et `facts.checkpoint` à
`null`) ; le document est valide
contre le schéma (`npx --yes ajv-cli@5
validate --spec=draft2020 --strict=true`). Révision 0.3 : les empreintes de
`dossier-v0` et de `rapport-verification-v0` sont celles des schémas étendus
de la révision ; l'exemple porte la dixième entrée (`attestation-perimetre`,
EX-8.11) et `facts.perimeter` à `null` (EX-6.21), comme le rapport que
produit l'implémentation de la révision 0.3 :

<!-- schema: rapport-verification -->
```json
{
  "format": "noortrace/rapport-verification",
  "version": 0,
  "verifier": {
    "name": "scripts/verify/dossier.mjs",
    "implementation": "reference_javascript",
    "version": "0.1.0",
    "runtime": "node v22.22.0",
    "schemas": [
      { "id": "https://noortrace.example/schemas/v0/evenement.schema.json", "sha256": "0xcd2efffae72ebe2d00459ac643785415ad25d138325681aca6127a0a2fa0393f" },
      { "id": "https://noortrace.example/schemas/v0/manifeste.schema.json", "sha256": "0x1341dd18b1cc4b570c13ed4010228b13b78d1582292ea7ecba0ce1ac7a462bf2" },
      { "id": "https://noortrace.example/schemas/v0/dossier.schema.json", "sha256": "0x124933825aae2b39e473ff186c1eefdd40dd3ba25fcc3519468b0341f544b63f" },
      { "id": "https://noortrace.example/schemas/v0/point-de-controle.schema.json", "sha256": "0x7c40a7edba0d099f71506ea67e790b5d05f5a4f82113156ae9c83baffb4f69f2" },
      { "id": "https://noortrace.example/schemas/v0/attestation-perimetre.schema.json", "sha256": "0xbe912c582c9f580cc21fe0144d370c36e94739dcd060d6d1b7b6f28b2d7ec86d" },
      { "id": "https://noortrace.example/schemas/v0/registre.schema.json", "sha256": "0x5944ff946b06d718d0741b149d7cc43b1fb5793b4df005497ccfb65861c21e54" },
      { "id": "https://noortrace.example/schemas/v0/validateurs.schema.json", "sha256": "0xaab2d7fccaf9279c7ba82e48a7211f45ac69193708877dcfd96e83e7c6623aa9" },
      { "id": "https://noortrace.example/schemas/v0/ancres-confiance.schema.json", "sha256": "0x10c26cbb9b99d191f51f9668bdd89f16dc035e7d938798f203850c50fc025831" },
      { "id": "https://noortrace.example/schemas/v0/entetes-bitcoin.schema.json", "sha256": "0x77e991e484add0e308291578d8576c28a4264b5d2b2ae2c06b6832b470b6308c" },
      { "id": "https://noortrace.example/schemas/v0/rapport-verification.schema.json", "sha256": "0x8402162e1cab1729021c23934d1afb62c1f8d3732344945fb189b0142fccc8a4" }
    ]
  },
  "language": "fr",
  "inputs": {
    "dossier": {
      "path": "…/spec/vecteurs/ct-6/dossiers/valide-seq-7-complet",
      "index_sha256": "0x314e835f7f808e4dfe79be546284d666022093f14c7d19633bf7dfecd0d9b7f7"
    },
    "anchors": {
      "path": "…/spec/vecteurs/ct-6/ancres/ancres-test.json",
      "sha256": "0x2be4619fb82ce615244c78a054e71930322bc0bed894521dca5f8d6a3b6dc617"
    },
    "bitcoin_headers": {
      "path": "…/spec/vecteurs/ct-6/ots/entetes/chaine.json",
      "sha256": "0x4c2b5496dc33b2395ee6e768595f23b56d06f9e725e7a56b789b19985430b9ba"
    },
    "second_manifest": null,
    "pieces": null,
    "required_controls": []
  },
  "event": {
    "seq": 7,
    "hash": "0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14",
    "ts": "2026-11-05T09:31:48.006Z",
    "tool": "sap.payments.create"
  },
  "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
  "journal_id": "0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164",
  "period": {
    "period_start": 1793869200,
    "period_end": 1793872800,
    "period_hash": "0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914"
  },
  "controls": [
    { "number": 1, "status": "reussi", "reason": null, "checks": ["E-1", "E-2", "E-3", "E-4", "E-6", "E-7"], "anchors_used": [], "summary": "hachage canonique recalculé égal à hash" },
    { "number": 2, "status": "reussi", "reason": null, "checks": ["C-1", "C-2", "P-3"], "anchors_used": [], "summary": "chaîné aux voisins seq 6 et 8" },
    { "number": 3, "status": "reussi", "reason": null, "checks": ["M-1", "M-2", "M-3", "P-1", "P-2", "P-3", "P-4", "P-5"], "anchors_used": [], "summary": "feuille 6 de l'arbre de 9 du manifeste 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914" },
    { "number": 4, "status": "reussi", "reason": null, "checks": ["T-1", "T-2", "T-3", "T-4", "T-5", "T-6", "T-7", "T-8", "T-9", "T-10", "T-11"], "anchors_used": ["/tsa_authorities/0", "/revocation/crls/0"], "summary": "selon AC de test CT-6 (unité TSA de test CT-6), au plus tard 2026-11-05T10:00:06Z ; aucun statut qualifié déclaré" },
    { "number": 5, "status": "reussi", "reason": null, "checks": ["O-1", "O-2", "O-3", "O-4", "O-5", "O-6", "O-7"], "anchors_used": ["/bitcoin"], "summary": "bloc Bitcoin 1001 du réseau regtest, 20 confirmations (réseau d'essai)" },
    { "number": 6, "status": "reussi", "reason": null, "checks": ["E-8", "E-10", "E-11", "C-3", "P-5", "N-3"], "anchors_used": ["/recorders/0", "/recorders/1"], "summary": "rec-test-01 (événement), rec-test-02 (manifeste), clés fournies par le fichier d'ancres" },
    { "number": 7, "status": "reussi", "reason": null, "checks": ["E-5", "E-9", "A-1", "A-2", "A-3", "A-4"], "anchors_used": [], "summary": "apr-2201 : 2 signatures, seuil 2 sur 3 ; A-4 hors dossier" },
    { "number": 8, "status": "reussi", "reason": null, "checks": ["R-1", "R-2", "R-3", "R-4", "R-5", "R-6", "R-7", "R-8", "R-9", "R-10", "N-4"], "anchors_used": ["/registry", "/registry/validator_sets/0", "/recorders/1"], "summary": "noortrace-2124-dev : inscriptions blocs 16648 et 16652, ancre bloc 16660, clôture bloc 16668, 3 validateurs sur 4 à chaque bloc" }
  ],
  "checks": [
    { "id": "D-1", "controls": [], "status": "reussi", "reason": null, "admitted": null, "detail": "dossier.json conforme au schéma" },
    { "id": "D-2", "controls": [], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "E-1", "controls": [1], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "E-2", "controls": [1], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "E-3", "controls": [1], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "E-4", "controls": [1], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "E-5", "controls": [7], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "E-6", "controls": [1], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "E-7", "controls": [1], "status": "reussi", "reason": null, "admitted": null, "detail": "evenement : hash 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14 ; voisin précédent : hash 0x097ae3f842959999b67d2ceb971d94c58279b42b04a5fca1bd47d09914080009 ; voisin suivant : hash 0x74f7dd908e35792023f6238ff1bc8999a0a24a7b025d65d58a810ac5701f9eb5 ; approbation[0] : hash 0x097ae3f842959999b67d2ceb971d94c58279b42b04a5fca1bd47d09914080009" },
    { "id": "E-8", "controls": [6], "status": "reussi", "reason": null, "admitted": null, "detail": "evenement : signature valide sous rec-test-01 ; voisin précédent : signature valide sous rec-test-01 ; voisin suivant : signature valide sous rec-test-01 ; approbation[0] : signature valide sous rec-test-01" },
    { "id": "E-9", "controls": [7], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "E-10", "controls": [6], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "E-11", "controls": [6], "status": "reussi", "reason": null, "admitted": null, "detail": null },
    { "id": "C-1", "controls": [2], "status": "reussi", "reason": null, "admitted": null, "detail": "previous seq 6, next seq 8" },
    { "id": "C-2", "controls": [2], "status": "reussi", "reason": null, "admitted": null, "detail": "chaînage avec les voisins fournis" },
    { "id": "C-3", "controls": [6], "status": "reussi", "reason": null, "admitted": null, "detail": "clé rec-test-01" },
    { "id": "M-1", "controls": [3], "status": "reussi", "reason": null, "admitted": null, "detail": "leaf_hash 0x909a24597a9e9e7ccea41d80a270b0c6f86aad3a8a41462a5566afbe808103d9" },
    { "id": "M-2", "controls": [3], "status": "reussi", "reason": null, "admitted": null, "detail": "chemin de 4 nœud(s) mène à la racine (indice 6, taille 9)" },
    { "id": "M-3", "controls": [3], "status": "reussi", "reason": null, "admitted": null, "detail": "chemin cohérent avec le manifeste" },
    { "id": "P-1", "controls": [3], "status": "reussi", "reason": null, "admitted": null, "detail": "période [1793869200, 1793872800), seq 1..9" },
    { "id": "P-2", "controls": [3], "status": "reussi", "reason": null, "admitted": null, "detail": "événement dans la période" },
    { "id": "P-3", "controls": [2, 3], "status": "reussi", "reason": null, "admitted": null, "detail": "voisins cohérents avec la période" },
    { "id": "P-4", "controls": [3], "status": "reussi", "reason": null, "admitted": null, "detail": "count 9, racine 0xb16c288f2864e5e311646bc4af84e2752f0fe1f71266841ce65ddb28fa21298b" },
    { "id": "P-5", "controls": [3, 6], "status": "reussi", "reason": null, "admitted": null, "detail": "periodHash 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 signé par rec-test-02" },
    { "id": "A-1", "controls": [7], "status": "reussi", "reason": null, "admitted": null, "detail": "ticket apr-2201" },
    { "id": "A-2", "controls": [7], "status": "reussi", "reason": null, "admitted": null, "detail": "1 événement(s) de décision cohérent(s)" },
    { "id": "A-3", "controls": [7], "status": "reussi", "reason": null, "admitted": null, "detail": "2 approbateur(s) distinct(s) sur un seuil de 2/3" },
    { "id": "A-4", "controls": [7], "status": "non_execute", "reason": "piece_hors_dossier", "admitted": true, "detail": "événement de demande (request_hash 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d) absent du dossier : non vérifiable" },
    { "id": "T-1", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "TimeStampToken DER : ContentInfo id-signedData, SignedData version 3, un seul SignerInfo, eContentType id-ct-TSTInfo" },
    { "id": "T-2", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "messageImprint SHA-256 égal au periodHash recalculé 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914" },
    { "id": "T-3", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "attributs signés : content-type, message-digest égal à l'empreinte de eContent, signingCertificateV2" },
    { "id": "T-4", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "certificat signataire « CN=TSA de test CT-6 » désigné par ESSCertIDv2 (SHA-256 0x0059fa87b4b02432ab3c2cbedbabaefe0e4b4839352921385c6fb1df1035c3a9)" },
    { "id": "T-5", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "algorithmes admis : SHA-256, sha256WithRSAEncryption, RSA 3072 bits" },
    { "id": "T-6", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "signature valide sur les attributs signés" },
    { "id": "T-7", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "chemin « CN=TSA de test CT-6 » → « CN=AC de test CT-6 » (/tsa_authorities/0), valide à genTime 2026-11-05T10:00:05Z, politique 1.3.6.1.4.1.99999.1.1 admise par l'ancre" },
    { "id": "T-8", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "extendedKeyUsage critique réduit à id-kp-timeStamping" },
    { "id": "T-9", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "TSTInfo version 1, politique 1.3.6.1.4.1.99999.1.1, genTime 2026-11-05T10:00:05Z, précision 1 s, numéro de série 0x01" },
    { "id": "T-10", "controls": [4], "status": "reussi", "reason": null, "admitted": null, "detail": "CRL de l'ancre (/revocation/crls/0, thisUpdate 2026-11-06T00:00:00Z, postérieure à genTime) : certificat de la TSA non révoqué" },
    { "id": "T-11", "controls": [4], "status": "non_execute", "reason": "ancre_absente", "admitted": true, "detail": "l'ancre /tsa_authorities/0 ne déclare aucun statut qualifié" },
    { "id": "O-1", "controls": [5], "status": "reussi", "reason": null, "admitted": null, "detail": "en-tête magique, version 01, opération de fichier 08, arbre conforme, fin de fichier exacte" },
    { "id": "O-2", "controls": [5], "status": "reussi", "reason": null, "admitted": null, "detail": "empreinte du fichier égale au periodHash recalculé 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914" },
    { "id": "O-3", "controls": [5], "status": "reussi", "reason": null, "admitted": null, "detail": "opérations rejouées, toutes du profil f0, f1, 08 ; résultat de 32 octets" },
    { "id": "O-4", "controls": [5], "status": "reussi", "reason": null, "admitted": null, "detail": "attestation Bitcoin de hauteur 1001 : résultat égal aux octets 36 à 67 de l'en-tête 1001" },
    { "id": "O-5", "controls": [5], "status": "reussi", "reason": null, "admitted": null, "detail": "en-têtes 990 à 1020 du réseau regtest rattachés au point de contrôle 1000 de l'ancre (/bitcoin) ; preuve de travail sous la cible de nBits 0x207fffff vérifiée" },
    { "id": "O-6", "controls": [5], "status": "reussi", "reason": null, "admitted": null, "detail": "profondeur k = 20, au moins min_confirmations = 6" },
    { "id": "O-7", "controls": [5], "status": "reussi", "reason": null, "admitted": null, "detail": "une attestation Bitcoin, aucune attestation en attente" },
    { "id": "R-1", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "registre.json (4 entrées) et certificat-commit.json (4 certificats) conformes et appariés" },
    { "id": "R-2", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "jeu de l'ancre /registry/validator_sets/0 (hauteurs 1 et suivantes) : hachage 0xa47d27f6d6b0231de99fb6b587c266ef2ec50ba94a9976506c6ff98f9968b751 égal au valsetHash des 4 certificats" },
    { "id": "R-3", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "validateurs.json déclare le jeu de valsetHash de chacun des 4 certificats" },
    { "id": "R-4", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "chainId noortrace-2124-dev égal à celui de l'ancre, pour les 4 certificats" },
    { "id": "R-5", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "4 certificats : proposition et precommits valides, au moins 3 signataires distincts, quorum 3 sur 4" },
    { "id": "R-6", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "BFTBlockHash recalculé égal au blockHash certifié et à block.hash, pour les 4 blocs" },
    { "id": "R-7", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "receiptsRoot recalculé égal à celui de l'en-tête, pour les 4 blocs" },
    { "id": "R-8", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "journaux émis par RecorderRegistry, AttestationRegistry et PeriodRegistry aux adresses de l'ancre" },
    { "id": "R-9", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "PeriodSubmitted : periodHash, org_id, journal_id, root, bornes et version égaux au manifeste, publishedAt égal à l'horodatage du bloc ; Anchored : empreinte 0x3690909bba236fc912813a9bfe222ea7cc9606f707b9b1b756a719c8802af8f6 = keccak256(org_id ‖ journal_id ‖ periodHash), docType de période" },
    { "id": "R-10", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "RecorderRegistered aux blocs 16648 et 16652 : rec-test-01 et rec-test-02 de cles.json ; rec-test-02, clé du manifeste, inscrite sous 0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49, émetteur de l'ancre" },
    { "id": "N-3", "controls": [6], "status": "reussi", "reason": null, "admitted": null, "detail": "rec-test-01 et rec-test-02 de cles.json égales aux clés de l'ancre (/recorders/0, /recorders/1)" },
    { "id": "N-4", "controls": [8], "status": "reussi", "reason": null, "admitted": null, "detail": "émetteur de l'ancre 0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49 égal à la chain_key de rec-test-02 dans l'ancre (/recorders/1)" }
  ],
  "failed_checks": [],
  "blocking_unexecuted": [],
  "absent_parts": [],
  "warnings": [
    { "id": "AV-N-1", "check": "E-8", "detail": "clé d'enregistreur rec-test-01 (événement) : clé d'essai publiée, sans valeur de preuve hors des essais" },
    { "id": "AV-N-2", "check": "E-9", "detail": "approbateur 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 : compte d'essai publié, sans valeur de preuve hors des essais" },
    { "id": "AV-N-2", "check": "E-9", "detail": "approbateur 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc : compte d'essai publié, sans valeur de preuve hors des essais" },
    { "id": "AV-N-1", "check": "P-5", "detail": "clé d'enregistreur rec-test-02 (manifeste) : clé d'essai publiée, sans valeur de preuve hors des essais" },
    { "id": "AV-T-5", "check": "T-7", "detail": "autorité AC de test CT-6 : certificat d'essai 0x56ae2b379606d0aee499f5d790f35cc9a41ee6dbc63e511f5f2c5ac73399b568, sans valeur de preuve hors des essais" },
    { "id": "AV-O-3", "check": "O-5", "detail": "réseau regtest : réseau d'essai, sans valeur de preuve hors des essais" },
    { "id": "AV-R-4", "check": "R-4", "detail": "registre noortrace-2124-dev : réseau de développement, sans valeur de preuve hors des essais" },
    { "id": "AV-N-1", "check": "N-4", "detail": "clé de chaîne 0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49 de rec-test-02 : clé d'essai publiée, sans valeur de preuve hors des essais" }
  ],
  "facts": {
    "recorder_keys": {
      "event_key_id": "rec-test-01",
      "manifest_key_id": "rec-test-02",
      "source": "ancres",
      "event_key_source": "ancres",
      "manifest_key_source": "ancres"
    },
    "approval": {
      "decision": "approuve",
      "ticket": "apr-2201",
      "approvers": ["0x70997970c51812dc3a010c7d01b50e0d17dc79c8", "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"],
      "required": 2,
      "size": 3,
      "set_source": "dossier"
    },
    "timestamp": {
      "authority": "AC de test CT-6",
      "tsu_certificate_sha256": "0x0059fa87b4b02432ab3c2cbedbabaefe0e4b4839352921385c6fb1df1035c3a9",
      "tsu_subject_cn": "TSA de test CT-6",
      "gen_time": "2026-11-05T10:00:05Z",
      "accuracy": {
        "seconds": 1,
        "millis": null,
        "micros": null
      },
      "upper_bound": "2026-11-05T10:00:06Z",
      "policy": "1.3.6.1.4.1.99999.1.1",
      "serial_number": "0x01",
      "digest_algorithm": "sha256",
      "signature_algorithm": "sha256WithRSAEncryption",
      "key_bits": 3072,
      "qualified_claim": false,
      "qualified": null,
      "revocation": [
        {
          "certificate_sha256": "0x0059fa87b4b02432ab3c2cbedbabaefe0e4b4839352921385c6fb1df1035c3a9",
          "evidence": "crl",
          "issued_at": "2026-11-06T00:00:00Z"
        }
      ]
    },
    "bitcoin": {
      "file_digest": "0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914",
      "network": "regtest",
      "checkpoint": {
        "height": 1000,
        "hash": "0x30f16c707dbc79c93c3d9d5279170f623d3f0d691735c0670ea90bb16087b3a0"
      },
      "attestations": [
        { "kind": "bitcoin", "height": 1001, "uri": null, "tag": null, "status": "reussi" }
      ],
      "retained_height": 1001,
      "block_hash": "0x474467b4a5679ac228b840b99c9943f84f1c439537db877bac325061ac7d3026",
      "block_time": "2026-11-05T13:50:00Z",
      "median_bound": "2026-11-05T14:50:00Z",
      "confirmations": 20,
      "cumulative_work": "40"
    },
    "registry": {
      "chain_id": "noortrace-2124-dev",
      "entries": [
        {
          "role": "inscription",
          "block_number": 16648,
          "block_hash": "0x73f5b9980d64ce2b8c63d20d3590281cf09eec86a980fe4293eca4157fcc2da2",
          "block_time": "2026-10-22T22:20:38Z",
          "transaction_index": 0,
          "transaction_hash_declared": "0x932ae471728698ae648a109858081ccfadbf20e472bd85cdc47115550dc85158",
          "emitter": "0xbec49fa140acaa83533fb00a2bb19bddd0290f25",
          "event": {
            "name": "RecorderRegistered",
            "orgId": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
            "chainKey": "0xaa2a59656361352e96ef2eed355316ef8b29dab7",
            "journalId": "0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164",
            "ed25519PubKey": "0xe2116fdce7f27ff208971b6c821f9691a4a9a29bc407224eaf0c4b60c1174045",
            "publisher": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
          }
        },
        {
          "role": "inscription",
          "block_number": 16652,
          "block_hash": "0x73483f231f12206f373d70201b0be12ec5610f14ebf7745a64e2e19c18f7f27d",
          "block_time": "2026-10-22T22:20:41Z",
          "transaction_index": 0,
          "transaction_hash_declared": "0x158850e1aae6d6a6eb7125387c581d580886135a7fafbe871e4185b66beea062",
          "emitter": "0xbec49fa140acaa83533fb00a2bb19bddd0290f25",
          "event": {
            "name": "RecorderRegistered",
            "orgId": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
            "chainKey": "0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49",
            "journalId": "0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164",
            "ed25519PubKey": "0xfd08757fa4798c3c8757bbf5a0db49580cbcb80075ddb30f13f881b0f47aacb3",
            "publisher": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
          }
        },
        {
          "role": "ancre",
          "block_number": 16660,
          "block_hash": "0x1e371008e09681b8a3d5a1b5515f1271bafbd418950488692608f2c500b861ee",
          "block_time": "2026-10-22T22:20:49Z",
          "transaction_index": 0,
          "transaction_hash_declared": "0x70edd263160e4fcd6c6887ac21daf4556720ef662facdf9bb12292366f120779",
          "emitter": "0xf4b146fba71f41e0592668ffbf264f1d186b2ca8",
          "event": {
            "name": "Anchored",
            "fingerprint": "0x3690909bba236fc912813a9bfe222ea7cc9606f707b9b1b756a719c8802af8f6",
            "issuer": "0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49",
            "docType": "0x2970f32daf26845541b559f8505ddade17ab51994fab81cbfe0dbd81ab9671ee"
          }
        },
        {
          "role": "cloture",
          "block_number": 16668,
          "block_hash": "0xe59edea93690470f375dc54ef19cb6c69d1ed5e916bdd7a5f810e10f4e375d3e",
          "block_time": "2026-10-22T22:20:56Z",
          "transaction_index": 0,
          "transaction_hash_declared": "0xd9fb0d69567fa4f5ecbf51179198fa02f30524a3275678405cfc11307374bbc0",
          "emitter": "0x4ee6ecad1c2dae9f525404de8555724e3c35d07b",
          "event": {
            "name": "PeriodSubmitted",
            "id": 5,
            "periodHash": "0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914",
            "orgId": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
            "journalId": "0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164",
            "root": "0xb16c288f2864e5e311646bc4af84e2752f0fe1f71266841ce65ddb28fa21298b",
            "periodStart": 1793869200,
            "periodEnd": 1793872800,
            "firstSeq": 1,
            "lastSeq": 9,
            "version": 0,
            "publisher": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            "uri": "",
            "publishedAt": 1792707656
          }
        }
      ],
      "certificates": [
        {
          "height": 16648,
          "valset_hash": "0xa47d27f6d6b0231de99fb6b587c266ef2ec50ba94a9976506c6ff98f9968b751",
          "set_source": "validators.json du réseau de développement, clés publiques seulement",
          "set_size": 4,
          "quorum": 3,
          "signers": ["v1", "v3", "v4"]
        },
        {
          "height": 16652,
          "valset_hash": "0xa47d27f6d6b0231de99fb6b587c266ef2ec50ba94a9976506c6ff98f9968b751",
          "set_source": "validators.json du réseau de développement, clés publiques seulement",
          "set_size": 4,
          "quorum": 3,
          "signers": ["v1", "v3", "v4"]
        },
        {
          "height": 16660,
          "valset_hash": "0xa47d27f6d6b0231de99fb6b587c266ef2ec50ba94a9976506c6ff98f9968b751",
          "set_source": "validators.json du réseau de développement, clés publiques seulement",
          "set_size": 4,
          "quorum": 3,
          "signers": ["v1", "v3", "v4"]
        },
        {
          "height": 16668,
          "valset_hash": "0xa47d27f6d6b0231de99fb6b587c266ef2ec50ba94a9976506c6ff98f9968b751",
          "set_source": "validators.json du réseau de développement, clés publiques seulement",
          "set_size": 4,
          "quorum": 3,
          "signers": ["v1", "v3", "v4"]
        }
      ]
    },
    "checkpoint": null,
    "perimeter": null
  },
  "verdict": "incomplet",
  "exit_code": 3,
  "incomplete_reasons": ["piece_essai"],
  "statement": {
    "fr": "L'événement seq 7 (hachage 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14) du journal 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164 de l'organisation 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab est bien formé, chaîné à ses voisins seq 6 et 8 et inclus dans la période du 2026-11-05T09:00:00Z au 2026-11-05T10:00:00Z close par le manifeste 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 ; l'événement est signé par la clé d'enregistreur rec-test-01 (pièce d'essai, sans valeur de preuve hors des essais) et le manifeste par la clé rec-test-02 (pièce d'essai, sans valeur de preuve hors des essais), clés fournies par le fichier d'ancres ; l'événement porte l'approbation de la demande 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d (ticket apr-2201), signée par 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 (pièce d'essai, sans valeur de preuve hors des essais) et 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc (pièce d'essai, sans valeur de preuve hors des essais) (2 signatures, seuil de 2 sur 3 du jeu déclaré par le dossier) ; selon AC de test CT-6 (pièce d'essai, sans valeur de preuve hors des essais) (unité TSA de test CT-6), le manifeste d'empreinte 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 existait au plus tard le 2026-11-05T10:00:06Z UTC ; le manifeste d'empreinte 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 existait avant la création du bloc Bitcoin 1001 (0x474467b4a5679ac228b840b99c9943f84f1c439537db877bac325061ac7d3026, réseau regtest), sous 20 blocs dont le travail se rattache au point de contrôle 1000 du réviseur ; heure inscrite par le mineur : 2026-11-05T13:50:00Z UTC, précision non garantie par le protocole ; borne sous hypothèse : 2026-11-05T14:50:00Z UTC (réseau d'essai, sans valeur de preuve hors des essais) ; sur le registre noortrace-2124-dev (pièce d'essai, sans valeur de preuve hors des essais), la clôture de cette période (organisation 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab, journal 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164) figure au bloc 16668 (heure déclarée par le bloc : 2026-10-22T22:20:56Z UTC), émise par le contrat PeriodRegistry 0x4ee6ecad1c2dae9f525404de8555724e3c35d07b, et son ancre 0x3690909bba236fc912813a9bfe222ea7cc9606f707b9b1b756a719c8802af8f6 au bloc 16660 (heure déclarée 2026-10-22T22:20:49Z UTC), émise par AttestationRegistry 0xf4b146fba71f41e0592668ffbf264f1d186b2ca8 pour l'émetteur 0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49, clé de chaîne inscrite au bloc 16652 pour la clé d'enregistreur rec-test-02 (pièce d'essai, sans valeur de preuve hors des essais), que le réviseur tient pour la clé de chaîne de rec-test-02 (pièce d'essai, sans valeur de preuve hors des essais) ; chacun de ces blocs est signé par 3 des 4 validateurs du jeu 0xa47d27f6d6b0231de99fb6b587c266ef2ec50ba94a9976506c6ff98f9968b751 que le réviseur déclare (validators.json du réseau de développement, clés publiques seulement).",
    "en": "Event seq 7 (hash 0x52030a580c0532eeae4a27f821c13a242b213d3732bf83663dd177130db3bd14) of journal 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164 of organisation 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab is well-formed, chained to its neighbours seq 6 and 8 and included in the period from 2026-11-05T09:00:00Z to 2026-11-05T10:00:00Z closed by manifest 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914; the event is signed by recorder key rec-test-01 (test piece, no evidential value outside tests) and the manifest by key rec-test-02 (test piece, no evidential value outside tests), keys given by the anchors file; the event carries the approval of request 0x22a54600beeb4674976033c5a21740dfe45a1886ff1f69082b5c18141efd122d (ticket apr-2201), signed by 0x70997970c51812dc3a010c7d01b50e0d17dc79c8 (test piece, no evidential value outside tests) and 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc (test piece, no evidential value outside tests) (2 signatures, threshold 2 of 3 of the set declared by the dossier); according to AC de test CT-6 (test piece, no evidential value outside tests) (unit TSA de test CT-6), the manifest with digest 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 existed no later than 2026-11-05T10:00:06Z UTC; the manifest with digest 0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914 existed before Bitcoin block 1001 (0x474467b4a5679ac228b840b99c9943f84f1c439537db877bac325061ac7d3026, regtest network) was created, under 20 blocks whose work connects to the reviewer's checkpoint 1000; time written by the miner: 2026-11-05T13:50:00Z UTC, accuracy not guaranteed by the protocol; bound under assumption: 2026-11-05T14:50:00Z UTC (test network, no evidential value outside tests); on registry noortrace-2124-dev (test piece, no evidential value outside tests), the closing of this period (organisation 0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab, journal 0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164) is in block 16668 (time declared by the block: 2026-10-22T22:20:56Z UTC), emitted by contract PeriodRegistry 0x4ee6ecad1c2dae9f525404de8555724e3c35d07b, and its anchor 0x3690909bba236fc912813a9bfe222ea7cc9606f707b9b1b756a719c8802af8f6 in block 16660 (declared time 2026-10-22T22:20:49Z UTC), emitted by AttestationRegistry 0xf4b146fba71f41e0592668ffbf264f1d186b2ca8 for issuer 0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49, chain key registered in block 16652 for recorder key rec-test-02 (test piece, no evidential value outside tests), which the reviewer holds as the chain key of rec-test-02 (test piece, no evidential value outside tests); each of these blocks is signed by 3 of the 4 validators of set 0xa47d27f6d6b0231de99fb6b587c266ef2ec50ba94a9976506c6ff98f9968b751 declared by the reviewer (validators.json du réseau de développement, clés publiques seulement)."
  },
  "bound": null
}
```

Exemple de `facts.checkpoint` (révision 0.2) pour le dossier de référence de
CT-1 §11.2 (événement seq 4 de l'exemple de référence, `ts`
2026-11-03T13:52:41.090Z ; point `K2`, `tree_size` 4 ; jeton de l'autorité de
test de CT-6 sur `checkpointHash`, `genTime` 2026-11-03T13:53:02Z, précision
1 s, numéro de série 1001 ; ancres registre et OpenTimestamps nulles), vérifié
avec `spec/vecteurs/ct-6/ancres/ancres-test.json`, dont les `recorders` ne
nomment pas ce journal (provenance `dossier`) : fragment conforme à
`#/$defs/faits_point_de_controle` du schéma du rapport. `rewrite_window_ms` =
13:53:03.000 − 13:52:41.090 = 21 910 ms : la fenêtre de réécriture de cet
événement, bornée par le jeton du point.

<!-- schema: rapport-verification#/$defs/faits_point_de_controle -->
```json
{
  "tree_size": 4,
  "last_seq": 4,
  "leaf_index": 3,
  "checkpoint_ts": "2026-11-03T13:53:00.000Z",
  "checkpoint_hash": "0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff",
  "key_id": "rec-test-01",
  "key_source": "dossier",
  "consistency": { "first_size": 4, "second_size": 5, "path_length": 1 },
  "last_hash_checked": true,
  "timestamp": {
    "authority": "AC de test CT-6",
    "tsu_certificate_sha256": "0x0059fa87b4b02432ab3c2cbedbabaefe0e4b4839352921385c6fb1df1035c3a9",
    "tsu_subject_cn": "TSA de test CT-6",
    "gen_time": "2026-11-03T13:53:02Z",
    "accuracy": { "seconds": 1, "millis": null, "micros": null },
    "upper_bound": "2026-11-03T13:53:03Z",
    "policy": "1.3.6.1.4.1.99999.1.1",
    "serial_number": "0x3e9",
    "digest_algorithm": "sha256",
    "signature_algorithm": "sha256WithRSAEncryption",
    "key_bits": 3072,
    "qualified_claim": false,
    "qualified": null,
    "revocation": [
      { "certificate_sha256": "0x0059fa87b4b02432ab3c2cbedbabaefe0e4b4839352921385c6fb1df1035c3a9", "evidence": "crl", "issued_at": "2026-11-06T00:00:00Z" }
    ]
  },
  "bitcoin": null,
  "registry": null,
  "rewrite_window_end": "2026-11-03T13:53:03Z",
  "rewrite_window_ms": 21910
}
```

Le fragment FK de ce dossier serait : « ; l'événement est couvert par le point
de contrôle du journal de taille 4 de sa période (empreinte
0x6a8e035ab9b90937a5b0d41118567c952f3ce49c895b81636ab70b516253e6ff, signé par
la clé d'enregistreur rec-test-01, déclarée par le dossier), préfixe prouvé de
ce manifeste, horodaté au plus tard le 2026-11-03T13:53:03Z UTC selon AC de
test CT-6 (unité TSA de test CT-6) ; une réécriture postérieure à cet instant
serait détectée » (EX-6.16).

Rapport d'erreur d'un répertoire sans `dossier.json` (code 2) :

<!-- schema: rapport-verification -->
```json
{
  "format": "noortrace/rapport-verification",
  "version": 0,
  "verifier": {
    "name": "scripts/verify/dossier.mjs",
    "implementation": "reference_javascript",
    "version": "0.1.0",
    "runtime": "node v22.22.0",
    "schemas": [
      { "id": "https://noortrace.example/schemas/v0/evenement.schema.json", "sha256": "0xcd2efffae72ebe2d00459ac643785415ad25d138325681aca6127a0a2fa0393f" },
      { "id": "https://noortrace.example/schemas/v0/manifeste.schema.json", "sha256": "0x1341dd18b1cc4b570c13ed4010228b13b78d1582292ea7ecba0ce1ac7a462bf2" },
      { "id": "https://noortrace.example/schemas/v0/dossier.schema.json", "sha256": "0x124933825aae2b39e473ff186c1eefdd40dd3ba25fcc3519468b0341f544b63f" },
      { "id": "https://noortrace.example/schemas/v0/point-de-controle.schema.json", "sha256": "0x7c40a7edba0d099f71506ea67e790b5d05f5a4f82113156ae9c83baffb4f69f2" },
      { "id": "https://noortrace.example/schemas/v0/attestation-perimetre.schema.json", "sha256": "0xbe912c582c9f580cc21fe0144d370c36e94739dcd060d6d1b7b6f28b2d7ec86d" },
      { "id": "https://noortrace.example/schemas/v0/registre.schema.json", "sha256": "0x5944ff946b06d718d0741b149d7cc43b1fb5793b4df005497ccfb65861c21e54" },
      { "id": "https://noortrace.example/schemas/v0/validateurs.schema.json", "sha256": "0xaab2d7fccaf9279c7ba82e48a7211f45ac69193708877dcfd96e83e7c6623aa9" },
      { "id": "https://noortrace.example/schemas/v0/ancres-confiance.schema.json", "sha256": "0x10c26cbb9b99d191f51f9668bdd89f16dc035e7d938798f203850c50fc025831" },
      { "id": "https://noortrace.example/schemas/v0/entetes-bitcoin.schema.json", "sha256": "0x77e991e484add0e308291578d8576c28a4264b5d2b2ae2c06b6832b470b6308c" },
      { "id": "https://noortrace.example/schemas/v0/rapport-verification.schema.json", "sha256": "0x8402162e1cab1729021c23934d1afb62c1f8d3732344945fb189b0142fccc8a4" }
    ]
  },
  "language": "fr",
  "inputs": {
    "dossier": {
      "path": "/home/reviseur/dossiers/vide",
      "index_sha256": null
    },
    "anchors": null,
    "bitcoin_headers": null,
    "second_manifest": null,
    "pieces": null,
    "required_controls": []
  },
  "verdict": null,
  "exit_code": 2,
  "error": {
    "kind": "dossier_illisible",
    "message": "dossier.json absent : le répertoire n'est pas un dossier de preuve",
    "check": null
  }
}
```

Validation d'un rapport :

```bash
npx --yes ajv-cli@5 validate --spec=draft2020 --strict=true \
  -s spec/schemas/rapport-verification-v0.schema.json -d rapport.json
```

## 9. Contrôle 4 : jeton d'horodatage RFC 3161

### 9.1 Ce qui est horodaté : `periodHash`

Les trois ancres d'une période (contrôles 4, 5 et 8) portent sur une seule
valeur, `periodHash` = SHA-256(`P_M` ‖ `C_M`) de CT-1 §10.2. La donnée
horodatée est la suite d'octets `P_M ‖ C_M`, le **manifeste préfixé** ; sa
seule empreinte est `periodHash`.

**EX-9.1** Le `messageImprint` du jeton DOIT désigner l'algorithme SHA-256, et
son `hashedMessage` DOIT être `periodHash`. Le vérificateur recalcule
`periodHash` depuis `manifeste.json` selon CT-1 §10.2 ; il ne le lit jamais
dans `manifeste.sig`, dans `dossier.json` ni dans une autre partie.

Justification. Le manifeste engage la racine `R`, les bornes de la période
(`period_start`, `period_end`, `first_seq`, `last_seq`, `count`), la continuité
avec la période précédente (`prev_period_hash`), le journal (`org_id`,
`journal_id`) et la clé qui le signe (`recorder_key_id`). Horodater `R` seul
n'engage que `R` : deux périodes aux événements identiques ont la même racine,
toute période vide a la racine nulle (CT-1 §9.2), et rien ne relie alors
l'horodatage à un journal ni à des bornes. `PeriodRegistry` enregistre déjà
`periodHash`, et l'ancre d'`AttestationRegistry` est
`anchorFingerprint = keccak256(org_id ‖ journal_id ‖ periodHash)` (CT-1
§10.4) : une même valeur relie les trois ancres. Le manifeste porte un nonce
frais (CT-1 §10.1), donc deux manifestes, même de périodes aux événements
identiques, n'ont jamais la même empreinte, et un observateur ne peut pas
déduire de leurs jetons qu'ils portent sur la même donnée ; seuls des jetons
obtenus sur un même manifeste partagent l'empreinte (R1 F1.23, RFC 3161 §4
point 5, https://www.rfc-editor.org/rfc/rfc3161.txt). La TSA ne reçoit que
ces 32 octets et ne les examine pas (R1 F1.17, RFC 3161 §2.1).
L'architecture écrivait « SHA-256 de la racine » ; elle a été alignée
(section 16), comme CT-1 §11.2, §11.3 et §11.4, qui disent `periodHash`. En
cas d'écart, la règle de CT-6 prévaut.

Révision 0.2 : le jeton d'un point de contrôle du journal, embarqué dans
`points-de-controle.json`, porte de même l'empreinte de l'objet préfixé,
`checkpointHash` = SHA-256(`P_K` ‖ `C_K`) (CT-1 §10.6) ; la section 9.9 dit
comment K-7 le vérifie, avec les mêmes règles.

### 9.2 Le fichier `jeton-rfc3161.der`

**EX-9.2** La partie `jeton_rfc3161` contient exactement un `TimeStampToken`
(RFC 3161 §2.4.2 : un `ContentInfo` dont le contenu est un `SignedData`, R1
F1.04) encodé selon le profil de lecture de 9.3, et rien d'autre. Une réponse
`TimeStampResp` (R1 F1.01) n'est pas un jeton : le fichier qui en contient une
échoue à T-1. Motif : le statut de la réponse n'a plus d'objet une fois le
jeton extrait, et une seule forme admise fait un seul analyseur. `openssl ts
-reply -token_out` produit cette forme (R1 F6.02,
https://raw.githubusercontent.com/openssl/openssl/openssl-3.0.13/doc/man1/openssl-ts.pod.in).

**EX-9.3** Le fichier ne dépasse pas 64 Kio (EX-4.13) ; au-delà, il est
inexploitable et T-1 échoue.

### 9.3 Profil de lecture DER

**EX-9.4** Le vérificateur lit le jeton avec un lecteur DER borné : longueurs
définies sous forme minimale, numéros d'étiquette inférieurs à 31, `BOOLEAN`
codé `00` ou `ff`, `eContent` en `OCTET STRING` primitive, profondeur
d'imbrication au plus 32 (section 15), aucun octet après la fin d'une
structure qui n'en admet pas. Révision 0.9 (décision de la revue de sécurité
de l'étape 8) : dans tout le jeton (`certificates`, `crls`, `unsignedAttrs`
et paramètres d'algorithme compris) et dans le `TSTInfo` encapsulé, un type
universel est de la forme que X.690 lui donne (`SEQUENCE` et `SET`
construits, tout autre type universel primitif) ; un `BOOLEAN` tient sur un
octet `00` ou `ff` ; un `NULL` est de longueur nulle ; un `INTEGER` n'est pas
vide ; un `BIT STRING` porte au moins un octet, dont le premier, compte des
bits inutilisés, vaut 0 à 7, et 0 s'il est seul ; l'étiquette universelle 0
n'apparaît pas. Un jeton qui s'en écarte est inexploitable (T-1), que la
signature couvre ou non l'octet fautif ; ce sont les règles que la
bibliothèque de référence appliquait aux vecteurs figés, que le binaire et
le composant d'ancrage appliquent désormais aussi. Toute autre forme rend le
jeton inexploitable (T-1). Les règles de longueur et d'étiquette sont celles que `cryptobyte`
applique (R4 F5.05), et il a lu sans erreur un jeton qualifié réel (R4 F5.06) ;
la règle du `BOOLEAN` est celle du DER, qu'applique aussi `encoding/asn1`
(R4 F5.04).

Noms. Dans un `Name` d'un certificat ou d'une CRL (sujet, émetteur), du
jeton comme du fichier d'ancres, ainsi que dans `sid` et dans le champ `tsa`
de `TSTInfo`, une valeur `UTF8String` dont les octets ne sont pas de l'UTF-8
valide, ou une valeur `BMPString` de longueur impaire, rend l'objet
illisible : T-1 échoue pour le jeton ou l'un de ses certificats, et le
fichier d'ancres est inutilisable (N-1) pour l'un des siens. OpenSSL 3.0.13
refuse de lire un tel certificat et le jeton qui le porte (« invalid
utf8string », vecteur `t1-cn-utf8-invalide`, annexe A.8), et `crypto/x509` de
Go 1.24.7 le refuse aussi (`parseASN1String` et `parseName`,
`src/crypto/x509/parser.go`, lus). Une valeur d'un autre type de chaîne
(`UniversalString` par exemple) n'est pas décodée et ne rend pas l'objet
illisible : seul `tsu_subject_cn` peut en devenir `null` (EX-9.19).
`crypto/x509` refuse aussi un tel nom ; une implémentation en Go lit donc les
noms par sa propre relecture (EX-14.4).

**EX-9.21** Valeurs `DEFAULT` encodées (X.690 §11.5 interdit de les encoder) :
dans un certificat ou une CRL, du jeton comme du fichier d'ancres, un champ
`critical` d'extension encodé à `FALSE`, un champ `cA` de `basicConstraints`
encodé à `FALSE` et une `version` de certificat encodée à `v1` (`a0 03 02 01
00`) rendent l'objet illisible : T-1 échoue pour un certificat du jeton, et
le fichier d'ancres est inutilisable (N-1) pour l'un des siens. La même
règle vaut pour `ordering` encodé à `FALSE` dans `TSTInfo` (T-1). Deux
tolérances seulement, chacune signalée par AV-T-1 : `critical` encodé à
`FALSE` dans une extension de `TSTInfo` (EX-9.5), et `hashAlgorithm` encodé à
SHA-256 dans le premier `ESSCertIDv2` (valeur `DEFAULT` de RFC 5035 §4).
Motif : une seule lecture, la même pour toutes les implémentations ;
`crypto/x509` de Go accepte un `critical` encodé à `FALSE`, d'où la relecture
stricte qu'impose EX-14.4.

**EX-9.5** Tolérance dans `TSTInfo` (la première des deux que EX-9.21
admet ; la seconde porte sur `hashAlgorithm` dans le premier `ESSCertIDv2`) :
dans une `Extension` des `extensions` de `TSTInfo`, un champ `critical`
encodé explicitement à `FALSE` (`01 01 00`) est accepté et signalé par
l'avertissement AV-T-1. Un jeton qualifié réel (Sectigo) est ainsi encodé
alors que X.690 §11.5 interdit d'encoder une valeur `DEFAULT` (R1 F7.04,
F2.12) : un lecteur strict rejetterait un jeton valide.

**EX-9.6** Le vérificateur ne réencode jamais : les empreintes et les
signatures portent sur les octets tels que reçus (R1 F2.08, F2.09 ; RFC 5652
§5.4, https://www.rfc-editor.org/rfc/rfc5652.txt). Les propriétés DER qui ne
changent aucune valeur lue (ordre des `SET OF`, forme minimale des `INTEGER`)
ne sont pas contrôlées en version 0, y compris dans les CRL du fichier
d'ancres, lues par le même lecteur que celles du jeton : N-1 ne refuse pas un
fichier d'ancres pour une CRL dont un numéro de série n'est pas en forme
minimale, et T-10 la juge (révision 0.9) ; les valeurs `DEFAULT` encodées
suivent EX-9.21.

### 9.4 Identifiants

| Nom | OID | Source |
|---|---|---|
| `id-signedData` | 1.2.840.113549.1.7.2 | R1 F2.01 (RFC 5652 §5.1) |
| `id-ct-TSTInfo` | 1.2.840.113549.1.9.16.1.4 | R1 F1.04 (RFC 3161 §2.4.2) |
| attribut `content-type` | 1.2.840.113549.1.9.3 | R1 F2.10 (RFC 5652 §11.1) |
| attribut `message-digest` | 1.2.840.113549.1.9.4 | R1 F2.11 (RFC 5652 §11.2) |
| attribut `signingCertificate` (ESS v1) | 1.2.840.113549.1.9.16.2.12 | R1 F1.29 (RFC 2634 §5.4, https://www.rfc-editor.org/rfc/rfc2634.txt) |
| attribut `signingCertificateV2` | 1.2.840.113549.1.9.16.2.47 | R1 F1.27 (RFC 5035 §3, https://www.rfc-editor.org/rfc/rfc5035.txt) |
| SHA-256, SHA-384, SHA-512 | 2.16.840.1.101.3.4.2.1, …2.2, …2.3 | R1 F2.15 (RFC 5754 §2, https://www.rfc-editor.org/rfc/rfc5754.txt) |
| `rsaEncryption` | 1.2.840.113549.1.1.1 | R1 F2.14 (RFC 3370 §3.2, https://www.rfc-editor.org/rfc/rfc3370.txt) |
| `sha256WithRSAEncryption`, `sha384…`, `sha512…` | 1.2.840.113549.1.1.11, …1.12, …1.13 | RFC 5754 §3.2 |
| `id-RSASSA-PSS` | 1.2.840.113549.1.1.10 | RFC 4056 §2 (https://www.rfc-editor.org/rfc/rfc4056.txt) |
| `ecdsa-with-SHA256`, `…SHA384`, `…SHA512` | 1.2.840.10045.4.3.2, …3.3, …3.4 | RFC 5754 §3.3 |
| courbes P-256, P-384, P-521 | 1.2.840.10045.3.1.7, 1.3.132.0.34, 1.3.132.0.35 | octets `06 08 2a 86 48 ce 3d 03 01 07`, `06 05 2b 81 04 00 22`, `06 05 2b 81 04 00 23` rendus par `openssl ecparam -name <courbe> -outform DER` (OpenSSL 3.0.13) |
| `id-kp-timeStamping` | 1.3.6.1.5.5.7.3.8 | R1 F1.18 (RFC 3161 §2.3) |
| `qcStatements`, `esi4-qtstStatement-1` | 1.3.6.1.5.5.7.1.3, 0.4.0.19422.1.1 | R1 F3.11 (EN 319 422 annexe B, https://www.etsi.org/deliver/etsi_en/319400_319499/319422/01.01.01_60/en_319422v010101p.pdf) |
| `subjectKeyIdentifier`, `keyUsage`, `basicConstraints`, `extKeyUsage` | 2.5.29.14, 2.5.29.15, 2.5.29.19, 2.5.29.37 | RFC 5280 §4.2.1 (https://www.rfc-editor.org/rfc/rfc5280.txt, copie du digest R1) |
| `cRLReasons`, `deltaCRLIndicator`, `issuingDistributionPoint` | 2.5.29.21, 2.5.29.27, 2.5.29.28 | RFC 5280 §5.2, §5.3 |

### 9.5 Vérifications T-1 à T-11

| Id | Vérification | En anglais | Ancre nécessaire | Exécutée si |
|---|---|---|---|---|
| T-1 | Structure du jeton | token structure | non | partie présente |
| T-2 | Empreinte = `periodHash` | imprint = `periodHash` | non | T-1 réussie, `manifeste.json` exploitable (P-1) |
| T-3 | Attributs signés | signed attributes | non | T-1 réussie |
| T-4 | Certificat signataire identifié | signer certificate identified | non (révision 0.4 : `ancre_absente` seulement pour un jeton sans certificats vérifié sans aucune autorité d'horodatage, EX-9.10) | T-1 réussie |
| T-5 | Algorithmes admis | admitted algorithms | non | T-4 réussie |
| T-6 | Signature | signature | non | T-5 réussie |
| T-7 | Chemin de certification jusqu'à une autorité de l'ancre, à `genTime` | certification path to an anchor authority, at `genTime` | oui | T-4, T-6 et T-9 réussies |
| T-8 | Usage horodatage du certificat signataire | time-stamping usage of the signer certificate | non | T-4 réussie |
| T-9 | Contenu de `TSTInfo` | `TSTInfo` content | non | T-1 réussie ; pour la règle 3, quand `tsa` est un `directoryName`, aussi T-4 réussie, sinon T-9, si ses autres règles tiennent, est `non_execute` avec la raison qu'elle hérite de T-4 (EX-5.5, EX-9.15) |
| T-10 | Révocation | revocation | oui | T-7 réussie (donc T-6) |
| T-11 | Statut qualifié déclaré par l'ancre | qualified status declared by the anchor | oui | T-7 réussie |

Une vérification dont la condition « exécutée si » n'est pas remplie parce
qu'une vérification préalable a échoué est `non_execute`, raison
`prerequis_en_echec` (EX-5.5) ; le contrôle a déjà échoué. Si la vérification
préalable n'a pas été exécutée pour une raison admise, elle en reprend la
raison (EX-5.5). Une vérification qui exige une ancre absente est
`non_execute` avec la raison `ancre_absente`.
Sans fichier d'ancres, T-1 à T-3 s'exécutent quand même. T-4 aussi quand le
jeton porte des certificats (révision 0.4 : elle réussit ou échoue, EX-9.10),
et, si T-4 réussit, T-5, T-6 et T-8.
T-9 aussi, sauf quand `tsa` est un `directoryName` et que T-4 n'a pas
réussi : si ses autres règles tiennent, T-9 prend alors la raison qu'elle
hérite de T-4 (EX-9.15). Un jeton qui n'horodate pas ce manifeste échoue
sans qu'aucune ancre soit nécessaire.
T-7, T-10 et T-11 exigent T-6 réussie : sans signature vérifiée, `genTime`
n'est pas authentifié, et un chemin valide à cet instant ne prouverait rien.

**EX-9.7 (T-1, structure)** Le fichier est un `ContentInfo` dont
`contentType` = `id-signedData` et dont `content [0] EXPLICIT` est un
`SignedData` ; aucun octet ne suit le `ContentInfo`. Le `SignedData` a
`version` = 3 (R1 F2.02), un `encapContentInfo` dont `eContentType` =
`id-ct-TSTInfo` et dont `eContent` est présent, au plus 16 certificats dans
`certificates` (des `Certificate` X.509, rien d'autre), et exactement un
`SignerInfo` (R1 F1.05, F5.11). Le `SignerInfo` a `version` 1 avec `sid` =
`issuerAndSerialNumber`, ou `version` 3 avec `sid` = `subjectKeyIdentifier
[0]` (R1 F2.06), et porte `signedAttrs` (R1 F2.07). Les octets de valeur de
`eContent` sont un `TSTInfo` complet, sans octet en trop, dont `version` = 1
(R1 F1.06). Toute défaillance de lecture selon 9.3 met T-1 en échec.
Précision (révision 0.5) : la lecture selon 9.3 d'un `Certificate` comprend son
`SubjectPublicKeyInfo` — `AlgorithmIdentifier` et `BIT STRING` sans bit
inutilisé et, pour `rsaEncryption`, la `RSAPublicKey` (RFC 8017 : `SEQUENCE` de
deux `INTEGER`) que porte la `BIT STRING`, lue par le même lecteur — et les
valeurs des extensions que les vérifications emploient (`basicConstraints`,
`keyUsage`, `extKeyUsage`, `subjectKeyIdentifier`) : une longueur non minimale
ou une structure fausse en l'un de ces points rend le certificat illisible et
met T-1 en échec, non T-5 (clé « illisible ») ni T-8 (extension « illisible »).
OpenSSL 3.0.13 lit l'un et l'autre sans les refuser (vecteurs
`t1-cle-longueur-non-minimale`, `t1-extension-mal-formee`, A.3, A.8).
Révision 0.9 : dans un `TBSCertificate`, `issuerUniqueID`, `subjectUniqueID`
et `extensions` figurent chacun au plus une fois et dans l'ordre de RFC 5280
§4.1 ; tout autre élément rend le certificat illisible (T-1), du jeton comme
du fichier d'ancres (N-1).

**EX-9.8 (T-2, empreinte)** Dans `messageImprint`, `hashAlgorithm.algorithm`
= SHA-256 (2.16.840.1.101.3.4.2.1), paramètres absents ou `NULL` (`05 00`)
(R1 F2.15) ; les octets de valeur de `hashedMessage` sont exactement les 32
octets de `periodHash`. Toute autre valeur, longueur ou algorithme : échec.

**EX-9.9 (T-3, attributs signés)** Dans `signedAttrs`, chaque type d'attribut
figure au plus une fois et a exactement une valeur ; `content-type` est
présent et vaut `id-ct-TSTInfo` (R1 F2.09, F2.10) ; `message-digest` est
présent et ses octets égalent l'empreinte, par `SignerInfo.digestAlgorithm`,
des seuls octets de valeur de `eContent` (sans étiquette ni longueur, R1
F2.08, F2.11) ; `signingCertificate` ou `signingCertificateV2`, ou les deux,
sont présents (R1 F1.05, F1.26). T-3 calcule l'empreinte pour MD5, SHA-1,
SHA-224, SHA-256, SHA-384 et SHA-512, que T-5 admette la fonction ou non
(T-5 juge seule l'admission) ; pour tout autre `digestAlgorithm`, l'empreinte
n'est pas calculable et T-3 échoue.

**EX-9.10 (T-4, certificat signataire)** Les candidats sont les certificats du
champ `certificates` du jeton, puis ceux de l'ancre (`certificate` et
`intermediates` des autorités, section 12). Le certificat signataire `S` est
le candidat que désigne `sid` : `issuerAndSerialNumber` dont l'`issuer` égale
octet pour octet le `Name` émetteur du candidat et dont le numéro égale le
sien, ou `subjectKeyIdentifier` égal à la valeur de son extension 2.5.29.14.
Aucun candidat désigné (révision 0.4, cette règle remplace « Aucun candidat
désigné : `non_execute` (`ancre_absente`) ; le certificat n'est ni dans le
jeton ni dans l'ancre, et le réviseur peut l'y ajouter (`intermediates`) ») :

- si le fichier d'ancres porte au moins une autorité d'horodatage
  (`tsa_authorities` non vide), T-4 est `echoue` : le jeton désigne un
  signataire introuvable parmi ses propres certificats et ceux des ancres
  fournies ;
- sinon, si le champ `certificates` du jeton est présent, T-4 est `echoue` :
  RFC 3161 §2.4.1 n'admet ce champ que si la requête portait `certReq` vrai,
  et exige alors qu'il contienne le certificat de l'unité ; un jeton qui
  porte des certificats sans celui que désigne son `sid` est mal formé, quelles
  que soient les ancres ;
- sinon (jeton sans `certificates`, et aucune autorité d'horodatage : fichier
  d'ancres absent ou `tsa_authorities` vide), T-4 est `non_execute`,
  `ancre_absente` : rien ne permet d'identifier le signataire, comme rien ne
  permettrait T-7 ; c'est la seule absence légitime.

Le `detail` d'un échec nomme le `sid` (émetteur et numéro, ou identifiant de
clé) et le nombre de candidats examinés, ceux du jeton et ceux des ancres, et
indique au réviseur qu'il peut ajouter le certificat de l'unité à ses
`intermediates` s'il le tient pour authentique. Quand T-4 échoue ainsi :
T-5, T-6, T-7, T-8, T-10 et T-11 sont `non_execute`, `prerequis_en_echec`
(EX-5.5) ; T-9 juge ses règles 1, 2, 4 et 5, et, si elles tiennent et que
`tsa` est un `directoryName`, est `non_execute`, `prerequis_en_echec`
(EX-9.15) ; T-2 et T-3 s'exécutent ; le contrôle 4 est `echoue` (EX-9.18), le
verdict `invalide`, code 1, avec ou sans `--exiger`. K-7 applique la même
règle au jeton du point (EX-9.22) et échoue de même. Motif : un `sid` qui ne
désigne rien soustrayait le jeton à T-5, T-6 et T-7 ; un exportateur pouvait
ainsi remplacer le jeton par un faux, dont seuls l'empreinte et les attributs
signés étaient contrôlés, et obtenir un verdict `valide` borné (contrôle 4
`non_execute`, `ancre_absente`), sauf avec `--exiger 4`. Une falsification ne
doit jamais passer pour une absence (EX-6.6). Ce cas est publié par EX-A.22 et
EX-A.23. Plusieurs candidats distincts désignés : `echoue`. Puis,
pour `S` :

1. si `signingCertificate` est présent, le `certHash` de son premier
   `ESSCertID` égale SHA-1 du DER complet de `S` (R1 F1.29) ;
2. si `signingCertificateV2` est présent, le `certHash` de son premier
   `ESSCertIDv2` égale l'empreinte du DER complet de `S` par son
   `hashAlgorithm` (SHA-256 s'il est absent ; errata 2364 de RFC 5035 : la
   fonction est celle de `hashAlgorithm`, R1 F1.27, F1.28) ;
3. `issuerSerial`, s'il est présent dans ce premier identifiant, porte un
   `directoryName` égal octet pour octet à l'émetteur de `S` et le numéro de
   `S`.

Une règle non satisfaite : `echoue` ; une empreinte qui ne correspond pas au
certificat qui vérifie la signature rend celle-ci invalide (RFC 5035,
R1 F1.27). SHA-1 n'est admis qu'ici, comme identifiant de certificat : le
jeton qualifié réel de Sectigo ne porte que `signingCertificate` en SHA-1
(R1 F7.03).

**EX-9.11 (T-5, algorithmes)** Sont admis :

| Élément | Admis | Refusé (`echoue`) | Hors version 0 (`non_execute`, `hors_perimetre_version`) |
|---|---|---|---|
| `SignerInfo.digestAlgorithm` | SHA-256, SHA-384, SHA-512, paramètres absents ou `NULL` | toute autre fonction, dont SHA-1 et MD5 | — |
| `SignerInfo.signatureAlgorithm` | `rsaEncryption` (paramètres `NULL` ou absents) ; `sha256/384/512WithRSAEncryption` dont la fonction égale `digestAlgorithm` ; `id-RSASSA-PSS` dont `hashAlgorithm` égale `digestAlgorithm` (RFC 4056 §3) et dont `maskGenAlgorithm` est MGF1 avec la même fonction, `trailerField` = 1 (choix de cette spécification), et (révision 0.9) la longueur du sel de la signature égale `saltLength` déclarée (20 par défaut), 0 compris : un sel d'une autre longueur fait échouer T-6 ; `ecdsa-with-SHA256/384/512` dont la fonction égale `digestAlgorithm` | une signature RSA ou ECDSA sur SHA-1 ou MD5 ; des paramètres contraires à la colonne de gauche ; (révision 0.4) tout algorithme autre que ceux de la colonne de gauche quand la clé de `S` est admise, et tout algorithme de la colonne de gauche quand elle ne l'est pas (EX-9.24, cas 1) | DSA, EdDSA, SLH-DSA, XMSS, LMS, tout autre identifiant, seulement sous une clé de `S` elle-même hors de la version 0 et dans le cas 2 d'EX-9.24 (révision 0.4) |
| Clé publique de `S` | RSA de module de 2048 à 8192 bits et d'exposant public impair de 3 à 2³¹ − 1 (révision 0.4, EX-9.23) ; ECDSA sur P-256, P-384 ou P-521 | RSA de moins de 2048 bits ; RSA de plus de 8192 bits ou d'exposant hors de 3 à 2³¹ − 1, ou pair (révision 0.4, EX-9.23) ; (révision 0.4) toute autre courbe ou type de clé hors du cas 2 d'EX-9.24 | toute autre courbe ou type de clé, dans le cas 2 d'EX-9.24 seulement (révision 0.4) |

`rsaEncryption` est admis parce que les implémentations CMS DOIVENT
l'accepter (R1 F2.14) et que le jeton qualifié réel de Sectigo et
`openssl ts` l'emploient (R1 F6.09, F7.03) ; RSASSA-PSS parce que le
certificat d'une AC d'horodatage reconnue, « Swisscom TSS CA 4 » de la liste
suisse, est signé en RSASSA-PSS (R1 F7.09), ce que la règle 3 de T-7 doit
admettre ; aucun jeton signé en PSS n'a été observé. ETSI TS 119 312 V2.1.1
exige des vérificateurs de jetons DSA, EdDSA, SLH-DSA, XMSS et LMS (R1 F3.06) :
la version 0 ne les couvre pas (section 17). Le seuil de 2048 bits est un
choix de cette spécification ; TS 119 312 fixe pour RSA de 1 900 à moins de
3 000 bits la fin de l'émission de nouveaux certificats après le 2026-12-31
et, pour ceux émis avant, une fin de validité au plus tard le 2028-12-31 (R1
F3.07) : règles d'émission, non de vérification. Le rapport porte
l'algorithme et la taille de clé.

**EX-9.23 (borne haute des clés RSA ; révision 0.4)** Une clé publique RSA
n'est admise que si son module a de 2048 à 8192 bits (bornes incluses ;
taille = nombre de bits du module, sans zéro de tête) et son exposant public
`e` est impair et compris entre 3 et 2³¹ − 1. La règle vaut pour toute clé
RSA sous laquelle le vérificateur vérifierait une signature : la clé de `S`
(T-5), la clé d'un certificat du chemin et celle de l'autorité `A` pour la
signature de `cᵢ` (« algorithme admis par T-5 », règle 3 de T-7, clé de
l'émetteur comprise), la clé qui vérifierait une CRL (règle 1 de T-10). Elle
se contrôle sur la clé, avant tout calcul : aucune exponentiation n'est faite
sous une clé refusée. Statut : clé de `S` hors bornes, T-5 `echoue` (détail
« clé RSA de N bits, au-delà de 8192 (EX-9.23) » ou « exposant public hors de
3 à 2³¹ − 1 (EX-9.23) ») et T-6 `non_execute`, `prerequis_en_echec` ; clé d'un
certificat du chemin ou de `A` hors bornes, la signature correspondante ne
compte pas, et T-7 échoue si aucun autre chemin ne satisfait ses règles ; CRL
dont la clé de vérification est hors bornes, écartée (AV-T-3). Jamais
`hors_perimetre_version` : une clé démesurée n'est pas une construction que
la version 0 ne sait pas lire, et une raison admise laisserait un faux jeton
passer pour une absence. K-7 applique la même règle (EX-9.22).

Justification de la borne. Pratiques publiques : aucune autorité
d'horodatage ni autorité de certification observée n'emploie de clé RSA de
plus de 4096 bits. Le magasin de racines de Mozilla (paquet `ca-certificates`
20260601 d'Ubuntu 24.04, tiré de `certdata.txt` de NSS) porte 85 racines RSA,
26 de 2048 bits et 59 de 4096 bits, aucune au-delà ; les jetons servis le
2026-11-03 par les services publics d'horodatage de DigiCert et de Sectigo
sont signés par des unités RSA de 4096 bits, sous des chaînes RSA de 4096
bits, et celui de FreeTSA par une unité ECDSA P-384 sous une racine RSA de
4096 bits ; l'unité Swisscom de CT-5 est RSA 3072 (CT-5 R1-F22). La borne de
8192 bits en double la plus grande taille observée ; c'est aussi la borne que
`crypto/tls` de Go applique depuis 2023 aux certificats, pour la même raison
de coût (`defaultMaxRSAKeySize` ; avis GO-2023-1987, CVE-2023-29409, dont
l'enquête sur les clés RSA de confiance publique n'a trouvé que trois
certificats en circulation au-delà de 8192 bits, tous de test). Coût mesuré
(annexe B.7) :
une vérification RSA de 8192 bits coûte au binaire Go 1,05 ms avec `e` =
65537 et 2,64 ms avec `e` = 2³¹ − 1 ; un jeton de 64 Kio en porte au plus 16
certificats, soit au plus 16 × 16 + 1 = 257 vérifications sous des clés de
l'exportateur (T-6 et chemins de T-7), moins de 0,7 s par jeton et 1,4 s par
dossier avec le jeton d'un point (K-7). Sans borne, une clé de 16 384 bits
coûte 10,5 ms et une de 65 536 bits 167 ms par vérification, et
l'implémentation de référence (OpenSSL) et le binaire Go divergent :
`node:crypto` refuse sans calcul un module de plus de 16 384 bits
(`OPENSSL_RSA_MAX_MODULUS_BITS`), et accepte un exposant aussi grand que le
module jusqu'à 3072 bits (7 ms par vérification), alors que Go vérifie tout
module et refuse `e` > 2³¹ − 1. L'exposant est borné comme Go le borne ;
qu'il soit impair et au moins 3 suit RFC 8017 §3.1 (`e` premier avec λ(n)).

**EX-9.24 (clé ou algorithme hors de la version 0 ; révision 0.4)** Le
membre `signatureAlgorithm` de `SignerInfo` n'est pas couvert par la
signature : n'importe qui peut le récrire. En version 0.3, un jeton dont cet
identifiant avait été remplacé par un identifiant inconnu, sous la clé RSA
authentique de l'unité et avec une signature quelconque, rendait T-5 à T-7,
T-10 et T-11 `non_execute` (`hors_perimetre_version`), le contrôle 4
`non_execute` pour une raison admise et le dossier `valide`, code 0, dans
les deux implémentations (essai, annexe B.7) : une falsification passait pour
un hors-périmètre. Règle, appliquée par T-5 quand `digestAlgorithm` est admis
(sinon T-5 échoue par la table d'EX-9.11) :

1. **Clé et algorithme qui ne vont pas ensemble.** Si la clé de `S` est
   admise (RSA dans les bornes d'EX-9.23, ECDSA sur P-256, P-384 ou P-521)
   et que `signatureAlgorithm` n'est pas l'un des algorithmes admis pour ce
   type de clé, ou si `signatureAlgorithm` est un algorithme admis et que la
   clé de `S` ne l'est pas : T-5 `echoue`, avec ou sans fichier d'ancres.
   Une autorité réelle qui tient une clé RSA ou ECDSA signe avec un
   algorithme admis ; seul un jeton altéré déclare autre chose.
2. **Clé d'un type que la version 0 ne vérifie pas, avec une autorité
   d'horodatage fournie.** Si la clé de `S` est d'un type ou d'une courbe
   hors de la version 0 (Ed25519, Ed448, DSA, courbe autre que P-256, P-384,
   P-521, SLH-DSA, ML-DSA…), que `signatureAlgorithm` n'est pas admis, et
   que le fichier d'ancres porte au moins une autorité d'horodatage, T-5
   cherche un **rattachement** : une suite `S = c₀, …, cₙ` et une autorité
   `A` qui satisfont les règles 1 à 7 d'EX-9.13 (signatures des certificats
   sous des algorithmes et des clés admis, EX-9.23 compris ; dates comparées
   au `genTime` déclaré par le jeton, que rien n'authentifie ; contraintes ;
   politique), avec le choix déterministe d'EX-9.13. Un `genTime` qui n'est pas
   un instant lisible (règle 1 d'EX-9.15) ne satisfait pas la règle 4 : aucun
   rattachement, T-5 échoue (en plus de T-9). Rattachement trouvé :
   T-5 `non_execute`, `hors_perimetre_version`, raison admise ; aucun
   rattachement : T-5 `echoue`. Le rattachement établit seulement que `S`
   est un certificat émis sous une autorité que le réviseur accepte : il ne
   prouve ni que le jeton vient de cette unité, ni aucune date.
3. **Même clé, sans autorité d'horodatage** (fichier d'ancres absent ou
   `tsa_authorities` vide) : T-5 `non_execute`, `ancre_absente`, comme le
   cas 3 d'EX-9.10 : sans ancre, aucun jeton n'est vérifiable jusqu'au bout,
   et le jeton altéré n'obtient rien qu'un jeton authentique sans ancre
   n'obtienne.

Statuts. Cas 1, et cas 2 sans rattachement : T-1 à T-4 selon leurs règles,
T-5 `echoue`, T-6, T-7, T-10 et T-11 `non_execute` (`prerequis_en_echec`),
T-8 et T-9 exécutées ; contrôle 4 `echoue` ; verdict `invalide`, code 1, avec
ou sans `--exiger 4`. Cas 2 avec rattachement : T-5, puis T-6, T-7, T-10 et
T-11 `non_execute` (`hors_perimetre_version`, EX-5.5), T-8 et T-9 exécutées ;
contrôle 4 `non_execute` (`hors_perimetre_version`) si aucune de ses
vérifications n'échoue ; code 0 si rien d'autre n'échoue, code 3 avec
`--exiger 4`. Cas 3 : mêmes statuts avec la raison `ancre_absente`, code 0,
code 3 avec `--exiger 4`. K-7 suit la même règle sur le jeton du point
(EX-9.22). Complément du 2026-11-23 : ces codes 0 supposent un dossier sans
pièce d'essai ; les vecteurs qui les illustrent en portent, et rendent 3
(EX-6.26).

Ce que disent le rapport et l'énoncé dans le cas 2 avec rattachement, pour
qu'aucun lecteur ne croie l'horodatage vérifié : `detail` de T-5 « clé
<type> et algorithme <OID> hors de la version 0 : signature du jeton non
vérifiée ; certificat de l'unité rattaché à l'autorité <nom> ; aucune date
n'est établie » (en anglais « <type> key and algorithm <OID> outside version
0: token signature not verified; unit certificate attached to authority
<name>; no time is established ») ; `summary` du contrôle 4 « signature hors
de la version 0, non vérifiée : aucune date établie » (« signature outside
version 0, not verified: no time established ») ; `anchors_used` du contrôle
4 vide ; `facts.timestamp` nul (EX-6.13) ; l'énoncé ne porte aucune
proposition du contrôle 4 (EX-9.20) et sa fin dit, par F7, que le dossier ne
prouve rien sur la date de l'événement par le contrôle 4 ; la borne nomme
« contrôle 4 non exécuté (hors_perimetre_version) » (EX-6.12). Un dossier
dont l'unité signe avec un algorithme que la version 0 ne vérifie pas est
donc, au mieux, « valide » comme un dossier sans jeton : il ne prouve aucune
date, et le dit. Vecteurs : EX-A.22, EX-A.23.

**EX-9.12 (T-6, signature)** La signature de `SignerInfo` est vérifiée sous la
clé publique de `S` sur les octets DER de `signedAttrs` tels que reçus, dont
le premier octet `a0` (étiquette `[0] IMPLICIT`) est remplacé par `31`
(étiquette `SET OF`) (R1 F2.08 ; vérifié sur un jeton de test et sur le jeton
qualifié de Sectigo, R1 F2.17). RSA PKCS #1 v1.5 : la valeur a la longueur du
module ; ECDSA : la valeur est la structure DER `SEQUENCE { r, s }`. Échec de
vérification : `echoue`.

**EX-9.13 (T-7, chemin à `genTime`)** T-7 réussit s'il existe une suite
`S = c₀, c₁, …, cₙ` (n ≤ 4) de certificats pris parmi les candidats de T-4 et
une autorité `A` de l'ancre telles que :

1. ou bien `n = 0` et le DER de `S` égale celui du certificat de `A` (l'ancre
   désigne l'unité elle-même) ; ou bien le `Name` émetteur de `cₙ` égale octet
   pour octet le `Name` sujet du certificat de `A`, et la signature de `cₙ` se
   vérifie sous la clé publique de `A` ;
2. pour chaque `i < n`, l'émetteur de `cᵢ` égale octet pour octet le sujet de
   `cᵢ₊₁`, et la signature de `cᵢ` se vérifie sous la clé de `cᵢ₊₁` ;
3. chaque signature de certificat emploie un algorithme admis par T-5 ;
4. pour chaque `cᵢ` : `notBefore ≤ genTime ≤ notAfter`, bornes incluses
   (R1 F5.01) ;
5. pour chaque `cᵢ` avec `i ≥ 1` : `basicConstraints` présent, critique, `cA`
   vrai (R1 F5.03) ; `pathLenConstraint`, s'il est présent, vaut au moins
   `i − 1`, le nombre de certificats d'AC entre `cᵢ` et `S` ; `keyUsage`,
   s'il est présent, contient `keyCertSign` (bit 5) ;
6. aucun `cᵢ` ne porte d'extension critique autre que `basicConstraints`,
   `keyUsage` et `extKeyUsage` ;
7. `accepted_policies` de `A` est nul ou contient la `policy` du jeton.

Borne (révision 0.9) : la recherche du chemin ne vérifie chaque couple
(certificat émis, certificat émetteur) qu'une fois, soit au plus 16 × 17
vérifications de signature par autorité du fichier d'ancres (EX-15.1) ; la
même borne vaut pour le composant d'ancrage à l'acquisition d'un jeton
(spécification de l'ancrage, EX-5.10, étape 6).

Chemin retenu. Plusieurs autorités, et pour une autorité plusieurs chemins,
peuvent satisfaire ces règles (racine et intermédiaire, AC et unité épinglée).
Le vérificateur retient, de façon déterministe : la première autorité, dans
l'ordre de `tsa_authorities`, pour laquelle un chemin existe ; pour elle, le
chemin le plus court (`n = 0` d'abord, et pour `n = 0` l'identité de la
règle 1 avant la signature de `S` par `A`) ; à longueur égale, le premier dans l'ordre des candidats, comparés
certificat par certificat de `c₁` à `cₙ` (certificats du jeton dans leur ordre,
puis `certificate` et `intermediates` des autorités dans l'ordre du fichier).
T-10, T-11, `facts.timestamp.authority`, `anchors_used` et la proposition de
EX-9.20 portent sur ce chemin et cette autorité seulement.

Le certificat de l'ancre n'est pas lui-même validé : seuls sa clé publique et
son nom sujet servent, comme pour une identité de service d'une liste de
confiance (R1 F4.03, ETSI TS 119 612 §5.5.3,
https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf).
Ses dates ne sont pas comparées à `genTime`, sauf quand l'ancre désigne
l'unité elle-même (voir plus bas), et sa révocation n'est vue que si une CRL
du fichier d'ancres la porte (EX-9.16) : il revient au réviseur de choisir
une autorité valide, non révoquée et au statut voulu à `genTime` (H3, 12.5).
L'ancre peut donc être une AC intermédiaire, non auto-signée, ce
qu'`openssl ts -verify` n'accepte qu'avec `-partial_chain` (R1 F7.06). Quand
l'ancre désigne l'unité elle-même (n = 0, identité de la règle 1), son
certificat est aussi c₀ = S. Les règles 4 et 6 s'appliquent donc à lui, et
ses dates sont comparées à `genTime`. T-10 n'a alors aucun cᵢ à prouver, et
la révocation de ce certificat ne se voit que par une CRL du fichier d'ancres
(EX-9.16). L'instant de validation est `genTime`, jamais l'heure de la
vérification : RFC 5280 §6.1 admet une validation à un instant passé
(R1 F5.02) et ETSI TS 119 615 §4.3.4 fixe l'instant du jeton (R1 F4.06).
`genTime` est comparé à sa pleine précision (fraction comprise) ; `UTCTime`
d'un certificat se lit `20AA` pour `AA < 50`, `19AA` sinon (RFC 5280
§4.1.2.5, R1 F5.01). Sans fichier d'ancres ou sans autorité : `non_execute`
(`ancre_absente`). Des candidats existent mais aucun chemin ne satisfait les
sept règles : `echoue`.

**EX-9.14 (T-8, usage horodatage)** `S` porte l'extension `extKeyUsage`,
critique, avec exactement une valeur, `id-kp-timeStamping` (R1 F1.18 ;
exigence que `openssl ts` applique aussi, R1 F5.12, F6.02) ; `keyUsage`, s'il
est présent, est une partie non vide de {`digitalSignature` (bit 0),
`nonRepudiation` (bit 1)} : l'un, l'autre ou les deux (R1 F5.04, F5.12) ;
`basicConstraints` est absent ou `cA` faux.

**EX-9.15 (T-9, contenu de `TSTInfo`)**

1. `genTime` est un `GeneralizedTime` `AAAAMMJJhhmmss[.f…]Z`, fraction sans
   zéro final, date existante du calendrier grégorien proleptique, années
   0000 à 9999 lues telles quelles (R1 F1.11) ;
2. `accuracy`, s'il est présent, a `seconds` de 0 à 86 400 (une journée,
   borne de cette spécification), `millis` dans 1…999 et `micros` dans 1…999
   quand ils sont présents ; un sous-champ absent vaut zéro (R1 F1.12) ;
   `genTime` + `accuracy` ne dépasse pas `9999-12-31T23:59:59.999999Z` ; ces
   entiers sont lus sans limite de taille par T-1 et bornés ici ;
3. `tsa`, s'il est présent, est un `directoryName` égal octet pour octet au
   sujet de `S` (R1 F1.15) ; une autre forme de `GeneralName` n'est pas
   comparée en version 0 et lève AV-T-2 ;
4. aucune extension de `TSTInfo` n'est critique (EN 319 422 §5.2.2 l'interdit,
   R1 F3.03) ;
5. l'extension `qcStatements`, si elle est présente, est une `SEQUENCE OF
   QCStatement` bien formée ; elle est seulement lue (prétention, T-11).

`ordering` et `nonce` sont lus et rapportés, jamais contrôlés : le nonce ne se
contrôle qu'à l'acquisition, contre la requête (R1 F1.14, F1.16), ce qui
relève de CT-5 (section 13). `serialNumber` est accepté jusqu'à 160 bits
(R1 F1.10). Révision 0.4 : et au-delà ; ni sa taille ni son signe ne sont
contrôlés, et T-9 n'échoue jamais à cause de lui. RFC 3161 §2.4.2 n'oblige
que les utilisateurs (« Time-Stamping users MUST be ready to accommodate
integers up to 160 bits ») et n'interdit pas à une autorité un numéro plus
long ; la limite de 20 octets de RFC 5280 §4.1.2.2 (« Conforming CAs MUST NOT
use serialNumber values longer than 20 octets ») vaut pour le numéro d'un
certificat, pas pour celui d'un jeton ; la règle de statut qui suit ne nomme
pas `serialNumber`. Le numéro est couvert par la signature (`eContent`, T-3,
T-6) : l'accepter n'ouvre aucune falsification, et sa lecture est bornée par
les 64 Kio du jeton. Il est rapporté tel qu'encodé (`serial_number`,
EX-9.19). Statut : `echoue` si l'une des règles 1, 2, 4 ou 5 ne tient pas,
ou si la règle 3 compare `tsa` au sujet de `S` et le trouve différent ; sinon,
quand `tsa` est un `directoryName` et que `S` n'est pas établi (T-4 n'a pas
réussi), la règle 3 n'est pas évaluée et T-9 est `non_execute` avec la raison
qu'elle hérite de T-4 (EX-5.5) ; sinon `reussi`.

**EX-9.16 (T-10, révocation)** Pour chaque certificat `cᵢ` du chemin retenu
par T-7 (le certificat de l'ancre exclu, traité plus bas), le vérificateur
cherche une **preuve de non-révocation** :

1. une liste de révocation (CRL, RFC 5280 §5) prise dans `revocation.crls` de
   l'ancre ou dans le champ `crls` du jeton (R1 F2.04), qui est complète
   (sans extension `deltaCRLIndicator` ni `issuingDistributionPoint`
   critique, et, révision 0.9, sans extension critique, de la liste ou d'une
   de ses entrées, que la version 0 ne lit pas : sur la liste, toute extension
   critique autre que `authorityKeyIdentifier`, `cRLNumber`,
   `issuingDistributionPoint` et `deltaCRLIndicator` ; sur une entrée, toute
   extension critique autre que `cRLReasons` ; RFC 5280 §5.2, §5.3), dont
   l'émetteur égale octet pour octet l'émetteur de `cᵢ`, dont
   la signature se vérifie sous la clé du certificat qui suit `cᵢ` dans le
   chemin (ou de `A`) avec un algorithme admis par T-5, et dont `thisUpdate`
   est postérieur ou égal à `genTime` ;
2. ou une déclaration du réviseur (`revocation.statements` de l'ancre) dont
   `certificate_sha256` égale le SHA-256 du DER de `cᵢ` et dont
   `not_revoked_at` est postérieur ou égal à `genTime`.

Une CRL dont l'émetteur est celui d'un `cᵢ` mais qui ne remplit pas le reste
de la règle 1 n'est pas une preuve : elle est écartée et signale AV-T-3 ; une
CRL du jeton illisible aussi. Une CRL dont l'émetteur n'est celui d'aucun
certificat examiné (les `cᵢ` et celui de `A`) n'est pas consultée et ne lève
rien : un fichier d'ancres peut porter les CRL de plusieurs autorités. Si une
CRL retenue liste `cᵢ` (même numéro de série), la
révocation laisse le jeton valide si et seulement si l'entrée porte
`cRLReasons` égal à `unspecified` (0), `affiliationChanged` (3), `superseded`
(4) ou `cessationOfOperation` (5) **et** `revocationDate` est strictement
postérieure à `genTime` ; dans tout autre cas, dont l'absence de raison,
`keyCompromise` (1), `cACompromise` (2) et `certificateHold` (6), T-10 échoue.
Règle tirée de RFC 3161 §4 (R1 F1.21) ; les raisons 2, 6, 8, 9 et 10, que
RFC 3161 ne cite pas, sont traitées comme l'absence de raison.

Certificat de l'autorité `A`. Il n'a pas à être prouvé non révoqué : le
réviseur le choisit (H3). Mais si une CRL de `revocation.crls` du fichier
d'ancres, complète (sans `deltaCRLIndicator` ni `issuingDistributionPoint`
critique, ni extension critique non lue, règle 1), a pour émetteur l'émetteur du certificat de `A` et liste son
numéro de série, cette révocation est jugée comme celle d'un `cᵢ` (raison
tolérée et date strictement postérieure à `genTime`, sinon T-10 échoue). La
signature de cette CRL n'est pas exigée : le réviseur l'a placée dans son
fichier, et elle ne peut que retirer la confiance qu'il accorde à son
autorité (12.1). Les CRL du jeton ne sont pas consultées pour le certificat
de `A`.

Statut : `echoue` si une CRL retenue disqualifie un `cᵢ`, ou si une CRL du
fichier d'ancres disqualifie le certificat de `A` ; sinon `reussi` si chaque
`cᵢ` a sa preuve (chemin réduit au certificat de l'ancre, `n = 0` identité :
rien à prouver, `reussi`) ; sinon `non_execute` (`ancre_absente`). Ce que T-10
ne voit pas : la révocation du certificat de `A` quand le fichier d'ancres ne
porte pas la CRL qui la publie, et la révocation d'une AC au-dessus de `A`
(7.2, 12.5).

`openssl ts -verify` ne peut pas servir d'oracle pour T-10 : il rejette toute
révocation, même postérieure à `genTime` et pour `superseded`, et refuse une
CRL postérieure à `-attime` (R1 F5.13, F5.14). La réponse OCSP n'est pas lue
par la version 0 ; un réviseur qui ne dispose que d'OCSP (cas des AC
d'horodatage de Swisscom, R1 F7.07) consigne son contrôle par une déclaration
(règle 2).

**EX-9.17 (T-11, statut qualifié)** T-11 réussit si l'autorité `A` retenue par
T-7 porte une déclaration `qualified` non nulle (section 12) dont l'intervalle
`[valid_from, valid_to]` contient `genTime` (`valid_to` nul : pas de borne
haute) ; sinon `non_execute` (`ancre_absente`). Le statut de T-11 n'entre pas
dans celui du contrôle 4 : il décide seulement si l'énoncé dit « qualifié »
(9.8). Le vérificateur ne détermine pas lui-même le statut qualifié ; le
réviseur l'établit et en écrit le résultat dans l'ancre. Pour `eidas`, la
partie utilisatrice est censée employer une liste de confiance de l'UE et
ETSI TS 119 615 (EN 319 421 §8.1 note 2, R1 F3.16), dont la procédure §4.6
détermine le statut d'un jeton (R1 F4.07,
https://www.etsi.org/deliver/etsi_TS/119600_119699/119615/01.02.01_60/ts_119615v010201p.pdf).
Pour `zertes`, cette procédure ne s'applique pas : un certificat dont le pays
n'est pas un État membre donne PROCESS_FAILED et le résultat « Indeterminate »
(TS 119 615 PRO-4.3.4-01, PRO-4.6.4-07) ; le réviseur lit la liste suisse
selon ses règles de schéma (type
`https://uri.tsl-switzerland.ch/TrstSvc/Svctype/TSA/QTST`, statut
« recognised », équivalent du « qualified » européen, R1 F4.09, F4.10). L'énoncé
`esi4-qtstStatement-1` des `extensions` du jeton n'est qu'une prétention (EN
319 421 §8.1 note 2, R1 F3.16) : il est rapporté (`qualified_claim`), jamais
pris pour une preuve. Le cadre (`eidas` ou `zertes`) est celui que l'ancre
déclare ; la liste suisse n'est pas dans la liste européenne et emploie ses
propres URI (R1 F4.08, F4.10), d'où deux valeurs distinctes.

### 9.6 Statut du contrôle 4

**EX-9.18** Partie `jeton_rfc3161` absente : contrôle 4 `non_execute`, avec
la raison de EX-4.3. Sinon : `echoue` si l'une de T-1 à T-10 échoue, ou si
K-7 échoue (révision 0.2, EX-5.8, EX-9.22) ; sinon `non_execute` si l'une de
T-1 à T-10 n'est pas exécutée, avec la raison que choisit EX-6.5 ; sinon
`reussi`. T-11 n'entre pas dans ce calcul, ni K-7 non exécutée (EX-5.8).
Révision 0.4 : la règle 1 d'EX-6.4 précède la partie absente. K-7 en échec
rend le contrôle 4 `echoue` même quand `jeton-rfc3161.der` est absente, ou
déclarée absente avec une raison ; le contrôle n'est `non_execute` pour une
partie absente que si aucune de ses vérifications n'a échoué. Les deux
implémentations le font ; le dossier est invalide dans les deux lectures.

### 9.7 Avertissements et valeurs rapportées

| Avertissement | Condition |
|---|---|
| AV-T-1 | Valeur `DEFAULT` encodée explicitement et tolérée : `critical` à `FALSE` dans une extension de `TSTInfo` (EX-9.5, vérification T-1), ou `hashAlgorithm` à SHA-256 dans le premier `ESSCertIDv2` (EX-9.21, vérification T-4). |
| AV-T-2 | Champ `tsa` sous une autre forme que `directoryName`, non comparé. |
| AV-T-3 | CRL écartée : émise pour un certificat du chemin mais à signature invalide, delta ou partielle, ou de `thisUpdate` antérieur à `genTime` ; ou CRL du jeton illisible (EX-9.16). Une CRL d'un autre émetteur n'est pas consultée et ne lève rien. |
| AV-T-4 | `ts` de l'événement prouvé (CT-1 §5) postérieur à `genTime` + `accuracy` : l'horloge de l'enregistreur avançait sur celle de la TSA, ou `ts` est faux. Avertissement seulement : une dérive d'horloge honnête de quelques secondes suffit à le lever. |
| AV-T-5 | (complément du 2026-11-19) Contrôle 4 réussi, vérification T-7, avec une autorité d'horodatage d'essai : le certificat de l'autorité retenue est dans la liste d'EX-6.23. Sans valeur de preuve hors des essais ; rend le contrôle 4 sans valeur de preuve (EX-6.24, EX-6.25). |

Un avertissement n'est jamais un échec et ne change aucun statut.

**EX-9.19** Pour le contrôle 4, le rapport (section 8) porte au moins :
`authority` (nom de l'autorité de l'ancre retenue), `tsu_certificate_sha256`,
`tsu_subject_cn` (valeur du premier attribut `commonName` du sujet de `S`,
`null` s'il n'en a pas ou s'il est d'un type de chaîne autre que
`UTF8String`, `PrintableString`, `IA5String`, `TeletexString`,
`NumericString` ou `BMPString` ; une `UTF8String` invalide ou une
`BMPString` de longueur impaire a déjà rendu le certificat illisible, EX-9.4),
`gen_time` (RFC 3339 UTC, fraction de `genTime`
conservée), `accuracy` (`{seconds, millis, micros}` ou `null`), `upper_bound`
(`genTime` + `accuracy`, RFC 3339 UTC), `policy` (OID), `serial_number`
(hexadécimal `0x`), `digest_algorithm`, `signature_algorithm`, `key_bits`,
`qualified_claim` (booléen), `qualified` (`{framework, source}` ou `null`),
`revocation` (liste `{certificate_sha256, evidence: "crl" | "declaration",
issued_at}`).

### 9.8 Énoncé produit

**EX-9.20** Quand le contrôle 4 réussit, il fournit à l'énoncé de la section 6
la proposition suivante, et aucune autre :

- français : « selon `<authority>` (unité `<tsu_subject_cn>`), le manifeste
  d'empreinte `<periodHash>` existait au plus tard le `<upper_bound>` UTC » ;
  suivi, si T-11 a réussi, de « ; horodatage qualifié `<eIDAS|ZertES>` selon
  le réviseur (`<source>`) » ;
- anglais : “according to `<authority>` (unit `<tsu_subject_cn>`), the
  manifest with digest `<periodHash>` existed no later than `<upper_bound>`
  UTC”, suivi de “; `<eIDAS|ZertES>` qualified timestamp according to the
  reviewer (`<source>`)”.

Complément du 2026-11-23 : dans l'énoncé, `<authority>` est suivi de la
mention d'EX-6.8 quand AV-T-5 désigne cette autorité ; la proposition
elle-même ne change pas. Quand `tsu_subject_cn` est `null`, `<tsu_subject_cn>` est remplacé par
`tsu_certificate_sha256`, le SHA-256 du DER de `S` (`0x…`). Sans `accuracy`,
« `<upper_bound>` UTC », avec son « UTC », est remplacé par « `<gen_time>`
UTC, à la précision près de la politique `<policy>`, que le jeton n'indique
pas ». En anglais, « `<upper_bound>` UTC » est remplacé par “`<gen_time>`
UTC, within the accuracy of policy `<policy>`, not stated in the token”. Ce
passage se termine donc par « n'indique pas » (“not stated in the token”),
sans second « UTC ». L'implémentation de référence suit cette règle, et
ses tests le vérifient. Sans `accuracy`, le jeton ne borne l'instant que par
d'autres moyens (R1 F1.12). Le jeton ne dit rien de qui l'a demandé
(R1 F1.17) ni de l'instant de production du manifeste (section 7).

### 9.9 Jeton d'un point de contrôle du journal (K-7, révision 0.2)

**EX-9.22 (K-7)** Quand la partie `points-de-controle.json` est présente et que
`anchors.rfc3161` n'est pas nul, K-7 décode `anchors.rfc3161.token` (base64
canonique, EX-4.14 ; décodage impossible ou plus de 64 Kio décodés : K-7
`echoue`, détail « jeton du point inexploitable ») puis exécute sur les octets
décodés les vérifications T-1 à T-11 de 9.5, telles qu'elles sont écrites, avec
trois substitutions et aucune autre : l'empreinte attendue de T-2 est
`checkpoint_hash` recalculé par K-2 (SHA-256 de `P_K ‖ C_K`, CT-1 §10.6) à la
place de `periodHash` ; le prérequis de T-2 est K-2 réussie à la place de P-1 ;
l'instant comparé par AV-T-4 est le `ts` de l'événement prouvé, comme pour le
contrôle 4. Les ancres sont celles du fichier d'ancres du réviseur, sans
exception (EX-3.8). K-7 a le statut qu'EX-9.18 donnerait à un contrôle 4 dont
ces onze résultats seraient les vérifications : `echoue` si l'un de T-1 à T-10
échoue ; sinon `non_execute` avec la raison qu'EX-6.5 choisit parmi celles de
T-1 à T-10 ; sinon `reussi`, T-11 ne décidant que de la mention « qualifié » de
la clause jeton de FK (EX-6.16). Son `detail` donne les onze statuts (`T-1
reussi ; … ; T-11 non_execute (ancre_absente)`) et, quand K-7 réussit, le
résumé de l'autorité et de la borne comme le fait `summary` du contrôle 4. Les
avertissements que ces vérifications lèvent sont rapportés avec `check` égal à
`K-7` et leur identifiant AV-T- inchangé ; s'y ajoutent AV-K-2 et AV-K-4. Quand
K-7 réussit : `facts.checkpoint.timestamp` reçoit les valeurs d'EX-9.19
calculées sur ce jeton ; `facts.checkpoint.rewrite_window_end` reçoit
`upper_bound` ; `anchors_used` du contrôle 4 reçoit les pointeurs de l'autorité
et des CRL retenues pour ce jeton, en plus de ceux du jeton de la clôture ; la
clause jeton de FK est fournie (EX-6.16). Le jeton du point et le jeton de la
clôture sont deux jetons indépendants : ni l'autorité, ni la politique, ni
l'ordre de leurs `genTime` ne sont comparés ; un jeton du point postérieur au
jeton de la clôture est admis et rapporté tel quel (les deux `upper_bound` sont
dans `facts`).

| Avertissement | Condition |
|---|---|
| AV-K-2 | `checkpoint_ts` du point postérieur à `genTime` + `accuracy` de son jeton (K-7 réussie) : l'horloge de l'enregistreur avançait sur celle de l'autorité, ou `checkpoint_ts` est faux ; avertissement seulement, comme AV-T-4. |
| AV-K-4 | (révision 0.2, précision de la revue) `genTime` + `accuracy` du jeton du point postérieur de plus de 3600 s à `checkpoint_ts` (K-7 réussie ; seuil fixe `SEUIL_AV_K4_S` de la référence) : la contresignature est tardive, ou le point a été produit après coup (7.9 ; CT-5 §13) ; avertissement seulement, le verdict ne change pas. |

Motif de la réutilisation à l'identique : la TSA ne reçoit que 32 octets et ne
les examine pas (R1 F1.17) ; rien dans un jeton ne dit s'il porte un manifeste
ou un point, et la seule différence pour le vérificateur est l'empreinte
attendue. CT-5 produit la requête du point comme celle de la clôture
(`messageImprint` = (SHA-256, `checkpointHash`), `certReq` vrai, nonce,
EX-13.14), le nonce ne se contrôlant qu'à l'acquisition (EX-9.15 ; CT-5 R1-F1,
R1-F2).

## 10. Contrôle 5 : preuve OpenTimestamps

### 10.1 Ce qui est horodaté

**EX-10.1** L'empreinte de fichier de `preuve.ots` DOIT être `periodHash`, avec
l'opération de hachage de fichier SHA-256 (`08`). C'est exactement ce que
produit `ots stamp` appliqué à un fichier qui contient les octets `P_M ‖ C_M`
(le manifeste préfixé de 9.1) : l'outil hache les octets du fichier (R2-F02,
R2-F77). Contrôle 4 et contrôle 5 horodatent donc la même donnée. Révision
0.2 : la preuve d'un point de contrôle du journal, embarquée dans
`points-de-controle.json`, horodate le fichier `P_K ‖ C_K`, d'empreinte
`checkpointHash` (CT-1 §10.6) ; la section 10.9 dit comment K-9 la vérifie.

### 10.2 Format de `preuve.ots`

Le format est celui de `opentimestamps.core`, déclaré « consensus-critical »
par ses auteurs (R2-F24,
https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/README.md).

| Élément | Octets | Règle |
|---|---|---|
| En-tête magique | 31 | `00 4f 70 65 6e 54 69 6d 65 73 74 61 6d 70 73 00 00 50 72 6f 6f 66 00 bf 89 e2 e8 84 e8 92 94` (R2-F01) |
| Version | 1 | `01` : seule version admise (1), que le `varuint` de la version publiée 0.4.5 et l'`uint8` de la branche principale encodent tous deux par cet octet, comme toute valeur inférieure à 128 ; c'est le seul octet de version que les deux lecteurs acceptent (R2-F04 à R2-F07) |
| Opération de hachage du fichier | 1 | `08` (SHA-256) |
| Empreinte du fichier | 32 | comparée par O-2 |
| Arbre | variable | grammaire ci-dessous |
| Fin | — | aucun octet après l'arbre (R2-F03, R2-F67) |

```text
arbre(m)     = *( ff branche(m) ) branche(m)          ; toutes les branches sauf la dernière précédées de ff
branche(m)   = 00 attestation                          ; feuille
             / op arbre(op(m))
op           = f0 varbytes(1..4096)                    ; append : m ‖ argument
             / f1 varbytes(1..4096)                    ; prepend : argument ‖ m
             / 08                                      ; sha256(m)
             / 02 / 03 / 67 / f2 / f3                  ; sha1, ripemd160, keccak256, reverse, hexlify : reconnues, hors profil v0
attestation  = étiquette(8 octets) varbytes(0..8192)
varbytes(a..b) = varuint(n) n octets, a ≤ n ≤ b
varuint      = LEB128 non signé, groupes de 7 bits, petit-boutiste, bit 0x80 = « suite »
```

Sources : codes d'opération et sémantique, R2-F10, R2-F12 ; branchements,
R2-F16 ; attestations, R2-F19 ; `varuint` et `varbytes`, R2-F06, R2-F08 ;
limites, R2-F13, R2-F18 (code de
https://github.com/opentimestamps/python-opentimestamps/tree/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core).

| Étiquette d'attestation | Charge utile | Nature |
|---|---|---|
| `05 88 96 0d 73 d7 19 01` | `varuint` de la hauteur du bloc, consommé exactement | Bitcoin (R2-F21) |
| `83 df e3 0d 2e f9 0c 8e` | `varbytes` d'une URI de 0 à 1000 octets pris dans `A-Z a-z 0-9 - . _ / :`, consommé exactement ; la bibliothèque de référence admet l'URI vide (`read_varbytes(MAX_URI_LENGTH)`, minimum 0, R2-F20) | en attente (R2-F20) |
| toute autre | opaque | inconnue (dont Litecoin et Ethereum, R2-F23) |

**EX-10.2** Lecture stricte, en plus de la grammaire : un `varuint` est sous
forme minimale (aucun groupe final nul après un groupe de suite) et tient en
9 octets au plus ; une hauteur Bitcoin est inférieure à 2³² ; un chemin de la
racine à une attestation compte au plus 255 opérations (la bibliothèque de
référence accepte 255 opérations imbriquées et en refuse 256, R2-F18,
R2-F67) ; le fichier ne dépasse pas 256 Kio (EX-4.13). La forme minimale
des `varuint` est plus stricte que `python-opentimestamps`, qui accepte une
forme non minimale sans borne (R2-F07, R2-F67) : le fichier étant figé par son
SHA-256 dans `dossier.json`, cette tolérance n'apporte rien et ouvre une
divergence entre analyseurs. Forme canonique d'un nœud (révision 0.5) : sous
un même nœud de l'arbre, deux attestations identiques (même étiquette, même
charge) ou deux opérations identiques (même étiquette, même argument) rendent
le fichier inexploitable, O-1 en échec, raison `doublon`. La bibliothèque de
référence tient les attestations d'un nœud pour un ensemble et ses opérations
pour un dictionnaire (`Timestamp.attestations`, `Timestamp.ops`,
`timestamp.py`) : `serialize` n'écrit jamais un tel fichier, et `merge` comme
`deserialize` écrasent le doublon à la relecture, de sorte que la
resérialisation du fichier diffère de ses octets ; le fichier étant figé par
son SHA-256 dans `dossier.json`, une telle forme n'a aucune lecture canonique
(vecteur `o1-attestation-en-double.ots`, A.4). La même règle vaut pour une
réponse de calendrier (CT-5 EX-6.2, étape 3), lue par le même analyseur.

### 10.3 Le fichier d'en-têtes Bitcoin

Les en-têtes ne sont pas une partie du dossier (CT-1 §11.1 en fixe les douze
parties) : ils forment une entrée distincte, désignée sur la ligne de
commande (section 8), schéma `spec/schemas/entetes-bitcoin-v0.schema.json`.

Exemple, valide contre le schéma : l'en-tête du bloc 358391 du réseau
principal, dont les octets 36 à 67 portent le résultat des opérations de
`hello-world.txt.ots` (R2-F30).

<!-- schema: entetes-bitcoin -->
```json
{
  "version": 0,
  "network": "mainnet",
  "start_height": 358391,
  "source": "en-tête du bloc 358391, celui de l'exemple hello-world.txt.ots d'OpenTimestamps",
  "headers": [
    "0x02000000b96394585a281b7e5f438fd1c9ed492645a1fd61cb3802040000000000000000007ee445d23ad061af4a36b809501fab1ac4f2d7e7a739817dd0cbb7ec661b8a1e376755f58616186272def6"
  ]
}
```

**EX-10.3** `headers` est une suite contiguë d'en-têtes bruts de 80 octets
dans l'ordre de sérialisation de Bitcoin (R2-F43), de hauteur `start_height`
à `start_height + n − 1` (au plus 200 000 en-têtes, EX-4.13). Un en-tête
n'est jamais remplacé par une valeur affichée par un explorateur ou un appel
RPC (`merkleroot`, `hash`) : ces affichages inversent l'ordre des octets
(R2-F28, R2-F29).

**EX-10.4** Le fichier d'en-têtes n'est **pas** une ancre : quiconque peut le
produire (CT-5 PEUT le joindre au dossier, section 13), et il n'est cru qu'au
travers de O-5, qui le rattache au point de contrôle de l'ancre. Un fichier
illisible ou non conforme à son schéma rend l'entrée inutilisable (N-2,
section 12) ; un fichier conforme qui ne se rattache pas fait échouer O-5.

Notations : `H(i)` est l'en-tête de hauteur `i` ; `dSHA(x)` =
SHA-256(SHA-256(x)) (R2-F44) ; `prev(i)` = octets 4 à 35 de `H(i)` ;
`racine(i)` = octets 36 à 67 ; `nTime(i)`, `nBits(i)` = entiers petit-boutistes
des octets 68 à 71 et 72 à 75 ; `s` et `t` les hauteurs du premier et du
dernier en-tête ; `c` la hauteur du point de contrôle de l'ancre.

### 10.4 Vérifications O-1 à O-7

| Id | Vérification | En anglais | Ancre ou en-têtes nécessaires | Exécutée si |
|---|---|---|---|---|
| O-1 | Format | format | non | partie présente |
| O-2 | Empreinte = `periodHash` | file digest = `periodHash` | non | O-1 réussie, P-1 réussie |
| O-3 | Opérations | operations | non | O-1 réussie |
| O-4 | Attestation Bitcoin contre l'en-tête | Bitcoin attestation against the header | oui | O-3 et O-5 réussies |
| O-5 | Chaîne d'en-têtes rattachée au point de contrôle | header chain connected to the checkpoint | oui | une attestation Bitcoin présente (O-7), fichier d'en-têtes fourni (sinon `partie_absente`, EX-4.5) et ancre `bitcoin` fournie (sinon `ancre_absente`) |
| O-6 | Profondeur | depth | oui | O-4 réussie |
| O-7 | Présence d'une attestation Bitcoin | presence of a Bitcoin attestation | non | O-1 réussie |

**EX-10.5 (O-1, format)** Le fichier suit 10.2 : en-tête magique, version
`01`, opération `08`, 32 octets d'empreinte, arbre conforme à la grammaire,
charges utiles connues consommées exactement, lecture stricte de EX-10.2
(forme minimale des `varuint`, aucun doublon sous un même nœud), fin
de fichier exacte. Une étiquette d'opération inconnue rend le fichier illisible
(R2-F15).

**EX-10.6 (O-2, empreinte)** Les 32 octets d'empreinte du fichier égalent les
32 octets de `periodHash`. O-3 à O-7 s'exécutent même si O-2 échoue : la
preuve est examinée pour elle-même, et le rapport le dit.

**EX-10.7 (O-3, opérations)** Les opérations du profil sont exécutées depuis
l'empreinte du fichier : `f0` rend `m ‖ argument`, `f1` rend
`argument ‖ m`, `08` rend SHA-256(`m`) (R2-F12). Chaque message d'entrée et
chaque résultat a de 1 à 4096 octets (R2-F13) ; sinon O-3 échoue. Une
opération `02`, `03`, `67`, `f2` ou `f3` n'est pas exécutée, ni rien sous
elle : toute attestation située sous elle est `non_execute`
(`hors_perimetre_version`) et signale AV-O-2. O-3 réussit si les opérations
du profil s'exécutent sans défaut ; les opérations hors profil ne changent
pas son statut. Motif du profil `{f0, f1, 08}` : il suffit à la réponse de
calendrier public observée (une seule, du calendrier Alice : `sha256`,
`prepend`, `append`, R2-F76 ; non garanti par une spécification) et aux
opérations qu'ajoute `ots stamp` (`f0` puis `08`, R2-F77) ; l'exemple
officiel `hello-world.txt.ots` emploie `03` et serait hors profil (R2-F25).
Le profil évite aussi aux vérificateurs JavaScript et Go une dépendance à
RIPEMD-160 et au Keccak d'OpenTimestamps ; `reverse` est annoncé comme
susceptible d'être retiré (R2-F14).

**EX-10.8 (O-4, attestation Bitcoin)** Pour chaque attestation Bitcoin de
hauteur `h` dont le chemin est dans le profil, le résultat `r` des opérations
fait exactement 32 octets et égale **octet pour octet, sans inversion**
`racine(h)` (R2-F26, R2-F27 ; contrôlé sur données réelles, bloc 358391 et
`hello-world.txt.ots`, R2-F30). `H(h)` absent du fichier (`h < s` ou
`h > t`) : cette attestation est `non_execute` (`ancre_absente`). Statut de
O-4 : `reussi` si au moins une attestation Bitcoin concorde ; `echoue` si au
moins une a été comparée et qu'aucune ne concorde ; `non_execute` sinon. Une
attestation qui ne concorde pas à côté d'une attestation qui concorde lève
AV-O-1 et ne fait pas échouer O-4 : une réorganisation peut invalider une
attestation ancienne sans invalider la preuve (R2-F36).

**EX-10.9 (O-5, chaîne d'en-têtes)** Toutes les conditions suivantes :

1. `network` du fichier = `network` de l'ancre ;
2. pour tout `i` de `s + 1` à `t` : `prev(i)` = `dSHA(H(i − 1))` (R2-F48) ;
3. `s ≤ c ≤ t`, et l'inverse des 32 octets de `dSHA(H(c))`, écrit en
   hexadécimal, égale `checkpoint.hash` de l'ancre (ordre d'affichage de
   Bitcoin Core, R2-F28) ; si `c < s` ou `c > t`, le fichier ne contient pas
   la hauteur du point de contrôle et O-5 est `non_execute` (`ancre_absente`),
   comme sans ancre `bitcoin` (EX-4.9) : rien dans le dossier ne contredit
   l'ancre, et l'exportateur ne connaît pas le point de contrôle du réviseur ;
   un hachage différent à la hauteur `c` fait échouer O-5 ;
4. pour tout `i` de `c + 1` à `t` : `cible(i)` = `SetCompact(nBits(i))` n'est
   ni négative, ni nulle, ni en débordement, et ne dépasse pas `powLimit` du
   réseau ; l'entier petit-boutiste de 256 bits `dSHA(H(i))` est ≤ `cible(i)`
   (R2-F45, R2-F46) ;
5. difficulté, pour tout `i` de `c + 1` à `t` :
   - `regtest` : `nBits(i)` = `0x207fffff` ;
   - `mainnet` : si `i mod 2016 ≠ 0`, `nBits(i)` = `nBits(i − 1)` ; sinon
     `nBits(i)` = `GetCompact(min(powLimit, SetCompact(nBits(i − 1)) × Δ ÷
     1 209 600))`, où `Δ` = `nTime(i − 1) − nTime(i − 2016)` ramené dans
     `[302 400, 4 838 400]`, la division étant entière et faite après la
     multiplication (R2-F49) ; si `i − 2016 < s`, la règle n'est pas
     applicable et O-5 est `non_execute` (`ancre_absente`) ;
6. pour tout `i` de `c + 1` à `t` tel que `i − 11 ≥ s` : `nTime(i)` est
   strictement supérieur à la médiane de `nTime(i − 11)` … `nTime(i − 1)`
   (sixième valeur des onze, triées) (R2-F38).

Les en-têtes de hauteur `≤ c` ne sont tenus que par la règle 2 : chacun est
désigné par le hachage de son successeur, jusqu'au point de contrôle que
l'ancre déclare. Les en-têtes au-dessus de `c` sont tenus par le travail. La
règle des deux heures de Bitcoin Core dépend de l'horloge du nœud à la
réception et n'est pas vérifiable après coup (R2-F39) : elle n'est pas
contrôlée.

| Réseau | `powLimit` | Source |
|---|---|---|
| `mainnet` | `0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff` | R2-F51 |
| `regtest` | `0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff` ; `nBits` constant `0x207fffff` | R2-F53 |

`SetCompact(x)` : `taille` = `x >> 24`, `mot` = `x & 0x007fffff` ; `mot'` =
`mot >> 8 × (3 − taille)` si `taille ≤ 3`, `mot` sinon ; `N` = `mot'` si
`taille ≤ 3`, `mot << 8 × (taille − 3)` sinon ; négatif si `mot' ≠ 0` et
`x & 0x00800000 ≠ 0` ; débordement si `mot' ≠ 0` et (`taille > 34`, ou
`mot' > 0xff` et `taille > 33`, ou `mot' > 0xffff` et `taille > 32`). `GetCompact(N)` : `taille` = nombre d'octets de `N` ; `compact` = `N
<< 8 × (3 − taille)` si `taille ≤ 3`, `N >> 8 × (taille − 3)` sinon ; si
`compact & 0x00800000 ≠ 0`, `compact >>= 8` et `taille += 1` ; résultat
`compact | (taille << 24)`. Ces deux fonctions, la règle de 5 et la constante
2016 viennent de Bitcoin Core (R2-F45, R2-F49 ; `src/arith_uint256.cpp` et
`src/pow.cpp` du commit `152a55397e451fed9c10041bddf01aa6839847d5`,
https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/pow.cpp,
lus dans la copie du digest R2).

**EX-10.10 (O-6, profondeur)** Pour l'attestation concordante de plus petite
hauteur `h` (celle qui a le plus de blocs au-dessus d'elle), `k` = `t − h + 1`
≥ `min_confirmations` de l'ancre. Sinon O-6 est `non_execute`
(`ancre_absente`) : la chaîne fournie ne porte pas assez de travail au-dessus
du bloc pour ce que le réviseur exige. Aucune valeur normative de `k`
n'existe dans les sources : 6 est la valeur par défaut du serveur de calendrier
(R2-F73). Le livre blanc compte z blocs liés après le bloc attesté (§11), soit
z = k − 1 : pour un attaquant à 10 % de la puissance, k = 6 (z = 5) donne une
probabilité de rattrapage de 0,0009137, et k = 7 (z = 6) de 0,0002428
(R2-F57, https://bitcoin.org/bitcoin.pdf §11).

**EX-10.11 (O-7, attestation Bitcoin présente)** O-7 réussit si l'arbre porte
au moins une attestation Bitcoin, et est `non_execute` (`partie_absente`)
sinon : une preuve qui n'a que des attestations en attente n'a pas encore été
complétée par `ots upgrade` (R2-F75), opération qui exige le réseau et que le
vérificateur ne fait jamais. Les attestations en attente et inconnues lèvent
AV-O-2.

### 10.5 Statut du contrôle 5 et attestation retenue

**EX-10.12** Partie `preuve_ots` absente : `non_execute`, avec la raison de
EX-4.3. Sinon : `echoue` si O-1, O-2, O-3, O-4 ou O-5 échoue, ou si K-9 échoue
(révision 0.2, EX-5.8, EX-10.16) ; sinon `reussi`
si O-2, O-4, O-6 et O-7 réussissent ; sinon `non_execute`, avec la raison que
choisit EX-6.5 (une attestation hors profil donne `hors_perimetre_version`,
une preuve en attente ou un fichier d'en-têtes non fourni `partie_absente`,
une ancre `bitcoin` absente, un fichier d'en-têtes sans la hauteur du point de
contrôle ou une profondeur insuffisante `ancre_absente`). Révision 0.4 :
comme pour le contrôle 4 (EX-9.18), K-9 en échec rend le contrôle 5
`echoue` même quand `preuve.ots` est absente ou déclarée absente.
Révision 0.4 : une preuve dont aucune attestation Bitcoin n'est atteinte par
les seules opérations du profil (toutes sous une opération hors profil,
EX-10.7) rend le contrôle 5 `non_execute`, `hors_perimetre_version`, raison
admise : l'exemple officiel d'OpenTimestamps emploie une telle opération
(R2-F25), et la raison ne cache rien qu'une partie déclarée absente ne
cacherait. Pour que personne ne croie la date établie : le `detail` de O-3
dit « attestation sous une opération hors du profil de la version 0 : non
vérifiée ; aucune date n'est établie » (« attestation under an operation
outside the version 0 profile: not verified; no time is established ») ; le
`summary` du contrôle 5 dit « preuve hors du profil de la version 0, non
vérifiée : aucune date établie » ; `facts.bitcoin` est nul (EX-6.13) ;
l'énoncé ne porte aucune proposition du contrôle 5 (EX-10.15) et sa fin dit
que le dossier ne prouve rien sur la date par le contrôle 5 ; la borne nomme
« contrôle 5 non exécuté (hors_perimetre_version) » ; code 0 si rien d'autre
n'échoue, code 3 avec `--exiger 5` (vecteur `valide-o3-hors-profil-seul`,
EX-A.23 ; complément du 2026-11-23 : ce vecteur, fait de pièces d'essai,
rend 3 dans les deux cas, EX-6.26). Une preuve qui porte aussi une
attestation du profil se juge sur elle (vecteur `valide-o3-branche-hors-profil`).
L'attestation retenue est celle de O-6, la concordante de plus petite
hauteur, comme le fait le client officiel (R2-F31). K-9 non exécutée n'entre
pas dans ce calcul (EX-5.8).

### 10.6 Ce que dit le temps du bloc

Le seul fait démontré est que `periodHash` existait avant la création du bloc
`h` (R2-F37, R2-F58). `nTime(h)` est inscrit par le mineur ; le consensus
impose seulement qu'il dépasse la médiane des onze blocs précédents
(R2-F38), les heures des blocs ne sont pas ordonnées (R2-F40), et l'estimation
« deux ou trois heures, presque certainement un jour » est celle de Peter
Todd, auteur d'OpenTimestamps (annonce du 2016-09-15,
https://petertodd.org/2016/opentimestamps-announcement), non une règle de
Bitcoin (R2-F37 et point non vérifié 5 du digest R2).

**EX-10.13** Le vérificateur annonce : `block_time` = `nTime(h)` en UTC,
qualifié d'« heure inscrite par le mineur, précision non garantie par le
protocole » ; et, si `t ≥ h + 11`, `median_bound` = médiane de `nTime(h + 1)`
… `nTime(h + 11)`, qualifiée de « borne sous hypothèse ». Hypothèse, déduite
par cette spécification et non tirée d'une source : si au moins six des onze
blocs suivants portent l'heure honnête de leur création, à la dérive
d'horloge près, la création du bloc `h` précède `median_bound` augmentée de
cette dérive (au moins une heure honnête est inférieure ou égale à la
médiane, et chaque bloc suivant a été créé après `h`). Le client officiel
n'annonce que le jour, en heure locale (R2-F33) ; le vérificateur écrit des
instants UTC.

### 10.7 Avertissements et valeurs rapportées

| Avertissement | Condition |
|---|---|
| AV-O-1 | Attestation Bitcoin qui ne concorde pas, à côté d'une attestation qui concorde. |
| AV-O-2 | Attestation en attente, inconnue, ou hors profil, non exploitée. |
| AV-O-3 | O-5 exécutée sur le réseau `regtest` : un réseau d'essai, sans valeur de preuve hors des essais (R2-F22 : l'attestation ne porte pas le réseau, c'est l'ancre qui le fixe). Complément du 2026-11-19 : rend un contrôle 5 réussi sans valeur de preuve (EX-6.25). |

**EX-10.14** Pour le contrôle 5, le rapport porte au moins : `file_digest`,
`network`, `checkpoint` (`{height, hash}`), `attestations` (liste
`{kind: "bitcoin" | "en_attente" | "inconnue", height | uri | tag, status}`),
`retained_height`, `block_hash` (ordre d'affichage), `block_time`,
`median_bound` (ou `null`), `confirmations`, `cumulative_work` (chaîne
décimale : somme, sur les en-têtes de hauteur `max(h, c + 1)` à `t`, de
`⌊2²⁵⁶ ÷ (cible + 1)⌋`, R2-F47).

### 10.8 Énoncé produit

**EX-10.15** Quand le contrôle 5 réussit, il fournit à l'énoncé de la section
6 :

- français : « le manifeste d'empreinte `<periodHash>` existait avant la
  création du bloc Bitcoin `<retained_height>` (`<block_hash>`, réseau
  `<network>`), sous `<confirmations>` blocs dont le travail se rattache au
  point de contrôle `<checkpoint.height>` du réviseur ; heure inscrite par le
  mineur : `<block_time>` UTC, précision non garantie par le protocole »,
  suivi, si `median_bound` existe, de « ; borne sous hypothèse :
  `<median_bound>` UTC » ;
- anglais : “the manifest with digest `<periodHash>` existed before Bitcoin
  block `<retained_height>` (`<block_hash>`, `<network>` network) was
  created, under `<confirmations>` blocks whose work connects to the
  reviewer's checkpoint `<checkpoint.height>`; time written by the miner:
  `<block_time>` UTC, accuracy not guaranteed by the protocol”, suivi de “;
  bound under assumption: `<median_bound>` UTC”.

Sur `regtest`, la proposition se termine par une espace suivie de « (réseau
d'essai, sans valeur de preuve hors des essais) » (“(test network, no
evidential value outside tests)”) ; complément du 2026-11-23 : ce sont les
mots de la mention d'EX-6.8 (la proposition disait « sans valeur probante »,
“no evidential value”).

Note non normative. Le passage « dont le travail se rattache au point de
contrôle » se lit comme le dit 7.2 (contrôle 5). Le travail n'est recalculé
qu'au-dessus du point de contrôle (EX-10.9, `cumulative_work` d'EX-10.14).
Il peut ne l'être pour aucun bloc : quand t = c, `cumulative_work` vaut 0.
Le texte de la proposition ne change pas.

### 10.9 Preuve OpenTimestamps d'un point de contrôle du journal (K-9, révision 0.2)

**EX-10.16 (K-9)** Quand la partie `points-de-controle.json` est présente et
que `anchors.ots` n'est pas nul, K-9 décode `anchors.ots.proof` (base64
canonique, EX-4.14 ; décodage impossible ou plus de 256 Kio décodés : K-9
`echoue`, détail « preuve du point inexploitable ») puis exécute sur les octets
décodés les vérifications O-1 à O-7 de 10.4 telles qu'elles sont écrites, avec
deux substitutions : l'empreinte de fichier attendue par O-2 est
`checkpoint_hash` recalculé par K-2 (le fichier horodaté est `P_K ‖ C_K`, CT-1
§10.6), et le prérequis de O-2 est K-2 réussie. Le fichier d'en-têtes et
l'ancre `bitcoin` sont ceux de la ligne de commande et du fichier d'ancres
(EX-4.5, EX-4.9) : la même chaîne d'en-têtes sert au manifeste et au point, et
doit contenir les hauteurs des deux attestations. K-9 a le statut qu'EX-10.12
donnerait à un contrôle 5 fait de ces sept résultats, et l'attestation retenue
est celle d'EX-10.12 ; son `detail` donne les sept statuts puis, quand K-9
réussit, le résumé du bloc et des confirmations comme `summary` du contrôle 5.
Les avertissements AV-O-1 à AV-O-3 levés sur cette preuve sont rapportés avec
`check` égal à `K-9` ; AV-O-3 figure donc deux fois dans un dossier `regtest`
dont le manifeste et le point sont attestés (une fois pour O-5, une fois pour
K-9), dans l'ordre d'EX-6.15. Quand K-9 réussit : `facts.checkpoint.bitcoin`
reçoit les valeurs d'EX-10.14 calculées sur cette preuve ; `anchors_used` du
contrôle 5 reçoit `/bitcoin` ; la clause Bitcoin de FK est fournie (EX-6.16).
Une preuve du point qui n'a que des attestations en attente rend K-9
`non_execute` (`partie_absente`, O-7), sans effet sur le contrôle 5 (EX-5.8) :
une attestation en attente n'est qu'un engagement et une URI de calendrier
(CT-5 R1-F59, R1-F60) ; CT-5 complète la preuve puis réexporte (EX-13.15).

## 11. Contrôle 8 : registre et certificat de commit

### 11.1 Ce que le contrôle établit, et pourquoi tout se recalcule

Le contrôle 8 établit qu'un quorum d'un jeu de validateurs **que le réviseur
déclare** a signé des blocs du registre dont les reçus portent la clôture et
l'ancre de la période. Rien n'y est lu comme un avis du nœud :

- le hachage d'un bloc de noorcore en mode BFT n'est pas `keccak256(RLP(en-tête))`
  mais `BFTBlockHash`, un keccak256 sur une préimage fixe de 212 octets
  (R3 F1, F2 ; `core/node/blockexec.go:135-179` de noorchain-core au commit
  `618fcef`) ; dix variantes d'en-tête go-ethereum, de pré-London à Prague, ne
  redonnent pas le hachage servi, `BFTBlockHash` le redonne (R3 F4) ;
- l'égalité du champ `blockHash` d'un reçu avec celui du certificat ne lie pas
  le reçu au bloc : un reçu falsifié garde le `blockHash` certifié, seul le
  recalcul de `receiptsRoot` le refuse (R3 F21, F32) ;
- `canonical.matchesCertificate` et `validatorSetMatchesCertificate` sont des
  affirmations du nœud, sans vérification cryptographique (R3 F20) ;
- les valeurs d'état (`getPeriod`, `lookup`, `recorderByPubKey`, appartenance
  au `CuratorSet`, non-révocation) sont servies sans preuve, et ni
  `eth_getProof` ni `debug_getRawReceipts` n'existent (R3 F29, F30, F41) :
  elles ne sont pas des preuves et ne figurent pas dans un dossier v0.

**EX-11.1** Le vérificateur recalcule le hachage de chaque bloc, la racine des
reçus de chaque bloc, le hachage du jeu de validateurs et chaque condensé
signé ; il ignore tout champ de `certificat-commit.json` autre que ceux que
11.2.2 nomme, et toute valeur d'état.

### 11.2 Les trois parties

L'inscription de la clé, l'ancre et la clôture tombent dans des blocs
distincts, chacun avec son certificat (R3 F39) : `registre.json` porte donc
une **entrée par transaction prouvée**, et `certificat-commit.json` un
certificat par bloc. Les noms de fichiers et l'ordre des douze parties de
CT-1 §11.1 ne changent pas.

#### 11.2.1 `registre.json` (schéma `registre-v0.schema.json`)

| Clé | Contenu |
|---|---|
| `version` | `0` |
| `source` | texte libre (1 à 512 caractères) : nœud interrogé, date de la capture ; déclaratif |
| `entries` | de 2 à 17 entrées ; exactement une de rôle `cloture`, exactement une de rôle `ancre`, au plus 8 de rôle `inscription`, au plus une de rôle `ancre_point_de_controle` (révision 0.2, EX-11.23) |
| `entries[].role` | `cloture` (`PeriodRegistry.submitPeriod`), `ancre` (`AttestationRegistry.anchor` d'une période), `inscription` (`RecorderRegistry.registerRecorder`), `ancre_point_de_controle` (`AttestationRegistry.anchor` d'un point de contrôle du journal, révision 0.2) |
| `entries[].block` | les dix champs de l'en-tête que la préimage de 11.3.1 engage, tels que `eth_getBlockByNumber(h, false)` les rend : `number`, `hash`, `parentHash`, `timestamp`, `stateRoot`, `transactionsRoot`, `receiptsRoot`, `gasUsed`, `gasLimit`, `baseFeePerGas` ; aucun autre (`logsBloom`, `miner`, `nonce`, `sha3Uncles`, `mixHash`, `extraData`, `size`, `difficulty` ne sont pas engagés, R3 F5) |
| `entries[].receipts` | **tous** les reçus du bloc, dans l'ordre des transactions : `type`, `status`, `cumulativeGasUsed`, `logs[]` (`address`, `topics`, `data`) ; aucun autre champ |
| `entries[].transaction_index` | indice, dans `receipts`, du reçu de la transaction prouvée |
| `entries[].log_index` | indice, dans les `logs` de ce reçu, du journal prouvé |
| `entries[].transaction_hash` | hachage déclaré de la transaction ; rapporté, non vérifié en version 0 (11.8) |

Quantités en hexadécimal minuscule sans zéro de tête (`0x0`, `0x3e40`),
hachages et adresses en hexadécimal minuscule de longueur fixe, comme CT-1 §3
(les adresses servies en casse mixte EIP-55 sont mises en minuscules par
l'exportateur).

**EX-11.2** Les reçus sont tous ceux du bloc parce que la racine se recalcule
sur tous (11.3.2). Ce n'est pas une divulgation supplémentaire : le
certificat porte déjà, dans le corps signé de la proposition, les
transactions brutes du bloc entier, qui ne se caviardent pas sans casser la
signature (R3 F18, F47). La variante « reçu cible et preuve Merkle-Patricia »
(R3 F27) est réservée à une version ultérieure (section 17).

Exemple : la capture du 2026-10-22 décrite par le digest R3 (bloc 15936,
ancre ; bloc 15940, clôture), valide contre le schéma ; ses racines et
hachages se recalculent.

<!-- schema: registre -->
```json
{
  "version": 0,
  "source": "réseau de développement noortrace-2124-dev, nœud v1, parcours npm run e2e:noorcore du 2026-10-22 (organisation e2e-1792701883432)",
  "entries": [
    {
      "role": "ancre",
      "block": {
        "number": "0x3e40",
        "hash": "0xc1a517ccab7e5eafa00a60cd883f534045eb3b6c74508b6567ef4946ee083ab0",
        "parentHash": "0x2ba23e0614563b438bfa9df1491c41f6bebfcaeb68acbc58c3207d99c986fded",
        "timestamp": "0x6ada75c7",
        "stateRoot": "0xb70484fbc4c8af4b825885d4334fb33ec7a5059e9e940bdd3eb50755324589d6",
        "transactionsRoot": "0x56310d8af51559551fa5f053674e21a9008a7038fded075670c957c380c01d30",
        "receiptsRoot": "0xf675d350c067d714bc3a4944fccd9ce99012a141ddba005c6ce58de91f9bf7aa",
        "gasUsed": "0x17ad1",
        "gasLimit": "0x1c9c380",
        "baseFeePerGas": "0x1"
      },
      "receipts": [
        { "type": "0x2", "status": "0x1", "cumulativeGasUsed": "0x17ad1", "logs": [
          { "address": "0xf4b146fba71f41e0592668ffbf264f1d186b2ca8",
            "topics": [
              "0x4450fd19f5dafd45e52f91aa82897967b7469e348fd7d5083f4e0515df90706e",
              "0xe50f265649a083eb9e26ebe31da52b3dc339bc3ff0b8482f4ac98a82cadb03fd",
              "0x000000000000000000000000f96f92a3a4ab61b39ae5f61c5d86e9fb3957a7cd"
            ],
            "data": "0x2970f32daf26845541b559f8505ddade17ab51994fab81cbfe0dbd81ab9671ee" }
        ] }
      ],
      "transaction_index": 0,
      "log_index": 0,
      "transaction_hash": "0x115c44660ed44074dbe375cd3ffce21570fce670949070c0c37b8ae3264d6db1"
    },
    {
      "role": "cloture",
      "block": {
        "number": "0x3e44",
        "hash": "0xfe3a9ac962db7cd4055eae754078a8c2d05c34c4328b1f4c5d6992623e840c72",
        "parentHash": "0x6787c2dc452f906d40e8886f0fa27e53f7320b168919dd121a418aeb064704c3",
        "timestamp": "0x6ada75cb",
        "stateRoot": "0x64175e8746ff46e32b3f93a673a791273c65b507bd83fb0f96305667f78cc67c",
        "transactionsRoot": "0x594bf831ae50f5031ef7c3049d981219cd9f0fb4abca939c659aeac4930741a7",
        "receiptsRoot": "0x91f22eca4fc679aca4f83a2aa6859d4eadb6efb5fa25934a33c1689ea14bb575",
        "gasUsed": "0x4cb90",
        "gasLimit": "0x1c9c380",
        "baseFeePerGas": "0x1"
      },
      "receipts": [
        { "type": "0x2", "status": "0x1", "cumulativeGasUsed": "0x4cb90", "logs": [
          { "address": "0x4ee6ecad1c2dae9f525404de8555724e3c35d07b",
            "topics": [
              "0x6d6cb8da98056d2abd84165b9f6d64d8097b1e28deaf23013228f6bdd5370fba",
              "0x0000000000000000000000000000000000000000000000000000000000000004",
              "0x8522299c1f8b3788afa7e43f02a2166e5142d71c514358f6a07903fdcfb2852b",
              "0x000000000000000000000000f39fd6e51aad88f6f4ce6ab8827279cfffb92266"
            ],
            "data": "0xfda1c202fd09678d669aa2b571d83ccccefaa26a712308aa81deb5390be23b8c0e276f6ddd536cf34002bcf73a87e04f09c91ac66839399253a0a78ce9b0c64b35bd2fa3a4b0cc97c4d1a4b7b617a1e39c4e77c0a68c397e4ee0989cf45b2a22000000000000000000000000000000000000000000000000000000006ada6b40000000000000000000000000000000000000000000000000000000006ada79500000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000006ada75cb00000000000000000000000000000000000000000000000000000000000000216532653a2f2f6532652d313739323730313838333433322f706572696f64652f3100000000000000000000000000000000000000000000000000000000000000" }
        ] }
      ],
      "transaction_index": 0,
      "log_index": 0,
      "transaction_hash": "0xb086fc581958ef04a93c2f3a5ee0fdb57b486afd246254dd1b2848ef93b9b00b"
    }
  ]
}
```

#### 11.2.2 `certificat-commit.json` (schéma `registre-v0.schema.json#/$defs/certificat_commit`)

`{ "version": 0, "certificates": [ … ] }`, un certificat par hauteur de bloc
nommée par `registre.json`, chacun étant le résultat (`result`) de
`noor_getCommitCertificate` tel que le nœud le rend (forme décrite dans
`chain/README.md` et `scripts/verify/README.md` ; exemple complet :
`test/fixtures/certificat-commit/certificat-8316.json`).

**EX-11.3** Le vérificateur ne lit, dans chaque certificat, que `height`,
`round`, `chainId`, `valsetHash`, `blockHash`, `proposal.line` et
`precommits[].line` ; les lignes sont relues octet par octet, jamais les
champs décodés à côté (`validatorId`, `bodyHash`, `sig`), ni `validatorSet`,
`validatorSetHash`, `canonical`, `quorum`, `retention`, `signing` (R3 F20,
F22 ; `scripts/verify/README.md`, « Ce qu'est un certificat de commit »).
La ligne de proposition est exigée en version 0 ; un certificat réduit aux
precommits n'est pas admis (sa sûreté n'est pas établie, R3 NV1).

#### 11.2.3 `validateurs.json` (schéma `validateurs-v0.schema.json`)

`{ "version": 0, "sets": [ { "from_height", "to_height", "validators": [ {
"id", "pubKeyHex" } ], "source" } ] }` : le ou les jeux que l'exportateur
**déclare**, dans la forme du fichier `validators.json` du réseau
(`chain/README.md`), avec leur intervalle de hauteurs (`to_height` nul : sans
borne haute) et leur provenance. La partie est déclarative : le quorum se
calcule toujours sur le jeu de l'ancre (R-2), et la partie ne sert qu'au
contrôle de cohérence R-3 et à guider le réviseur qui construit son ancre
(section 12). Elle PEUT être absente avec une raison.

### 11.3 Recalculs

#### 11.3.1 Hachage du bloc

**EX-11.4** `BFTBlockHash` = keccak256 (Keccak d'origine, celui de l'EVM) de
la préimage de 212 octets :

| Octets | Champ | Codage |
|---|---|---|
| 20 | `"noor/v1/bftblockhash"` | ASCII, `6e6f6f722f76312f626674626c6f636b68617368` |
| 32 | `parentHash` | brut |
| 8 | `number` | entier non signé grand-boutiste |
| 8 | `timestamp` | idem |
| 32 | `stateRoot` | brut |
| 32 | `transactionsRoot` | brut |
| 32 | `receiptsRoot` | brut |
| 8 | `gasUsed` | entier non signé grand-boutiste |
| 8 | `gasLimit` | idem |
| 32 | `baseFeePerGas` | entier grand-boutiste complété à gauche par des zéros |

Source : R3 F1 (préimage) et F4 (expérience). Les champs viennent de l'en-tête
de `registre.json`, jamais du corps signé de la proposition, dont le
validateur ne compare pas individuellement `gasLimit`, `baseFeeHex` ni un
`parentHash` nul (R3 F7, conséquence 2).

Exemple, bloc 8316 de la fixture publique
`test/fixtures/certificat-commit/bloc-8316.json` (recalculé pour cette
spécification ; même valeur que R3 F4) :

```text
préimage = 6e6f6f722f76312f626674626c6f636b68617368
           293cde1df216315a74cfa45851f246fd1e32f6d92734c26ac567be95968f1bc2
           000000000000207c 000000006ad8b09f
           6d3c48fd05042b6c6c65bec56affb2db5d7b1571a4f4df22b81f8410246de64a
           2b733fd11b9a29ec7ee2135b50c9e4b8e878088c95d613fbe287f9a22d91612b
           9a980c5c887bb493cffb54eb12dbbabfcaa6f27bedbbadd166797b91b4c75220
           000000000006a8d2 0000000001c9c380
           0000000000000000000000000000000000000000000000000000000000000001
BFTBlockHash = 0x8d74ec1247ecaa63a37d374b5757ef22b532577c4bd8145e2cc13f282cf2410c
             = hash du bloc = blockHash de certificat-8316.json
```

#### 11.3.2 Racine des reçus

**EX-11.5** `receiptsRoot` = racine du trie Merkle-Patricia d'Ethereum dont
les clés sont `RLP(i)` et les valeurs l'encodage de consensus du reçu `i`,
pour `i` de 0 au nombre de reçus moins un ; c'est `types.DeriveSha` de
go-ethereum v1.17.0, version que noorchain-core épingle (R3 F23, F24 ;
EIP-2718, statut Final, https://eips.ethereum.org/EIPS/eip-2718, R3 F25).
Règles exactes :

1. **RLP.** Chaîne d'octets `b` : `b` lui-même si `|b| = 1` et `b[0] < 0x80` ;
   `0x80 + |b|` ‖ `b` si `|b| ≤ 55` ; sinon `0xb7 + |L|` ‖ `L` ‖ `b`, `L` étant
   la longueur en grand-boutiste minimal. Liste de charge `P` (concaténation
   des encodages des éléments) : `0xc0 + |P|` ‖ `P` si `|P| ≤ 55`, sinon
   `0xf7 + |L|` ‖ `L` ‖ `P`. Un entier est la chaîne de ses octets
   grand-boutistes minimaux (zéro : chaîne vide).
2. **Bloom d'un reçu** (256 octets, nuls au départ). Pour chaque journal, pour
   `d` pris dans l'adresse (20 octets) puis chaque sujet (32 octets) :
   `h` = keccak256(`d`) ; pour `k` dans 0, 2, 4 : `n` = ((`h[k]` × 256) +
   `h[k+1]`) & 0x7ff ; l'octet d'indice `255 − (n >> 3)` reçoit le bit
   `1 << (n & 7)` (go-ethereum v1.17.0, `core/types/bloom9.go:143-158`, `bloomValues`). Le
   bloom n'est pas servi dans les reçus de noorcore et se recalcule toujours
   (R3 F28).
3. **Encodage d'un reçu.** `C` = RLP([`statut`, `cumulativeGasUsed`, `bloom`,
   journaux]) où `statut` est la chaîne vide pour `status` = `0x0` et l'octet
   `01` pour `0x1` ; chaque journal est RLP([adresse (20 octets), [sujets
   (32 octets chacun)], données]). Reçu de `type` 0 : `C` ; de `type` 1 à 4 :
   l'octet de type ‖ `C` (go-ethereum v1.17.0, `core/types/receipt.go`,
   `receiptRLP`, `statusEncoding`, `EncodeIndex`, R3 F24). Un reçu de type 2
   encodé comme un reçu ancien donne une autre racine (R3 F26).
4. **Trie.** Clés en quartets. Pour un ensemble de couples (clé, valeur) :
   un seul couple donne une feuille [HP(clé, feuille), valeur] ; un préfixe
   commun non vide de longueur `p` donne une extension [HP(préfixe,
   extension), réf(nœud des suffixes)] ; sinon une branche de 17 éléments
   dont l'élément `d` (0 à 15) est réf(nœud des couples dont la clé commence
   par `d`, privée de ce quartet) ou la chaîne vide, et l'élément 16 la
   valeur de clé vide ou la chaîne vide. HP (hex-prefix) : drapeau `f` = 2
   pour une feuille, 0 pour une extension ; longueur impaire : premier octet
   `((f + 1) << 4) | q₀` puis les quartets suivants par paires ; paire :
   octet `f << 4` puis les paires. réf(`n`) = `n` si |RLP(`n`)| < 32, sinon
   keccak256(RLP(`n`)). Racine = keccak256(RLP(nœud de tous les couples)) ;
   sans reçu, keccak256(`80`).

Ces règles, écrites pour cette spécification, redonnent la racine servie des
blocs 15932, 15936, 15940 (un reçu de type 2) et 16324 (trois reçus de types
2, 2 et 0) de la capture R3 ; les vecteurs de l'annexe A les confrontent à
go-ethereum.

#### 11.3.3 Certificat de commit

**EX-11.6** Lecture des lignes : celle du vérificateur
`scripts/verify/README.md` (« Ce que le vérificateur accepte : ce que le
décodeur du nœud accepte »), ni plus ni moins ; une ligne acceptée sous une
forme non canonique lève AV-R-2.

Révision 0.4 : pour que ce texte se suffise, la table suivante reprend cette
lecture ; elle est celle du décodeur du nœud (`encoding/json`,
`VerifyEnvelope` et le répartiteur de `core/consensus`), dont les verdicts
sont épinglés par les vecteurs de parité produits par le code Go de noorcore
(`test/certificatCommit.test.js`, `core/consensus/signing_vectors_test.go`).
Une ligne acceptée dont les octets ne sont pas ceux que l'encodeur du nœud
produirait pour les mêmes valeurs (forme non canonique : casse, doublon,
membre inconnu, espaces ou ordre, base64 non canonique, `0X` ou majuscules,
`Voter` ou `proposer` vide, `Type` absent ou différent de 2, entier absent ou
`null`) lève AV-R-2 ; un refus rend la ligne invalide (R-5 échoue,
EX-11.14).

| Élément | Accepté | Refusé |
|---|---|---|
| noms de membres de l'enveloppe et du corps | comparés sans la casse, au sens de Go (`Domain`, `BODY`, `ſ` pour `s`, signe kelvin pour `k`) ; en double, la dernière occurrence retenue ; membres inconnus ignorés ; espaces et ordre quelconques ; révision 0.9 : la valeur d'un membre inconnu est toute valeur JSON valide, y compris un littéral numérique de toute longueur, lu sur toute sa longueur, qu'une implémentation ne borne pas autrement que par la longueur de la ligne (§15.1) ; membre inconnu, espace ou ordre différent de l'encodeur du nœud laissent la ligne acceptée et lèvent AV-R-2 | nom différent (`domaine`) |
| champs d'octets (`valsetHash`, `blockHash`, `bodyHash`, `sig`) | base64 standard à bits de bourrage non nuls, `\n` ou `\r` dans la chaîne | alphabet URL, bourrage absent ou mal placé |
| entiers (`height`, `round`, `Height`, `Round`) | tout littéral entier JSON de 0 à 2⁶⁴ − 1 ; absent ou `null`, lu 0 comme le décodeur | `8328.0`, `"8328"`, négatif ; valeur lue (0 pour absent ou `null`) différente de celle du certificat |
| `blockHash` d'un corps | `0x` ou `0X`, chiffres hexadécimaux en majuscules | sans préfixe, `null`, absent |
| `Voter` d'un precommit | vide ou `null` : le signataire est le `validatorId` | présent et différent du `validatorId`, même fait d'espaces |
| `proposer` d'une proposition | vide ou `null`, ou fait seulement d'espaces au sens de `strings.TrimSpace` : le signataire est le `validatorId` | présent, non vide après retrait des espaces, et différent du `validatorId` |
| `Type` d'un precommit | absent, `null`, ou entier de 0 à 255 différent de 2 : le type du vote est celui de l'enveloppe (EX-11.14) | non entier (`2.0`), chaîne, négatif, au-delà de 255 |
| types des membres connus d'un corps (révision 0.4) | `Proposal` : `height`, `round`, `timestamp`, `gasUsed`, `gasLimit`, `polkaRound` entiers de 0 à 2⁶⁴ − 1 ; `proposer`, `baseFeeHex` chaînes ; `blockHash`, `parentHash`, `stateRoot`, `receiptsRoot`, `txRoot` hachages (`0x` ou `0X` et 64 chiffres hexadécimaux) ; `txsRaw` tableau de chaînes base64 ; `polkaLines` tableau de chaînes ; `sig` chaîne base64. `Vote` : `Height`, `Round` entiers, `Voter` chaîne, `Type` entier de 0 à 255, `BlockHash` hachage, `Sig` chaîne base64. `null` admis pour tout membre sauf un hachage, et lu comme la valeur nulle du type | un membre connu d'un autre type (nombre pour une chaîne, chaîne pour un entier, objet pour un tableau…), `null` pour un hachage : ligne refusée, comme le nœud refuse de la décoder ; seuls les membres connus sont typés, les membres inconnus sont ignorés (vecteur `invalide-proposition-membre-mal-type`, EX-A.23) |

**EX-11.7** Condensé signé par chaque validateur (R3 F11 ;
`core/consensus/signing.go` de noorchain-core) :

```text
sha256( "noor/v1/bft-sign|" ‖ LP("noor/v1/bft") ‖ LP(chainId) ‖ LP(type) ‖ LP(validatorId)
        ‖ valsetHash (32) ‖ u64be(height) ‖ u64be(round) ‖ blockHash (32) ‖ bodyHash (32) )
LP(x)    = longueur de x sur 4 octets grand-boutistes ‖ x
bodyHash = sha256(octets d'origine du corps de la ligne)
type     = "CONS_PROPOSAL" ou "CONS_PRECOMMIT"
```

Signature secp256k1 de 65 octets `R ‖ S ‖ V`, `S` bas, `V` dans {0, 1} ; la
clé recouvrée, sous forme non compressée, égale la clé du validateur nommé,
ramenée à la même forme (R3 F12). Complément du 2026-12-27, jeu post-quantique (`core/consensus/pq.go` et `docs/POST_QUANTUM_2.1.md` de noorchain-core) : quand le jeu de l'ancre retenu par R-2 est post-quantique (EX-11.8), le domaine attendu de chaque ligne est `noor/v2/bft` et non `noor/v1/bft`, le condensé se calcule avec le préfixe `"noor/v2/bft-sign|"` et `LP("noor/v2/bft")`, et la ligne porte, après `sig`, un membre `sigPq` : signature ML-DSA-65 (FIPS 204) de 3309 octets, en base64, des 32 octets du même condensé, sous le contexte `noor/v2/bft`, vérifiée contre la clé `pqPubKeyHex` du validateur nommé. Les DEUX signatures sont exigées : une ligne dont l'une manque ou ne se vérifie pas est refusée, et son signataire n'est pas compté. Contre un jeu qui n'est pas post-quantique, le domaine attendu reste `noor/v1/bft` et une ligne qui porte un `sigPq` non vide est refusée ; `sigPq` absent, `null` ou vide y vaut absent. Le binaire emploie `crypto/mldsa` de la bibliothèque standard de Go, la référence JavaScript `@noble/post-quantum` ; la chaîne signe avec `cloudflare/circl` : `test/fixtures/certificat-commit/post-quantique/` porte un certificat réel et un vecteur que les trois vérifient.

**EX-11.8** Hachage d'un jeu (R3 F14) : sha256(`"noor/v1/valsethash|"` ‖ pour
chaque identifiant pris dans l'ordre croissant de ses octets : identifiant ‖
`00` ‖ octets de la clé publique **tels que déclarés** ‖ `00`). Deux
déclarations de la même clé sous deux formes (65 octets non compressée, 33
octets compressée) donnent deux hachages : le jeu de l'ancre reprend les clés
telles que le réseau les configure. Quorum de `N` validateurs :
`⌊(N + f) / 2⌋ + 1`, `f = ⌊(N − 1) / 3⌋`, soit 3 pour 4 (R3 F15). Complément du 2026-12-27 : un validateur peut porter `pqPubKeyHex`, clé publique ML-DSA-65 de 1952 octets (`0x` et 3904 chiffres hexadécimaux minuscules) ; un jeu est post-quantique quand TOUS ses validateurs en portent une. Un jeu où seuls certains en portent, où deux validateurs portent la même, ou dont une clé n'a pas 1952 octets est refusé au chargement, comme le nœud le refuse (N-1 pour l'ancre, R-1 pour `validateurs.json`). Hachage d'un jeu post-quantique : sha256(`"noor/v2/valsethash|"` ‖ pour chaque identifiant dans le même ordre : identifiant ‖ `00` ‖ clé publique telle que déclarée ‖ `00` ‖ clé ML-DSA-65 ‖ `00`) ; le quorum ne change pas.

#### 11.3.4 Journaux d'événements

**EX-11.9** Le journal prouvé est `receipts[transaction_index].logs[log_index]`
de son entrée ; sa forme selon le rôle :

| Rôle | Contrat de l'ancre | `topics[0]` (keccak256 de la signature, R3 F33-F35) | Autres sujets | `data` |
|---|---|---|---|---|
| `cloture` | `period_registry` | `0x6d6cb8da98056d2abd84165b9f6d64d8097b1e28deaf23013228f6bdd5370fba` | `[1]` id, `[2]` `periodHash`, `[3]` relayeur | mots de 32 octets : `w0` orgId, `w1` journalId, `w2` root, `w3` periodStart, `w4` periodEnd, `w5` firstSeq, `w6` lastSeq, `w7` version, `w8` = `0x140` (position de `uri`), `w9` publishedAt ; puis la longueur de `uri` et ses octets complétés à un multiple de 32 |
| `ancre` | `attestation_registry` | `0x4450fd19f5dafd45e52f91aa82897967b7469e348fd7d5083f4e0515df90706e` | `[1]` empreinte, `[2]` émetteur | 32 octets : `docType` |
| `inscription` | `recorder_registry` | `0xe29e846d78f0b22a87c669add67dec8daa3b0935e6f4c96d7f627a60e7ae44ec` | `[1]` orgId, `[2]` chainKey, `[3]` journalId | 64 octets : clé Ed25519, relayeur |
| `ancre_point_de_controle` (révision 0.2) | `attestation_registry` | `0x4450fd19f5dafd45e52f91aa82897967b7469e348fd7d5083f4e0515df90706e` (même événement `Anchored`) | `[1]` empreinte du point, `[2]` émetteur | 32 octets : `docType` du point, `0x72c486c933f8fb8fef2c726539023e8fd80113cc0ca89e3fdf1314d553932178` |

Signatures :
`PeriodSubmitted(uint256,bytes32,bytes32,bytes32,bytes32,uint64,uint64,uint64,uint64,uint32,address,string,uint64)`,
`Anchored(bytes32,address,bytes32)`,
`RecorderRegistered(bytes32,address,bytes32,bytes32,address)`
(`contracts/PeriodRegistry.sol`, `AttestationRegistry.sol`,
`RecorderRegistry.sol` ; disposition des données observée sur la capture R3,
F38). Un entier (`uint64`, `uint32`) ou une adresse occupe un mot dont les
octets de tête sont nuls.

### 11.4 Vérifications R-1 à R-10

| Id | Vérification | En anglais | Ancre nécessaire | Portée |
|---|---|---|---|---|
| R-1 | Parties conformes et appariées | parts well-formed and matched | non | parties |
| R-2 | Jeu de validateurs de l'ancre | validator set of the anchor | oui | chaque certificat |
| R-3 | Cohérence de `validateurs.json` | consistency of `validateurs.json` | non | chaque certificat |
| R-4 | Identifiant de chaîne | chain identifier | oui | chaque certificat |
| R-5 | Signatures et quorum | signatures and quorum | oui | chaque certificat |
| R-6 | Hachage du bloc | block hash | non | chaque entrée |
| R-7 | Racine des reçus | receipts root | non | chaque entrée |
| R-8 | Contrat émetteur | emitting contract | oui | chaque entrée |
| R-9 | Événement et valeurs de la période | event and period values | non | entrées `cloture` et `ancre` |
| R-10 | Inscriptions | registrations | non | entrées `inscription` |
| R-11 | Ancre d'un point de contrôle du journal (révision 0.2) | anchor of a journal checkpoint | non (le contrat est comparé par R-8) | entrée `ancre_point_de_controle` |

Le statut d'une vérification qui porte sur plusieurs certificats ou entrées est
`echoue` si l'une échoue, sinon `non_execute` si l'une n'est pas exécutée, sinon
`reussi`.

**EX-11.10 (R-1, parties)** `registre.json` et `certificat-commit.json` sont
présents, exploitables (objets JSON, limites de EX-4.13, bornes de 15.1) et conformes à
leurs schémas ; chaque hauteur `block.number` d'une entrée a exactement un
certificat de même `height`, et chaque certificat sert au moins une entrée ;
`transaction_index` désigne un reçu et `log_index` un journal de ce reçu.
Sinon R-1 échoue et R-2 à R-10 sont `non_execute`, raison
`prerequis_en_echec`. Révision 0.4 : « exploitables » comprend la lecture
d'EX-4.16, forme canonique comprise : `registre.json` ou
`certificat-commit.json` à nom de membre en double, à nombre non entier ou
hors de l'intervalle sûr (par exemple `"required": 3.0`, membre informatif
d'un certificat), ou à substitut isolé, fait échouer R-1, au lieu d'être lu
en dernière occurrence ou par sa valeur. Les lignes de certificat, chaînes
JSON, se lisent par EX-11.6. Partie déclarée présente mais absente du
répertoire : EX-4.11, point 1 (R-1 `non_execute`, `prerequis_en_echec`, D-2
en échec). Les deux implémentations appliquent la forme canonique.

**EX-11.11 (R-2, jeu de l'ancre)** Pour chaque certificat de hauteur `h`,
l'ancre `registry` déclare un jeu dont l'intervalle `[from_height, to_height]`
contient `h`, et le hachage de ce jeu (EX-11.8) égale `valsetHash` du
certificat. Pas d'ancre `registry`, ou pas de jeu pour `h` : `non_execute`
(`ancre_absente`). Hachage différent : `echoue` ; c'est le cas d'un certificat
signé par un jeu substitué, même cohérent avec `validateurs.json`.

**EX-11.12 (R-3, `validateurs.json`)** `validateurs.json` est exploitable et
conforme à son schéma, et, pour chaque certificat de hauteur `h`, déclare un
jeu dont l'intervalle contient `h` et dont le hachage égale `valsetHash`.
Partie absente : `non_execute`, avec la raison de EX-4.3 (`hors_perimetre_version`
si la raison déclarée est exactement « hors périmètre CT-1 », `partie_absente`
sinon), sans effet sur le statut du contrôle. Un dossier qui déclare un autre
jeu que celui qui a signé échoue. Révision 0.4 : `validateurs.json` sans
forme canonique (EX-4.16) fait échouer R-3 ; ses jeux se chargent comme ceux
du fichier d'ancres (EX-12.2, identifiants après retrait des espaces) ;
absente du répertoire alors que l'index la déclare présente : R-3
`non_execute`, `prerequis_en_echec` (EX-4.11, point 1), sans effet sur le
statut du contrôle 8.

**EX-11.13 (R-4, chaîne)** Pour chaque certificat, `chainId` égale, octet pour
octet, `registry.chain_id` de l'ancre. Le `chainId` est lié à chaque signature
(EX-11.7), mais un même jeu de validateurs réutilisé sur un autre réseau y
signe des certificats tout aussi valides (`scripts/verify/README.md`, « Ce
que le vérificateur ne prouve pas ») : seule cette comparaison écarte un
certificat d'une autre chaîne.

**EX-11.14 (R-5, signatures et quorum)** Exécutée si R-2 a réussi pour ce
certificat. Révision 0.9 : un certificat de hauteur `0x0` n'existe pas (la
genèse n'est jamais décidée par le BFT) : un `certificat-commit.json` qui en
porte un fait échouer R-1, avant toute R-5, qui n'a donc pas à le refuser ;
l'outil qui juge un certificat seul, sans R-1
(`scripts/verify/certificat-commit.mjs`), le refuse par sa structure.
La ligne de proposition est une enveloppe `CONS_PROPOSAL` valide
et chaque ligne de precommit une enveloppe `CONS_PRECOMMIT` valide :
domaine `noor/v1/bft`, `chainId`, `valsetHash`, hauteur, tour et
`blockHash` égaux à ceux du certificat, `bodyHash` égal au sha256 des octets
d'origine du corps, corps cohérent (hauteur, tour, bloc ; `proposer` ou
`Voter` égal au signataire quand il est renseigné, selon la table d'EX-11.6),
signature selon EX-11.7 sous la clé, dans le jeu de l'ancre, du
validateur nommé (R3 F13). Les signataires des precommits sont distincts et
au moins aussi nombreux que le quorum du jeu de l'ancre (R3 F15, F16). Une
seule ligne invalide fait échouer R-5, même si les autres suffisent
(`scripts/verify/README.md`).

Révision 0.4, correction : la version 0.3 exigeait ici « vote de type 2 pour
un precommit », ce que contredisait EX-11.6, dont la lecture tolère l'absence
de `Type`. Règle : le type d'un vote est celui de son enveloppe, `type` =
`CONS_PRECOMMIT`, que la signature couvre (`LP(type)` du condensé d'EX-11.7) ;
une enveloppe d'un autre type (`CONS_PREVOTE`) dans `precommits` est une
ligne invalide. Le membre `Type` du corps n'est pas comparé à ce type : absent,
`null`, ou entier de 0 à 255 différent de 2, il est accepté et lève AV-R-2 ;
un `Type` non entier, chaîne, négatif ou supérieur à 255 rend la ligne
invalide (table d'EX-11.6). Motif : CT-4 §9.2 décrit le corps `Vote` (membres
`Height`, `Round`, `Voter`, `Type`, `BlockHash`, `Sig`) et renvoie à la
lecture tolérante d'EX-11.6 ; le nœud ne compare pas `Vote.Type` au type de
l'enveloppe et son répartiteur impose celui de l'enveloppe ; les vecteurs de
parité de noorcore acceptent `corps_Type_1_sous_enveloppe_precommit` et
`corps_Type_null`, et refusent `corps_Type_2.0`, `corps_Type_chaine`,
`corps_Type_256` (`test/certificatCommit.test.js`). Refuser une ligne que le
nœud a comptée déclarerait invalide un bloc réellement décidé, sans rien
gagner en sûreté : ce que le validateur a signé comme precommit est le type de
l'enveloppe. Aucun vecteur de `spec/vecteurs/ct-6` ni de `spec/vecteurs/ct-4`
ne porte ce cas ; EX-A.23 le publie.

**EX-11.15 (R-6, hachage du bloc)** Pour chaque entrée : `BFTBlockHash` des
champs de `block` (EX-11.4) égale `blockHash` du certificat de même hauteur
et égale `block.hash` ; `block.number` égale `height` du certificat.

**EX-11.16 (R-7, racine des reçus)** Pour chaque entrée : la racine recalculée
sur `receipts` (EX-11.5) égale `block.receiptsRoot`.

**EX-11.17 (R-8, contrat émetteur)** Exécutée pour une entrée si R-6 et R-7 ont
réussi pour elle. L'adresse du journal prouvé égale l'adresse que l'ancre
déclare pour le rôle (`period_registry`, `attestation_registry`,
`recorder_registry`). L'adresse du journal est engagée par l'encodage du reçu
(EX-11.5, règle 3) et suffit à dire quel contrat a émis l'événement (R3,
conséquence 6). Pas d'ancre `registry` : `non_execute` (`ancre_absente`).

**EX-11.18 (R-9, événement et valeurs de la période)** Exécutée pour une
entrée `cloture` ou `ancre` si R-6 et R-7 ont réussi pour elle et si P-1 a
réussi. Le journal a le nombre de sujets (4 pour `cloture`, 3 pour `ancre`),
le `topics[0]` et la disposition de `data` de EX-11.9, octets de remplissage
nuls, et :

- `cloture` : `topics[2]` = `periodHash` recalculé (CT-1 §10.2) ; `w0` =
  `org_id`, `w1` = `journal_id`, `w2` = `root`, `w3` = `period_start`, `w4` =
  `period_end`, `w5` = `first_seq`, `w6` = `last_seq`, `w7` = `version`
  (0), tous lus dans `manifeste.json` ; `w9` = `block.timestamp` de l'entrée
  (le contrat y écrit l'horodatage du bloc, R3 F36, F38) ;
- `ancre` : `topics[1]` = keccak256(`org_id` ‖ `journal_id` ‖ `periodHash`),
  préimage de 96 octets (CT-1 §10.4) ; `data` =
  keccak256(UTF-8(`"noortrace/periode/v0"`)) =
  `0x2970f32daf26845541b559f8505ddade17ab51994fab81cbfe0dbd81ab9671ee`
  (`DOC_TYPE_PERIODE` de `scripts/lib/noortrace.mjs`, R3 F38).

`publishedAt` ne prouve pas l'heure de la clôture : c'est l'horloge du
proposant, bornée par les validateurs à 15 s dans leur futur et non
antérieure au parent (R3 F8), donc une heure déclarée.

**EX-11.19 (R-10, inscriptions)** Exécutée pour chaque entrée `inscription` si
R-6 et R-7 ont réussi pour elle, si P-1 a réussi et si `cles.json` est
conforme à son schéma avec des `key_id` et des `public_key` uniques (première
partie de E-8). Le journal a la forme de EX-11.9 (4 sujets, 64 octets de
données) ; `topics[1]` = `org_id` et `topics[3]` = `journal_id` du
manifeste ; la clé Ed25519 (`data`, premier mot) est la `public_key` d'une clé
de `cles.json` (CT-1 §11.2). Si l'entrée `ancre` a passé R-6 et R-7 et que
des entrées inscrivent la clé de `manifeste.recorder_key_id`, au moins l'une
d'elles a pour clé de chaîne (`topics[2]`, 20 derniers octets) l'émetteur de
l'ancre (`topics[2]` de son journal) : la clé de chaîne qui a signé l'ancre est
celle sous laquelle la clé du manifeste est inscrite (CT-2 EX-11.19). Les
autres inscriptions de cette clé, sous une autre clé de chaîne, ne font pas
échouer R-10 et lèvent AV-R-3 : `RecorderRegistry.registerRecorder` permet de
réinscrire la même clé Ed25519 sous une nouvelle clé de chaîne une fois
l'ancienne révoquée, et le dossier peut joindre l'ancienne inscription.
Aucune inscription de la clé du manifeste sous l'émetteur de l'ancre, alors
qu'il en existe sous d'autres clés de chaîne : R-10 échoue. Aucune entrée
`inscription` : `non_execute` (`partie_absente`), sans effet sur le statut du
contrôle, quel que soit l'état de P-1 et de `cles.json` (révision 0.9 :
l'absence d'entrée est jugée avant les prérequis). Aucune inscription de la
clé du manifeste : AV-R-1, quand P-1 a réussi (révision 0.9 : sans P-1
réussie, la clé du manifeste n'est pas établie et AV-R-1 n'est pas levé).

**EX-11.23 (rôle `ancre_point_de_controle` ; révision 0.2)** `registre.json`
admet au plus une entrée de rôle `ancre_point_de_controle`, de la même forme
que les autres (11.2.1 : en-tête engagé, tous les reçus du bloc,
`transaction_index`, `log_index`, `transaction_hash` déclaré), dont le journal
prouvé est un événement `Anchored` d'`AttestationRegistry` (EX-11.9) ;
`certificat-commit.json` porte le certificat de son bloc. Le schéma
`registre-v0` est étendu de façon compatible (valeur d'énumération, au plus une
entrée de ce rôle, dix-sept entrées au plus) : tout `registre.json` de la
version 0.1 reste valide. Cette entrée est soumise comme les autres à R-1
(appariement avec son certificat, indices), R-2, R-4 et R-5 (son certificat),
R-6 et R-7 (son bloc et ses reçus) et R-8 (son émetteur est
`attestation_registry` de l'ancre) ; R-9 ne la concerne pas (elle reste
limitée à `cloture` et `ancre`), R-10 non plus. L'exportateur ne l'ajoute que
quand le point couvrant du dossier porte une ancre au registre (CT-5 §10,
EX-13.16) ; sans elle, la référence de la partie est déclarative (EX-11.25).

**EX-11.24 (R-11, ancre d'un point de contrôle du journal)** Exécutée pour
l'entrée `ancre_point_de_controle` si R-6 et R-7 ont réussi pour elle. Trois
règles :

1. **forme** : le journal a 3 sujets, `topics[0]` égal au sujet d'`Anchored`
   (EX-11.9), et 32 octets de `data` égaux au `docType` d'un point de contrôle
   (`0x72c486c933f8fb8fef2c726539023e8fd80113cc0ca89e3fdf1314d553932178`) ; un
   `docType` de période (`0x2970…71ee`) ou tout autre est un échec : une ancre
   de période relabellisée en ancre de point ne passe pas (CT-5 R2-F45 : un
   sens nouveau est un libellé nouveau) ;
2. **rattachement à la partie** : si la partie `points-de-controle.json` est
   présente, `anchors.registry` non nul et K-2 réussie, `topics[1]` égale
   `keccak256(org_id ‖ journal_id ‖ checkpoint_hash)` recalculée (`org_id` et
   `journal_id` de l'événement, préimage de 96 octets, CT-1 §10.6), et l'entrée
   désigne la référence de la partie : `block.number` égal à `block_number`,
   `block.hash` à `block_hash`, `transaction_hash` à `transaction_hash` (deux
   valeurs déclarées, comparées entre elles, non vérifiées, 11.8), `log_index`
   de l'entrée à `log_index` de la partie, le journal prouvé étant
   `receipts[transaction_index].logs[log_index]` ; sinon R-11 est `non_execute`
   (`partie_absente`, détail « entrée sans partie points-de-controle.json à
   rattacher », ou `prerequis_en_echec` si K-2 n'a pas réussi), la règle 1
   ayant été appliquée ;
3. **émetteur** : si R-10 a réussi et prouve au moins une inscription de la clé
   `checkpoint.key_id` du point, l'émetteur de l'ancre (`topics[2]`, 20
   derniers octets) est la clé de chaîne de l'une de ces inscriptions, sinon
   R-11 échoue (même règle que R-10 pour la clé du manifeste, EX-11.19) ;
   aucune inscription de cette clé dans le dossier : AV-K-3, sans échec ;
   révision 0.9 : si R-10 n'a pas réussi pour une autre raison que l'absence
   d'entrée `inscription` (`echoue`, ou `non_execute` sous
   `prerequis_en_echec`), la règle 3 n'est pas appliquée et R-11 est
   `non_execute`, `prerequis_en_echec` (EX-5.5), sans AV-K-3.

Statut : `echoue` si une règle appliquée ne tient pas ; `reussi` si les trois
tiennent ; `non_execute` sinon, avec la raison dite (`prerequis_en_echec`
quand R-10 n'a pas réussi, règle 3). Aucune entrée
`ancre_point_de_controle` : `non_execute` (`partie_absente`), sans effet sur
le statut du contrôle 8 (EX-11.20), comme R-10 sans inscription. R-11 réussie
donne à `inclusion` de `facts.checkpoint.registry` la valeur `prouvee`
(EX-11.25) et, dans un contrôle 8 réussi, la clause registre de FK (EX-6.16).
Son `detail` nomme le bloc, l'émetteur et le `docType` lu.

### 11.5 Statut du contrôle 8

**EX-11.20** `registre` ou `certificat_commit` absent : contrôle 8
`non_execute`, avec la raison de EX-4.3. Sinon : `echoue` si l'une de R-1 à
R-11, K-8 (révision 0.2, EX-5.8, EX-11.24, EX-11.25) ou N-4 (EX-12.5),
échoue ; sinon `reussi` si R-1, R-2 et R-4 à R-9 réussissent ; sinon
`non_execute`, avec la raison que choisit EX-6.5 parmi celles de R-1, R-2,
R-4 à R-9. R-3, R-10, R-11, K-8 et N-4 non exécutées n'empêchent pas la
réussite. Révision 0.4 : comme pour le contrôle 4 (EX-9.18), K-8 en échec
rend le contrôle 8 `echoue` même quand `registre` ou `certificat_commit` est
absente ou déclarée absente. R-9 non exécutée parce que P-1 n'a pas réussi
(EX-5.4), notamment quand `evenement.json` est inexploitable (EX-5.15), rend
le contrôle 8 `non_execute`, `prerequis_en_echec`, même si toutes les autres
R- réussissent : le binaire Go le fait, l'implémentation de référence rendait
`reussi` et doit changer (section 16).

### 11.6 Avertissements et valeurs rapportées

| Avertissement | Condition |
|---|---|
| AV-R-1 | Aucune inscription de la clé du manifeste : l'émetteur de l'ancre n'est relié à aucune clé d'enregistreur. |
| AV-R-2 | Ligne de certificat acceptée sous une forme non canonique (EX-11.6). |
| AV-R-3 | Inscription de la clé du manifeste sous une autre clé de chaîne que l'émetteur de l'ancre, à côté d'une inscription sous l'émetteur (EX-11.19). |
| AV-R-4 | (complément du 2026-11-19) Contrôle 8 réussi, vérification R-4, avec le registre d'essai : `registry.chain_id` vaut `noortrace-2124-dev` (EX-6.23). Sans valeur de preuve hors des essais ; rend le contrôle 8 sans valeur de preuve (EX-6.24, EX-6.25). |
| AV-K-1, AV-K-3 | (révision 0.2) Référence au registre d'un point de contrôle du journal déclarative ; émetteur de l'ancre d'un point non relié à une inscription (11.9). |
| AV-K-2, AV-K-4 | (révision 0.2) `checkpoint_ts` postérieur au jeton du point ; jeton du point postérieur de plus de 3600 s à `checkpoint_ts` (9.9). |

**EX-11.21** Pour le contrôle 8, le rapport porte au moins : `chain_id`,
`entries` (liste `{role, block_number, block_hash, block_time (RFC 3339
UTC de block.timestamp), transaction_index, transaction_hash_declared,
emitter, event}` où `event` donne les valeurs décodées de EX-11.9),
`certificates` (liste `{height, valset_hash, set_source (source du jeu de
l'ancre), set_size, quorum, signers (identifiants)}`). Révision 0.2 :
`entries[].role` admet `ancre_point_de_controle` (son `event` donne
`fingerprint`, `issuer`, `docType` comme pour `ancre`), et
`facts.checkpoint.registry` porte la référence de l'ancre du point (EX-11.25).

### 11.7 Énoncé produit

**EX-11.22** Quand le contrôle 8 réussit, il fournit à l'énoncé de la section
6 :

- français : « sur le registre `<chain_id>`, la clôture de cette période
  (organisation `<org_id>`, journal `<journal_id>`) figure au bloc
  `<h_cloture>` (heure déclarée par le bloc : `<t_cloture>` UTC), émise par le
  contrat `PeriodRegistry` `<adresse>`, et son ancre `<empreinte>` au bloc
  `<h_ancre>` (heure déclarée `<t_ancre>` UTC), émise par `AttestationRegistry`
  `<adresse>` pour l'émetteur `<émetteur>` », suivi, si R-10 a réussi pour la
  clé du manifeste, de « , clé de chaîne inscrite au bloc `<h_inscription>`
  pour la clé d'enregistreur `<recorder_key_id>` », et, si N-4 a réussi, de
  « , que le réviseur tient pour la clé de chaîne de `<recorder_key_id>` »,
  puis de `␣;␣` et de la proposition de signature ci-dessous ;
- anglais : “on registry `<chain_id>`, the closing of this period
  (organisation `<org_id>`, journal `<journal_id>`) is in block
  `<h_cloture>` (time declared by the block: `<t_cloture>` UTC), emitted by
  contract `PeriodRegistry` `<address>`, and its anchor `<fingerprint>` in
  block `<h_ancre>` (declared time `<t_ancre>` UTC), emitted by
  `AttestationRegistry` `<address>` for issuer `<issuer>`”, “, chain key
  registered in block `<h_inscription>` for recorder key
  `<recorder_key_id>`”, “, which the reviewer holds as the chain key of
  `<recorder_key_id>`”, puis `;␣` et la proposition de signature
  ci-dessous.

Complément du 2026-11-23 : dans l'énoncé, `<chain_id>` et, dans les deux
mentions de la clé de chaîne, `<recorder_key_id>` sont suivis de la mention
d'EX-6.8 quand AV-R-4 ou AV-N-1 les désignent ; la proposition elle-même ne
change pas.

Proposition de signature. Les certificats de `certificat-commit.json` sont
groupés par jeu de l'ancre que R-2 a retenu pour leur hauteur ; les groupes
sont pris dans l'ordre de leur plus petite hauteur. Pour chaque groupe,
`<n>` est le plus petit nombre de signataires distincts des precommits parmi
ses certificats, tous vérifiés par R-5 (chaque bloc du groupe en compte au
moins autant), `<N>` la taille du jeu, `<valset_hash>` son hachage (EX-11.8)
et `<set_source>` sa `source`. Avec un seul groupe :

- français : « chacun de ces blocs est signé par `<n>` des `<N>` validateurs
  du jeu `<valset_hash>` que le réviseur déclare (`<set_source>`) » ;
- anglais : “each of these blocks is signed by `<n>` of the `<N>` validators
  of set `<valset_hash>` declared by the reviewer (`<set_source>`)”.

Avec k ≥ 2 groupes, la proposition joint les k morceaux par `,␣` et, devant le
dernier, par `␣et␣` (anglais `,␣` et `␣and␣`). Le premier morceau est « les
blocs `<hauteurs>` sont signés par `<n>` des `<N>` validateurs du jeu
`<valset_hash>` que le réviseur déclare (`<set_source>`) » (“blocks
`<hauteurs>` are signed by `<n>` of the `<N>` validators of set
`<valset_hash>` declared by the reviewer (`<set_source>`)”), les suivants
« les blocs `<hauteurs>` par `<n>` des `<N>` validateurs du jeu
`<valset_hash>` que le réviseur déclare (`<set_source>`) » (“blocks
`<hauteurs>` by …”) ; pour un groupe d'un seul certificat, « le bloc `<h>` est
signé par », « le bloc `<h>` par » (“block `<h>` is signed by”, “block `<h>`
by”). `<hauteurs>` : les hauteurs des certificats du groupe, croissantes,
jointes par `,␣` et, devant la dernière, par `␣et␣` (`␣and␣`).

`PeriodSubmitted` n'existe que si le contrat a vérifié le seuil du jeu
d'approbateurs assigné à l'organisation (R3 F36) ; l'énoncé ne le dit pas
parce que le code à l'adresse de l'ancre n'est pas prouvé par la version 0
(R3 NV7, section 17).

### 11.8 Ce que le contrôle 8 ne prouve pas

La légitimité du jeu de validateurs (le réviseur la déclare, R3 NV5) ; le code
des contrats aux adresses de l'ancre (R3 NV7) ; un fait d'état : appartenance
d'une adresse au `CuratorSet` à un instant, non-révocation d'une clé
d'enregistreur (absence de `RecorderRevoked`), dernière période du journal ;
l'absence d'un événement (le `logsBloom` du bloc n'est pas engagé, R3 F5,
conséquence 8) ; le lien entre `transaction_hash` et le reçu (l'index est
engagé par la clé du trie, le hachage de transaction ne l'est pas, R3
conséquence 6) ; l'heure réelle de la clôture (EX-11.18). Ce que CT-4 doit
livrer pour ce contrôle est en section 13.

### 11.9 Ancre d'un point de contrôle du journal : rôle `ancre_point_de_controle`, R-11, K-8 (révision 0.2)

Un point de contrôle du journal est ancré par `AttestationRegistry.anchor`
avec l'empreinte `keccak256(org_id ‖ journal_id ‖ checkpointHash)` et le
`docType` `noortrace/point-de-controle/v0` =
`0x72c486c933f8fb8fef2c726539023e8fd80113cc0ca89e3fdf1314d553932178` (CT-1
§10.6 et annexe B ; libellé que CT-4 §6.4 inscrit dans sa table en révision
0.3, par la voie de son EX-6.6 ; cadence et conduite en CT-5 §9). La partie
`points-de-controle.json` n'en porte que la **référence** (`anchors.registry`,
CT-1 §11.2) ; la preuve d'inclusion (en-tête, reçus, certificat de commit) est
portée par `registre.json` et `certificat-commit.json`, comme pour la clôture
et l'ancre de la période, par une entrée d'un rôle nouveau. Les deux
vérifications se répartissent ainsi : R-11 (EX-11.24), dans la famille R-,
prouve l'inclusion de l'entrée et la forme de son journal ; K-8, dans la
partie, recalcule la référence et la compare au fichier d'ancres.

**EX-11.25 (K-8, référence au registre)** Quand la partie est présente et que
`anchors.registry` n'est pas nul, K-8 exige K-2 réussie, puis vérifie, sans
ancre : `fingerprint` égale `keccak256(org_id ‖ journal_id ‖ checkpoint_hash)`
recalculée et n'est pas nulle ; `doc_type` égale
`0x72c486c933f8fb8fef2c726539023e8fd80113cc0ca89e3fdf1314d553932178`. Puis,
avec l'ancre `registry` du fichier d'ancres : `contract` égale
`contracts.attestation_registry`. Statut : `echoue` si l'une de ces égalités ne
tient pas ; sinon `non_execute` (`ancre_absente`) sans ancre `registry` ; sinon
`reussi`. `chain_id` de la partie (identifiant EVM, entier) n'est comparé à
rien : le fichier d'ancres ne porte que l'identifiant BFT de la chaîne
(`registry.chain_id`, que R-4 compare au certificat de l'entrée), et la version
0 ne couvre pas l'identifiant EVM (section 17) ; il est rapporté
(`chain_id_declared`). L'inclusion est établie par R-11 : `inclusion` de
`facts.checkpoint.registry` vaut `prouvee` si R-11 a réussi sur une entrée
dont la règle 2 a rattaché cette référence, dans un contrôle 8 réussi, et
`declarative` sinon, cas que signale AV-K-1. K-8 réussie avec une référence
déclarative ne fournit pas la clause registre de FK : rien ne prouve alors que
l'ancre a été incluse. `facts.checkpoint.registry` porte `chain_id_declared`,
`contract`, `fingerprint`, `doc_type`, `block_number`, `block_hash`,
`transaction_hash_declared`, `log_index`, `inclusion`, et, quand l'inclusion
est prouvée, `block_time` (RFC 3339 UTC de `block.timestamp` de l'entrée,
heure déclarée par le proposant) et `issuer` (émetteur lu dans `topics[2]`),
`null` sinon.

| Avertissement | Condition |
|---|---|
| AV-K-1 | `anchors.registry` non nul sans entrée `ancre_point_de_controle` de `registre.json` rattachée par R-11 (parties du contrôle 8 absentes, entrée absente, ou R-11 non réussie pour une raison admise) : la référence au registre est déclarative, l'inclusion de l'ancre du point n'est pas prouvée (K-8). Révision 0.4 : levé seulement quand K-8 a réussi, c'est-à-dire quand `facts.checkpoint.registry` porte `inclusion` à `declarative` ; K-8 en échec ou non exécutée ne le lève pas, quelle que soit la présence des parties du contrôle 8. |
| AV-K-3 | Entrée `ancre_point_de_controle` dont l'émetteur n'est relié à aucune inscription de la clé du point dans le dossier (R-11, règle 3). |

Révision 0.4, motif de la restriction d'AV-K-1 : l'avertissement qualifie
l'inclusion d'une référence que K-8 a acceptée (`inclusion` de EX-11.25, qui
n'existe que pour K-8 réussie) ; quand K-8 échoue, la référence est fausse et
l'échec le dit, et un avertissement « déclarative » la décrirait à tort comme
seulement non prouvée ; quand K-8 n'est pas exécutée, rien n'est établi de la
référence. Aucun vecteur publié ne fixait le cas (`invalide-k8-empreinte` et
`invalide-k8-contrat` portent une entrée rattachée) ; l'implémentation de
référence suit déjà cette règle, le binaire Go lève AV-K-1 sur une K-8 en
échec quand les parties du contrôle 8 sont absentes (essai, annexe B.7) et doit
changer ; EX-A.23 publie le cas.

Pourquoi un rôle nouveau et une vérification nouvelle, plutôt qu'une
extension de R-9 : R-9 compare un journal au manifeste (clôture, ancre de
période) et son libellé le dit ; l'ancre d'un point se compare au point, et le
`docType` qui la distingue ne doit jamais être admis pour l'ancre de période
(CT-4 EX-6.6 ; CT-5 R2-F45). Une vérification à part laisse R-9 inchangée pour
les cinquante dossiers existants et permet à R-11 d'être sans effet quand elle
n'est pas exécutée (EX-11.20), ce qu'une règle de R-9 ne pourrait pas être.

## 12. Fichier d'ancres de confiance

### 12.1 Ce qui est de confiance, contrôle par contrôle

Le fichier d'ancres est la seule entrée que le vérificateur croit ; il croit
aussi son propre code et ses primitives cryptographiques (section 3.1). Ce
que le résultat suppose en outre est dit en 3.1 et 7.8. Le fichier d'ancres
est préparé et contrôlé par le réviseur.

**EX-12.1** Le vérificateur lit les ancres dans le seul fichier que désigne
l'option de la section 8. Il NE DOIT PAS lire d'ancre dans le répertoire du
dossier, dans une partie, dans le fichier d'en-têtes, dans une variable
d'environnement, dans le magasin de certificats du système ni sur le réseau ;
un fichier d'ancres placé dans le dossier est un fichier non déclaré, ignoré
(CT-1 §11.1). Sans fichier d'ancres, aucune vérification qui exige une ancre
ne s'exécute (raison `ancre_absente`), et un dossier CT-1 garde le verdict
qu'il avait avant CT-6 (section 6).

La table 3.3 dit, contrôle par contrôle, ce qui vient du dossier et ce qui
vient du fichier d'ancres. Le fichier d'en-têtes Bitcoin n'est ni l'un ni
l'autre : c'est une entrée à part, crue seulement au travers de O-5
(EX-10.4). Les intermédiaires et les CRL qu'un fichier d'ancres contient ne sont pas crus
pour autant : ils sont vérifiés comme ceux du jeton (T-7, T-10). Seuls le
certificat d'une autorité (sa clé et son nom), les déclarations de
non-révocation, le statut qualifié, le point de contrôle, l'identifiant de
chaîne, les adresses, les jeux de validateurs et les clés d'enregistreur sont
pris tels quels ; une CRL du fichier d'ancres l'est aussi, sans vérification
de sa signature, pour retirer la confiance au certificat d'une autorité
qu'elle liste (EX-9.16) : elle ne peut qu'ôter une confiance, jamais en
donner.

Révision 0.2 : le fichier d'ancres ne change pas (EX-12.6). Les ancres d'un
point de contrôle du journal (K-7, K-8, K-9) se vérifient avec les ancres des
contrôles 4, 8 et 5 ; la clé qui signe le point est une clé d'enregistreur
(`recorders`, N-3). Une autorité d'horodatage interne (CT-5 §7) entre dans
`tsa_authorities` comme une autre, avec `qualified` à `null` et un `name` qui
dit ce qu'elle est : c'est ce nom que l'énoncé répète.

### 12.2 Format

Schéma : `spec/schemas/ancres-confiance-v0.schema.json` (JSON Schema draft
2020-12). Toutes les clés sont présentes ; une ancre que le réviseur ne fournit
pas vaut `null` (`bitcoin`, `registry`) ou une liste vide.

| Clé | Contenu |
|---|---|
| `version` | `0` |
| `label`, `prepared_by`, `prepared_at` | nom du jeu d'ancres, auteur, instant de préparation (horodatage CT-1 §3) ; non repris dans le rapport (7.1) |
| `tsa_authorities[]` | `name` ; `certificate` (PEM, un certificat) ; `intermediates` (PEM, au plus 8, non crus) ; `accepted_policies` (OID, ou `null` pour toute politique) ; `qualified` (`null`, ou `{framework: "eidas" \| "zertes", valid_from, valid_to \| null, source}`) ; `source` |
| `revocation.crls[]` | CRL complètes en PEM (au plus 64) |
| `revocation.statements[]` | `{certificate_sha256, not_revoked_at, method: "ocsp" \| "crl" \| "autre", source}` : le réviseur atteste avoir constaté la non-révocation du certificat à cet instant |
| `bitcoin` | `null`, ou `{network: "mainnet" \| "regtest", checkpoint: {height, hash}, min_confirmations, source}` ; `hash` dans l'ordre d'affichage de Bitcoin Core |
| `registry` | `null`, ou `{chain_id, contracts: {period_registry, attestation_registry, recorder_registry}, validator_sets[]: {from_height, to_height \| null, validators[]: {id, pubKeyHex}, source}, source}` |
| `recorders[]` | `{org_id, journal_id, key_id, public_key, chain_key \| null, source}` |

### 12.3 Exemple complet

L'autorité de l'exemple est une AC ECDSA P-256 produite le 2026-10-22 pour ce
document, sans autre usage ; la CRL est la sienne, vide. Le point de contrôle
Bitcoin est le bloc 966143, valeur `defaultAssumeValid` de Bitcoin Core au
commit `152a553` (R2-F51) ; le registre et les validateurs sont ceux du réseau
de développement ; les clés d'enregistreur sont celles des vecteurs de CT-1
§13, avec les clés de chaîne de l'annexe A. Le fichier est valide contre le
schéma (`ajv-cli` 5, `--spec=draft2020 --strict=true`).

<!-- schema: ancres-confiance -->
```json
{
  "version": 0,
  "label": "Ancres d'exemple de CT-6 §12",
  "prepared_by": "Réviseur d'exemple",
  "prepared_at": "2026-11-10T08:00:00.000Z",
  "tsa_authorities": [
    {
      "name": "AC d'exemple CT-6",
      "certificate": "-----BEGIN CERTIFICATE-----\nMIIBuTCCAV+gAwIBAgIBATAKBggqhkjOPQQDAjBEMQswCQYDVQQGEwJDSDEaMBgG\nA1UECgwRQXV0b3JpdGUgZGV4ZW1wbGUxGTAXBgNVBAMMEEFDIGRleGVtcGxlIENU\nLTYwHhcNMjYxMDIyMjEzMDI4WhcNMzYxMDE5MjEzMDI4WjBEMQswCQYDVQQGEwJD\nSDEaMBgGA1UECgwRQXV0b3JpdGUgZGV4ZW1wbGUxGTAXBgNVBAMMEEFDIGRleGVt\ncGxlIENULTYwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ/dLncElGnZaDYm0Ut\nyIBmERobTp0mln42olw8P41gN4KKQxxHCxT5UME98ZnQ2M/ATR10VDMoSYeWlPqc\nJGoYo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4E\nFgQU5gkLnwArufhMLSLGQhNTxt/pN1YwCgYIKoZIzj0EAwIDSAAwRQIgM577tJFw\nyzTd+ChfGFNa8hYXSZ4sCrnNnB7Vp0bikCgCIQDjfhd00SrQ8BlejEeTPw46ewXW\ntPe1jz7d8XXbsXncTQ==\n-----END CERTIFICATE-----\n",
      "intermediates": [],
      "accepted_policies": [
        "0.4.0.2023.1.1"
      ],
      "qualified": {
        "framework": "zertes",
        "valid_from": "2026-10-22T00:00:00.000Z",
        "valid_to": null,
        "source": "exemple : statut que le réviseur aurait lu dans la liste de confiance suisse selon ses règles de schéma (numéro de séquence, date d'émission)"
      },
      "source": "exemple : autorité produite le 2026-10-22 pour illustrer ce format ; sans valeur"
    }
  ],
  "revocation": {
    "crls": [
      "-----BEGIN X509 CRL-----\nMIHbMIGDAgEBMAoGCCqGSM49BAMCMEQxCzAJBgNVBAYTAkNIMRowGAYDVQQKDBFB\ndXRvcml0ZSBkZXhlbXBsZTEZMBcGA1UEAwwQQUMgZGV4ZW1wbGUgQ1QtNhcNMjYx\nMDIyMjEzMDI4WhcNMjYxMTIxMjEzMDI4WqAOMAwwCgYDVR0UBAMCAQEwCgYIKoZI\nzj0EAwIDRwAwRAIgFrae/DT/noi7stnJMjelvdDj+NK5uq55rz8xmPK67Q0CIDAA\nbsNo2sCmpxaOpzzIUt7WjcURuPIVRwJRvwo38J1/\n-----END X509 CRL-----\n"
    ],
    "statements": []
  },
  "bitcoin": {
    "network": "mainnet",
    "checkpoint": {
      "height": 966143,
      "hash": "0x00000000000000000000748969ec33043c0e52a763c6dd5193861f559f2c72e3"
    },
    "min_confirmations": 6,
    "source": "bloc 966143, valeur defaultAssumeValid de Bitcoin Core (src/kernel/chainparams.cpp, commit 152a553), à recouper avec le nœud du réviseur"
  },
  "registry": {
    "chain_id": "noortrace-2124-dev",
    "contracts": {
      "period_registry": "0x4ee6ecad1c2dae9f525404de8555724e3c35d07b",
      "attestation_registry": "0xf4b146fba71f41e0592668ffbf264f1d186b2ca8",
      "recorder_registry": "0xbec49fa140acaa83533fb00a2bb19bddd0290f25"
    },
    "validator_sets": [
      {
        "from_height": 1,
        "to_height": null,
        "validators": [
          {
            "id": "v1",
            "pubKeyHex": "0x0405de9b275a0008b0013919700664ba64bab05c24fcac0585327478e88e40bbb69ffde05aca81fc8a108f62d417afe0aa22f1304861007a27d49ca57fa5189baf"
          },
          {
            "id": "v2",
            "pubKeyHex": "0x040506c4d376fdc84b69844114a7bca3f92ffc13da0a06ce17b5383ecfb11d7368ff73aa14526179fde60236fa0555d03c8aa0906a41271268f4c1896e0322052a"
          },
          {
            "id": "v3",
            "pubKeyHex": "0x040a9ee3f38241823ebfdde52feda9322ec271ca75338faf58b225ee547c6a696fe110f8ea7e9857654239d23eee6806ca57ad7ccae053c6de8b335426d4e2c532"
          },
          {
            "id": "v4",
            "pubKeyHex": "0x042cc90013f733942d895a08797c90d0f64111bfe94eabe1f1890a2dac17eeb76e65c6e5fe0e31b1d2205beda58bbf85775c377b2a9342db8ace7132c719885443"
          }
        ],
        "source": "validators.json du réseau de développement (test/fixtures/certificat-commit/validators.json), clés publiques seulement"
      }
    ],
    "source": "réseau de développement de chain/README.md ; adresses des transactions de déploiement des blocs 8316 à 8328"
  },
  "recorders": [
    {
      "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
      "journal_id": "0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164",
      "key_id": "rec-test-01",
      "public_key": "0xe2116fdce7f27ff208971b6c821f9691a4a9a29bc407224eaf0c4b60c1174045",
      "chain_key": "0xaa2a59656361352e96ef2eed355316ef8b29dab7",
      "source": "clé de test de CT-1 §13 ; clé de chaîne de l'annexe A"
    },
    {
      "org_id": "0xa581bb78871a286f5e48b72433a4440c04303db610387e877d730ddb0366daab",
      "journal_id": "0x41c240366d993e0f2a4031f7177f26cb33a68f87652b51e0979dd863f21c5164",
      "key_id": "rec-test-02",
      "public_key": "0xfd08757fa4798c3c8757bbf5a0db49580cbcb80075ddb30f13f881b0f47aacb3",
      "chain_key": "0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49",
      "source": "clé de test de CT-1 §13 ; clé de chaîne de l'annexe A"
    }
  ]
}
```

### 12.4 Vérifications N-1 à N-4

| Id | Vérification | En anglais | Effet d'un défaut |
|---|---|---|---|
| N-1 | Fichier d'ancres | anchors file | entrée inutilisable, code 2 |
| N-2 | Fichier d'en-têtes | headers file | entrée inutilisable, code 2 |
| N-3 | Clés d'enregistreur | recorder keys | échec du contrôle 6 |
| N-4 | Clé de chaîne | chain key | échec du contrôle 8 |

N-1 et N-2 ne figurent pas dans `checks` : réussies, elles ne laissent rien à
rapporter ; en défaut, elles produisent le rapport d'erreur. Complément du
2026-11-19 : AV-N-1 (clé d'enregistreur ou de chaîne d'essai) et AV-N-2
(approbateur d'essai) sont les avertissements de pièce d'essai de 6.10.

**EX-12.2 (N-1, fichier d'ancres)** Le fichier est lisible, au plus 16 Mio
(EX-4.13), conforme à son schéma, et cohérent : chaque PEM se décode en un
seul certificat X.509 v3 ou une seule CRL lisibles selon 9.3 ; les dates
existent (CT-1 §3) ; dans chaque déclaration `qualified`, `valid_from` ne
suit pas `valid_to` quand celui-ci n'est pas nul ; aucun certificat ni CRL
n'encode une valeur `DEFAULT` (EX-9.21) ; les noms d'autorités sont distincts ; chaque jeu de
validateurs se charge comme le nœud le charge (identifiants non vides et
distincts, clés exploitables et toutes distinctes, `scripts/verify/README.md`,
point 2) ; dans `registry.validator_sets`, `from_height ≤ to_height` et les
intervalles ne se recouvrent pas ; un couple (`org_id`, `journal_id`,
`key_id`) de `recorders` est unique. Sinon l'entrée est inutilisable : aucun
contrôle n'est exécuté ; code 2, type `ancres_inutilisables`, `error.check` =
`N-1` (EX-4.10, EX-4.12) ; le message nomme le défaut.
Révision 0.4 : « lisible » comprend EX-4.16 (UTF-8 sans marque, profondeur,
forme canonique : `"height": 1000.0` ou un nom en double rend le fichier
inutilisable) et EX-4.17 (fichier ordinaire, aucun lien suivi). « Se charge
comme le nœud le charge » se lit ainsi, pour le fichier d'ancres comme pour
`validateurs.json` (R-3) : chaque identifiant est d'abord privé de ses blancs
de tête et de queue au sens de `strings.TrimSpace` de Go (U+0009 à U+000D,
U+0020, U+0085, U+00A0, U+1680, U+2000 à U+200A, U+2028, U+2029, U+202F,
U+205F, U+3000 ; U+FEFF n'en est pas, comme pour le nœud : ce jeu diffère de
celui de la « chaîne non vide » de CT-1 §2, qui porte sur la raison d'absence
d'une partie et sur `policy.redaction`, et compte U+FEFF) ; l'identifiant ainsi obtenu doit être
non vide et distinct des autres du jeu ; c'est lui qui entre dans le hachage
du jeu (EX-11.8) et que R-5 compare au `validatorId` des lignes. Un
identifiant fait de blancs est vide ; « ` v1` » et « `v1` » sont en double. Les
deux implémentations appliquent cette lecture.

**EX-12.3 (N-2, fichier d'en-têtes)** Le fichier est lisible, au plus 64 Mio
et 200 000 en-têtes (EX-4.13), conforme à son schéma, et
`start_height + n − 1 < 2³²`. Sinon l'entrée est inutilisable : code 2, type
`taille_depassee` pour une limite et `entree_illisible` sinon, `error.check`
= `N-2` (EX-4.12). Révision 0.4 : « lisible » comprend EX-4.16, forme
canonique comprise (`"start_height": 990.0` : `entree_illisible`), et
EX-4.17.

**EX-12.4 (N-3, clés d'enregistreur ; complète le contrôle 6)** N-3 ne
s'exécute et ne figure au rapport que si `recorders` contient au moins une
entrée des `org_id` et `journal_id` du dossier (EX-5.6). Elle est alors
`non_execute`, raison `prerequis_en_echec`, si `cles.json` ne remplit pas la
première partie de E-8 (CT-1 §11.4) : conformité à son schéma, `org_id` et
`journal_id` égaux à ceux de l'événement, `key_id` et `public_key` uniques,
`valid_to ≥ valid_from`. Pour chaque clé de `cles.json` qui signe un événement
du dossier, le manifeste ou, révision 0.2, le point de contrôle du journal de la
partie `points-de-controle.json` quand K-1 a réussi (EX-12.6), et dont le
triplet (`org_id`, `journal_id`, `key_id`) figure dans `recorders` : la
`public_key` de l'ancre égale celle de `cles.json`. Statut (révision 0.9,
décision de la revue de sécurité de l'étape 8) : `echoue` si une clé comparée
diffère ; sinon `reussi` si chaque clé employée par le verdict — la clé de
l'événement prouvé, celle du manifeste et, quand K-1 a réussi, celle du point
de contrôle — a été comparée et est égale ; sinon `non_execute`
(`ancre_absente`), le détail nommant les clés employées sans ancre dans
`recorders`. N-3 en échec fait échouer le contrôle 6 ; N-3 non exécutée faute
d'une clé employée dans `recorders` rend le contrôle 6 `non_execute`
(`ancre_absente`) : la version 0.8 le laissait `reussi` dès qu'une seule clé
signataire était comparée, de sorte qu'un dossier entier forgé sous un `key_id`
absent de `recorders` passait avec `--exiger 6` ; N-3 non exécutée sous
`prerequis_en_echec` ne change pas son statut, E-8 portant l'échec.
`anchors_used` du contrôle 6 ne liste que des ancres de clés employées. Une
clé confirmée par N-3 a la provenance `ancres` de l'énoncé (EX-6.8).

**EX-12.5 (N-4, clé de chaîne ; complète le contrôle 8)** N-4 ne s'exécute et
ne figure au rapport que si P-1 a réussi (la clé du manifeste est alors
établie, EX-5.4), que l'ancre déclare une `chain_key` non nulle pour la clé du
manifeste (mêmes `org_id` et `journal_id`, `key_id` =
`manifeste.recorder_key_id`) et que les parties du contrôle 8 sont présentes.
Elle est `non_execute`, raison `prerequis_en_echec`, si l'entrée `ancre` n'a
pas passé R-6 et R-7 ; et, avec la raison que R-5 porte pour lui (EX-5.5), si
R-5 n'a pas réussi pour le certificat du bloc de l'entrée `ancre` : sans
quorum vérifié, l'émetteur lu n'est pas authentifié. Sinon l'émetteur de
l'ancre (`topics[2]`, 20 derniers octets) égale cette `chain_key` : `reussi`,
ou `echoue` s'il diffère. N-4 en échec fait échouer le contrôle 8 ; non
exécutée, elle ne change pas son statut.

**EX-12.6** (révision 0.2) Aucune ancre nouvelle. N-3 compare aussi, quand la
partie `points-de-controle.json` est présente et que K-1 a réussi, la clé
`key_id` du point de contrôle du journal à l'entrée de `recorders` de même
triplet (`org_id`, `journal_id`, `key_id`), avec la règle d'EX-12.4 : une clé
différente fait échouer N-3, donc le contrôle 6 ; une clé confirmée a la
provenance `ancres` dans FK et dans `facts.checkpoint.key_source`. Le
certificat de l'autorité qui contresigne un point (prestataire ou serveur
interne, CT-5 §5, §7) se place dans `tsa_authorities` ; le point de contrôle
Bitcoin et l'ancre `registry` servent tels quels à K-9 et K-8. Rien dans ce
fichier ne désigne un point de contrôle du journal, ne fixe une cadence ni
n'exige une ancre de point : c'est l'énoncé qui dit ce que le dossier a
prouvé (EX-6.16).

### 12.5 Où le réviseur prend ses ancres

| Ancre | Source | Précautions |
|---|---|---|
| Autorité d'horodatage (UE) | La liste des listes de la Commission, https://ec.europa.eu/tools/lotl/eu-lotl.xml, puis la liste nationale du prestataire ; service de type `http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST` ; son identité numérique de service sert de `certificate` (R1 F4.01, F4.02, F4.03, F4.05) | L'identité de service peut être une AC intermédiaire (Sectigo : l'AC « Qualified Time Stamping CA R35 » de la liste espagnole, R1 F7.05) ; l'authenticité de la liste repose sur sa signature et sur les certificats publiés au Journal officiel (R1 F4.01), signature que le digest R1 n'a pas vérifiée (son point non vérifié 7). Vérifier que le service était `granted` et son certificat valide à `genTime` : le vérificateur ne contrôle ni les dates du certificat de l'ancre (sauf unité épinglée, dont les dates sont contrôlées comme celles du certificat signataire) ni sa révocation, sauf si une CRL du fichier d'ancres la porte (EX-9.13, EX-9.16). |
| Autorité d'horodatage (Suisse) | https://trustedlist.tsl-switzerland.ch/tsl-ch.xml ; URI propres au schéma suisse ; « recognised » y vaut « qualified » (R1 F4.09, F4.10) | La Suisse n'est pas dans la liste européenne (R1 F4.08) ; Swisscom opère une AC pour la liste suisse (TSS CA 4) et une autre pour la liste autrichienne (TSS CA 4.1) (R1 F7.09, F7.10) ; le certificat qui signe la liste suisse expire le 2026-12-15 (R1 F4.11) : garder une copie datée de la liste. |
| `qualified` | Pour `eidas` : résultat de la procédure ETSI TS 119 615 §4.6 à l'instant du jeton, statut `granted` à `genTime`, historique compris (R1 F4.04, F4.06, F4.07). Pour `zertes` : statut du service `…/TSA/QTST` de la liste suisse à `genTime`, selon ses règles de schéma (R1 F4.09, F4.10) ; TS 119 615 §4.6 ne s'applique pas hors de l'UE. | Écrire dans `source` le territoire, le numéro de séquence et la date d'émission de la liste lue (R1, conséquence 9). |
| `revocation.crls` | Point de distribution de CRL de l'AC, relevé après `genTime` ; Sectigo publie certificats et CRL (R1 F7.02) | Une AC qui ne publie que de l'OCSP (Swisscom pour ses AC d'horodatage, R1 F7.07) se traite par une déclaration (`statements`). |
| `bitcoin.checkpoint` | Le nœud du réviseur (`getblockhash`, ordre d'affichage) recoupé avec une source indépendante ; hauteur un peu inférieure à celles des attestations, et comprise dans le fichier d'en-têtes (sinon O-5 n'est pas exécutée, EX-10.9, règle 3) | Le code de Bitcoin Core (branche principale, commit `152a553`) ne contient plus de points de contrôle (R2-F51 ; version publiée qui les a retirés : non vérifié, point non vérifié 6 du digest R2) et son travail minimal de chaîne n'est qu'une protection contre le déni de service (R2-F52) : le point de contrôle est un choix du réviseur. Sur `mainnet`, le fichier d'en-têtes doit commencer au plus tard à `2016 × ⌊c ÷ 2016⌋` (EX-10.9, règle 5) ; un en-tête fait 80 octets. Si le fichier joint par l'exportateur ne contient pas `c`, le réviseur peut produire le sien depuis son nœud (EX-13.13). |
| `registry.validator_sets` | Le `validators.json` du réseau, obtenu d'au moins deux opérateurs de validateurs indépendants (partenaires), comparé par son hachage (EX-11.8) | La provenance du jeu n'est pas prouvable par le registre lui-même (R3 NV5). |
| `registry.contracts`, `chain_id` | Les transactions de déploiement et leurs blocs certifiés, publiés par CT-4 (section 13) ; la ligne de règles de genèse pour `chain_id` (`chain/README.md`) | Les certificats des blocs de déploiement sont élagués au-delà de la fenêtre de rétention (R3, conséquence 9) : ils doivent avoir été capturés. Ces publications viennent du fournisseur du registre, que le contrôle 8 ne croit pas : recoupez l'adresse avec sa transaction de déploiement, dans un bloc certifié par le jeu de validateurs obtenu des partenaires, et le code d'initialisation avec la compilation de `contracts/`. Sinon, H3 et H7 reposent sur NOORTRACE pour ce point. |
| `recorders` | Procès-verbal d'inscription de la clé (CT-2 EX-11.13) et cérémonie des clés (CT-7) | — |
| Autorité d'horodatage interne (CT-5 §7 ; révision 0.2) | La fiche de prestataire que CT-5 §10 publie (certificat de l'unité ou de son AC en PEM, SHA-256, mention « non qualifié », EX-13.19) | Un jeton de ce serveur prouve qu'une clé contrôlée par l'exploitant a signé ce condensé et cette heure déclarée (CT-5 R1-F55) : `qualified` reste `null`, le `name` dit « interne » ou « non qualifié », et le réviseur qui n'en veut pas ne l'inscrit pas (K-7 non exécutée, `ancre_absente`). |

## 13. Exigences imposées à CT-4 et CT-5

Les cinq parties réservées sont produites par l'ancrage (CT-5) et le registre
(CT-4). Ce qui suit est ce que le vérificateur exige d'elles ; CT-4 et CT-5
s'y conforment et le reprennent dans leurs propres exigences.

### 13.1 CT-5, jeton RFC 3161

**EX-13.1** La requête porte `messageImprint` = (SHA-256, `periodHash`),
`certReq` = vrai, et un nonce aléatoire (`openssl ts -query -digest
<periodHash sans le préfixe 0x> -sha256 -cert`, R1 F6.01) ; avec `certReq`
vrai, la TSA place son certificat dans le jeton (R1 F1.19), et T-4 ne dépend
pas de l'ancre. Révision 0.4 : RFC 3161 §2.4.1 l'exige (« the TSA's public
key certificate that is referenced by the ESSCertID identifier … MUST be
provided by the TSA in the certificates field ») ; un jeton qui porte des
certificats sans celui de l'unité échoue donc à T-4 quelles que soient les
ancres, et un jeton sans certificats échoue à T-4 dès que le fichier d'ancres
porte une autorité d'horodatage qui ne fournit pas le certificat de l'unité
(EX-9.10).

**EX-13.2** À la réception, CT-5 vérifie `status` 0 ou 1 (R1 F1.02), l'égalité
de `messageImprint` et du nonce avec la requête (R1 F1.14, F1.16), puis T-1 à
T-9 à l'heure courante et à `genTime`, et T-10 dès qu'il dispose de la preuve
de non-révocation de EX-13.12 ; il consigne l'acquisition (instant, service,
nonce). Le nonce ne se contrôle qu'à ce moment.

**EX-13.3** CT-5 n'enregistre que le `TimeStampToken`, en DER, sans le
réencoder (`openssl ts -reply -token_out`, R1 F6.02), comme partie
`jeton_rfc3161` ; la réponse n'est pas conservée dans le dossier.

**EX-13.4** Le service est celui d'un prestataire qualifié (architecture,
« Ancrage ») ; CT-5 respecte ses contraintes d'usage, par exemple au moins
15 s entre deux requêtes scriptées chez Sectigo (R1 F7.01).

**EX-13.12** Peu après `genTime`, CT-5 capture et publie, hors du dossier, la
CRL (ou, à défaut, la réponse OCSP) de chaque certificat du chemin du jeton,
émise après `genTime`, avec sa source et l'instant de la capture. Le
réviseur la place dans `revocation.crls`, ou consigne une déclaration
(`statements`) à partir d'une réponse OCSP. Motif : T-10 n'aboutit qu'avec une
CRL de `thisUpdate` postérieur ou égal à `genTime`, ou une déclaration ; des
années plus tard, l'AC peut ne plus en publier (la validation à long terme
est hors de la version 0, section 17), et CT-5 ne peut pas l'ajouter au champ
`crls` du jeton sans le réencoder (EX-13.3).

### 13.2 CT-5, preuve OpenTimestamps

**EX-13.5** CT-5 horodate le fichier qui contient exactement `P_M ‖ C_M`
(empreinte de fichier = `periodHash`, opération `08`, EX-10.1), auprès d'au
moins deux calendriers (le client officiel en exige deux par défaut, R2,
conséquence 10).

**EX-13.6** CT-5 complète la preuve (`GET /timestamp/<engagement>`, R2-F69,
R2-F75) jusqu'à obtenir une attestation Bitcoin, puis réexporte les dossiers
de la période ; il faut compter des heures (6 à 12 h entre transactions et 6
confirmations par défaut côté serveur, R2-F73, R2-F74). Une preuve exportée
avant reste lisible et rend le contrôle 5 non exécuté (O-7). Les opérations
restent dans le profil `{f0, f1, 08}` (EX-10.7).

**EX-13.7** CT-5 PEUT joindre au dossier, hors des parties, un fichier
`entetes-bitcoin.json` (10.3) ; ce fichier n'est pas crédité (EX-10.4). Le
vérificateur ne le lit que si le réviseur le désigne par `--entetes-bitcoin`
(EX-4.1, EX-4.5).

**EX-13.13** Le fichier d'en-têtes que CT-5 joint commence à la hauteur
`max(0, 2016 × (⌊h ÷ 2016⌋ − 1))`, `h` étant la plus petite hauteur attestée, et va au
moins jusqu'à `h + 11` (borne de EX-10.13). CT-5 ne connaît pas le point de
contrôle du réviseur : ce début couvre tout point de contrôle `c` compris entre
lui et `h`, règle 5 de EX-10.9 comprise (le premier réajustement au-dessus de
`c` trouve l'en-tête de 2016 hauteurs plus bas). Un réviseur dont le point de
contrôle tombe hors du fichier obtient O-5 non exécutée (`ancre_absente`) et
peut produire son propre fichier depuis son nœud.

### 13.3 CT-4, registre

**EX-13.8** Pour chaque transaction de registre que le dossier prouvera
(`registerRecorder` de chaque clé qui signe dans le journal, `anchor`,
`submitPeriod`), dès que le reçu est rendu, l'exportateur capture : l'en-tête
(`eth_getBlockByNumber(h, false)`, les dix champs de 11.2.1) ; le reçu de
**chaque** transaction du bloc par `eth_getTransactionReceipt`, jamais par
`eth_getBlockReceipts`, qui rend une liste vide (R3 F29) ; le certificat par
`noor_getCommitCertificate(h)` auprès d'un validateur, jamais d'un suiveur qui
ne fait que relayer (R3 F45, `chain/docker/README.md`), en réessayant sur la
réponse transitoire « not yet persisted » (R3 F44, `chain/README.md`).
Motif de l'immédiateté : un validateur ne garde que 300 000 hauteurs de
certificats, soit environ 73 h à la cadence de 1,14 bloc/s mesurée sur le
réseau de développement (R3 F43, F46).

**EX-13.9** `registre.json` porte au moins l'entrée `cloture`, l'entrée
`ancre`, et l'entrée `inscription` de la clé qui signe le manifeste sous la
clé de chaîne qui signe l'ancre (sans elle, AV-R-1, ou échec de R-10 si
seule une ancienne inscription est jointe, EX-11.19) ; pour les autres clés
qui signent dans le dossier (événement, voisins, décisions), la dernière
inscription de chacune ; au plus 8 entrées `inscription` en tout (schéma
`registre-v0`), les inscriptions antérieures d'une clé réinscrite n'étant pas
nécessaires ; hexadécimal en minuscules ; aucune valeur d'état
(`getPeriod`, `lookup`, `recorderByPubKey`), qui n'est pas prouvable (R3 F41).

**EX-13.10** `validateurs.json` reprend le `validators.json` du réseau et sa
provenance, jamais le champ `validatorSet` de la réponse du nœud (R3 F20).

**EX-13.11** CT-4 publie, hors des dossiers et pour les réviseurs :
l'identifiant de chaîne, les adresses des contrats avec les blocs certifiés de
leurs transactions de déploiement (capturés avant leur élagage, R3,
conséquence 9), et les jeux de validateurs avec leurs hauteurs de validité.
CT-4 DEVRAIT prévoir une rétention étendue chez les validateurs partenaires
(`NOOR_BFT_CERT_RETENTION_HEIGHTS`, R3 F43).

### 13.4 CT-5, ancres d'un point de contrôle du journal (révision 0.2)

CT-5 produit les ancres des points de contrôle du journal (CT-1 §10.5 à §10.9 ;
CT-5 §4 pour la cadence, §5 et §6 pour les clients, §9 pour le registre, §10
pour ce qui est remis à l'exportateur). Ce que le vérificateur en exige :

**EX-13.14** La requête RFC 3161 d'un point porte `messageImprint` =
(SHA-256, `checkpointHash`), où `checkpointHash` = SHA-256(`P_K` ‖ `C_K`)
est recalculé depuis le point signé (CT-1 §10.6), `certReq` vrai et un nonce
aléatoire (EX-13.1 ; CT-5 R1-F1, R1-F2) ; CT-5 vérifie la réponse comme en
EX-13.2 (statut, égalité de `messageImprint` et du nonce avec la requête, T-1
à T-9, T-10 différée) et n'embarque dans `anchors.rfc3161.token` que le
`TimeStampToken` en DER, tel que reçu (EX-13.3), encodé en base64 canonique
(EX-4.14). Un jeton d'un prestataire de second rang ou du serveur interne
(CT-5 §5.3, §7) s'embarque comme un autre : c'est le fichier d'ancres du
réviseur qui dit ce qu'il vaut (EX-12.6), et K-7 n'en sait rien d'autre. La
clôture horaire garde son jeton qualifié sur `periodHash` (EX-13.1 à EX-13.4),
quelles que soient les contresignatures de points obtenues (CT-5 EX-3.4).

**EX-13.15** La preuve OpenTimestamps d'un point horodate le fichier qui
contient exactement `P_K ‖ C_K` (empreinte de fichier = `checkpointHash`,
opération `08`), auprès d'au moins deux calendriers (EX-13.5), dans le profil
`{f0, f1, 08}` (EX-10.7) ; `anchors.ots.proof` est le base64 canonique de la
dernière version du fichier `.ots`. Une preuve en attente peut être embarquée
(K-9 `non_execute`, `partie_absente`) ; CT-5 la complète puis réexporte
(EX-13.6), et le fichier d'en-têtes qu'il joint (EX-13.7, EX-13.13) couvre
aussi la hauteur attestée pour le point.

**EX-13.16** L'ancre d'un point au registre porte l'empreinte
`keccak256(org_id ‖ journal_id ‖ checkpointHash)` et le `docType`
`noortrace/point-de-controle/v0` (CT-1 §10.6, CT-4 §6.4 révision 0.3, CT-5
§9), jamais celui de la période. Pour chaque ancre de point que le dossier
prouvera, l'exportateur capture, dès le reçu, l'en-tête, tous les reçus du
bloc et le certificat de commit (EX-13.8) et, quand le point couvrant d'un
dossier porte cette ancre, ajoute à `registre.json` l'entrée de rôle
`ancre_point_de_controle` (EX-11.23) et à `certificat-commit.json` le
certificat de son bloc ; `anchors.registry` de la partie porte la référence
(CT-1 §11.2 : `chain_id` EVM, `contract`, `fingerprint`, `doc_type`,
`block_number`, `block_hash`, `transaction_hash`, `log_index`) de la même
transaction. Sans l'entrée, la référence est déclarative (AV-K-1).

**EX-13.17** Peu après le `genTime` du jeton d'un point, CT-5 capture et
publie, hors du dossier, les preuves de non-révocation de chaque certificat de
son chemin (EX-13.12), au même titre que pour le jeton de la clôture ; une même
capture sert à tous les jetons d'une même unité dont le `genTime` la précède.

**EX-13.18** Le point couvrant que l'exportateur embarque (CT-1 §11.2 :
`tree_size` strictement supérieur à `leaf_index`) DEVRAIT être choisi dans cet
ordre de préférence (CT-5 EX-10.2, révision 0.2) : un point qui porte un jeton
RFC 3161 promu ; à défaut, une preuve `.ots` complète ; à défaut, une ancre au
registre ; à défaut, un point sans ancre ; à rang égal le plus petit
`tree_size`, puis le premier de la série. La borne énoncée est celle de ce
point (7.9) : le premier point de la série, souvent ancré au registre
seulement, ne porterait pas de clause jeton, et c'est lui qui supprimerait la
borne datée ; un point plus tardif porteur d'un jeton la donne (dossier
`valide-point-de-controle-point-contresigne`). Le vérificateur ne contrôle que
la couverture (K-4) et accepte tout point qui couvre l'événement.

**EX-13.19** CT-5 publie, hors des dossiers, pour le réviseur : la fiche de
chaque prestataire et du serveur interne (certificats en PEM avec leurs
SHA-256, politiques, référence de liste de confiance ou mention « non
qualifié », CT-5 §10.2), la série des points de chaque période et son index
d'ancres, qui permettent les contrôles de série que le dossier ne fait pas
(CT-1 §10.9, 7.9), et les captures de révocation d'EX-13.17. Rien de tout cela
n'est une ancre : le réviseur en tire son fichier d'ancres (EX-12.1, 12.5).

## 14. Binaire

Le binaire est construit en phase 2 (étape 2 du plan) ; cette section en fixe
les règles. L'implémentation de référence JavaScript
(`scripts/verify/dossier.mjs`) applique les mêmes vérifications et sert
d'oracle aux vecteurs.

### 14.1 Langage et dépendances

**EX-14.1** Le binaire est écrit en Go, sans cgo (`CGO_ENABLED=0`). Ses seules
dépendances sont la bibliothèque standard, `golang.org/x/crypto` v0.58.0
(paquets `cryptobyte` et `cryptobyte/asn1`, pour la lecture DER, R4 F5.05,
et eux seuls) et `github.com/decred/dcrd/dcrec/secp256k1/v4` v4.4.1 (paquets
`secp256k1` et `ecdsa`, `ecdsa.RecoverCompact`, R4 F3.04, F3.05),
vendorisées (`vendor/modules.txt` ne liste que ces quatre paquets), avec les
lignes `go.sum` attestées par la base de sommes (R4 F3.10) :

```text
golang.org/x/crypto v0.58.0 h1:COkYLr4k7nDI4r6QtMML2AfzeIswWHAJthLS6K/M/54=
golang.org/x/crypto v0.58.0/go.mod h1:Xh+kl5A+M0gMiWDytH2Hhr5Z7WbNCpv/eB/EFgfSk+w=
github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 h1:5RVFMOWjMyRy8cARdy79nAmgYw3hK/4HUq48LQ6Wwqo=
github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1/go.mod h1:ZXNYxsqcloTdSy/rNShjYzMhyjf0LaoftYK0p+A3h40=
github.com/decred/dcrd/crypto/blake256 v1.1.0 h1:zPMNGQCm0g4QTY27fOCorQW7EryeQ/U0x++OzVrdms8=
github.com/decred/dcrd/crypto/blake256 v1.1.0/go.mod h1:2OfgNZ5wDpcsFmHmCK5gZTPcCXqlm2ArzUIkw9czNJo=
```

`github.com/decred/dcrd/crypto/blake256` est une dépendance déclarée du
module secp256k1 dont aucun paquet n'entre dans le binaire : ses deux lignes
figurent dans `go.sum`, le module est absent de `vendor/`. `go.mod` ne
requiert que les deux modules directs.

Keccak-256 (révision 0.4, correction : la version 0.3 citait ici
`sha3.NewLegacyKeccak256` de `golang.org/x/crypto`). Le binaire calcule
Keccak-256 dans son propre module, par la permutation Keccak-f[1600] de FIPS
202 §3 (24 tours) avec le débit de 1088 bits (136 octets) et le bourrage
d'origine de Keccak (octet `01` en tête, bit de poids fort `80` du dernier
octet du bloc), celui de l'EVM, et non celui de SHA-3 (`06`). Motifs, vérifiés
sur les sources : dans `golang.org/x/crypto` v0.58.0, le fichier
`sha3/legacy_hash.go`, qui porte `NewLegacyKeccak256`, importe
`golang.org/x/sys/cpu` ; l'employer ajouterait `golang.org/x/sys` v0.49.0 à
`go.mod` et deux lignes à `go.sum`, hors de la liste fermée ci-dessus ; et le
paquet `crypto/sha3` de la bibliothèque standard de go1.27.5 n'offre que
SHA-3 et SHAKE, pas le Keccak d'origine. La fonction est contrôlée par des
vecteurs publics : chaîne vide
(`c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`), 135
et 136 octets nuls (frontière du bloc de 136 octets :
`29e3704feeca7fb9ba229f0fa04d9b36449cf3ad6e1d85d9cfff3a10df9abc3e`,
`3a5912a7c5faa06ee4fe906253e339467a9ce87d533c65be3c15cb231cdb25f9`), les
`docType` de CT-1 et CT-4 (`noortrace/periode/v0` →
`0x2970…71ee`, `noortrace/point-de-controle/v0` → `0x72c4…2178`) et l'`org_id`
de CT-1 §13 ; une implémentation dans un autre langage DOIT rendre les mêmes
valeurs.

Licences : BSD à trois clauses (Go et `x/crypto`, avec un fichier `PATENTS`)
et ISC (decred), toutes deux de catégorie A pour la fondation Apache, donc
compatibles avec une diffusion sous Apache-2.0 (R4 F3.02, F3.04, F3.11). La
base des vulnérabilités de Go ne vise pas le module decred (ni `sha3`, que le
binaire n'emploie plus, révision 0.4) ; le seul
avis visant `cryptobyte` (GO-2022-0229, panique sur architectures 32 bits) est
corrigé depuis 2020 (R4 F3.13).

**EX-14.2** Adaptateur secp256k1 : une signature EIP-191 `r ‖ s ‖ v` devient
`code ‖ r ‖ s` avec `code` = 27 + (`v` − 27) pour `v` dans {27, 28}, toute
autre valeur étant refusée ; l'empreinte passée fait exactement 32 octets
(`RecoverCompact` tronque une entrée plus longue sans erreur, R4 F3.07,
F3.08) ; la règle « S bas » est contrôlée par le vérificateur, puisque
`RecoverCompact` accepte un S haut (R4 F3.06, F3.08), là où CT-1 (E-9) et
noorcore (R3 F12) l'exigent.

**EX-14.3** Version de Go : exactement go1.27.5 (go1.27.3 jusqu'au 2027-01-03 ; montée pour GO-2026-7038, `encoding/json`, mêmes constats refaits le 2027-01-02). Révision 0.4, correction (la
version 0.3 demandait la version inscrite dans les deux lignes `go` et
`toolchain` de `go.mod`, ce que go1.27.5 refuse : avec `go 1.27.5` et
`toolchain go1.27.5`, `go build` en mode vendor s'arrête sur « updates to
go.mod needed, disabled by -mod=vendor », la commande `go` omettant une ligne
`toolchain` égale à la ligne `go`) : `go.mod` porte `go 1.27` (version du
langage) et `toolchain go1.27.5` (chaîne exacte), et le script de
construction refuse de construire avec une autre chaîne que go1.27.5 (`go env
GOVERSION`) ; `GOTOOLCHAIN=local` (EX-14.6) interdit d'en télécharger une
autre. `go 1.27` et `go 1.27.0`, avec `toolchain go1.27.5`, sont acceptés par
go1.27.5 ; `go 1.27.5` seul aussi, mais ne nomme plus la chaîne. Au
2026-10-22, le minimum maintenu est go1.26.10
ou go1.27.3 ; go1.24.7, celle de l'environnement de recherche, n'est plus
maintenue et reste exposée à GO-2025-4011 et GO-2026-5972 (R4 F1.28, F3.14).
Le rapport porte la version de Go (`runtime.Version()`) et celle du binaire.

**EX-14.4** La validation de chemin de T-7 est faite par le code du
vérificateur. `crypto/x509` PEUT servir à lire les certificats et à vérifier
une signature, à condition qu'une relecture stricte des octets reçus
applique en plus le profil de 9.3 et EX-9.21 (valeurs `DEFAULT` encodées,
que `crypto/x509` accepte) et lise les noms selon EX-9.4 (`crypto/x509`
refuse un nom d'un type de chaîne qu'il ne lit pas, que CT-6 admet) ; `Certificate.Verify` n'est jamais appelé avec
`Roots` nul ni avec `SystemCertPool()` : le vérificateur de la plate-forme
serait alors employé sous Windows et macOS, et peut récupérer des émetteurs
AIA sur le réseau (R4 F2.02 à F2.06 ; déduit du code et des documentations,
non observé : point non vérifié 1 du digest R4).

### 14.2 Absence de réseau, et sa preuve

**EX-14.5** Le code n'importe ni `net/http`, ni `crypto/tls`, ni `os/exec`. La
CI le prouve à chaque construction (R4 F2.11 à F2.15) :

```bash
go list -deps ./... | grep -E '^(net/http|crypto/tls|os/exec)$'          # sortie vide exigée
go tool nm <binaire> | grep -E ' net\.\(\*(Resolver|Dialer)\)'          # sortie vide exigée
unshare -n <binaire> <arguments des vecteurs>                            # même code de retour qu'hors isolement
strace -f -qq -e trace=%network -e signal=none -o trace.txt <binaire> …  # trace.txt vide exigé
```

`net` et `net/url` peuvent figurer dans `go list -deps` parce que
`crypto/x509` les importe, sans code de résolution lié au binaire (R4 F2.11).
`unshare -n` a été essayé en superutilisateur ; la forme sans privilège
`unshare -rn` n'a pas été essayée (point non vérifié 4 du digest R4).

### 14.3 Construction reproductible

**EX-14.6** Recette de référence, depuis un clone au commit publié ou depuis
l'archive des sources de ce commit :

```bash
GOTOOLCHAIN=local GOENV=off GOFLAGS=-mod=vendor GOPROXY=off GOSUMDB=off CGO_ENABLED=0 \
GOEXPERIMENT= GOFIPS140= \
GOOS=<os> GOARCH=<arch> GOAMD64=v1 \
go build -trimpath -buildvcs=false -ldflags='-buildid= -X main.version=<version>' -o <sortie> ./<paquet principal>
```

Entrées pertinentes, et seules entrées : le commit, la version exacte de Go,
`GOOS`, `GOARCH` et le niveau d'architecture, le répertoire `vendor/` avec
`modules.txt`. Motifs : `-trimpath` retire les chemins locaux (sans lui, le
binaire d'essai de R4, vérificateur indépendant de CT-1, portait 13 fois son
chemin absolu, R4 F1.05, F1.16) ; cgo désactivé
retire la chaîne C de l'hôte (R4 F1.04) ; `GOENV=off` et `GOFLAGS` neutralisent
la configuration de l'utilisateur (R4 F1.13) ; `GOTOOLCHAIN=local` interdit le
téléchargement d'une autre chaîne (R4 F1.18) ; `-buildvcs=false` rend
équivalents l'archive et le clone, l'estampille VCS changeant le binaire dès
qu'un fichier est modifié (R4 F1.09, F1.17) ; `-mod=vendor` est fixé parce que
les modes vendor et module donnent des binaires différents (R4 F1.22) ;
`GOAMD64` change le binaire (R4 F1.16) ; `-buildid=` vide l'identifiant de
construction (R4 F1.12). Révision 0.7 : `GOEXPERIMENT` et `GOFIPS140` sont
des variables d'environnement que `GOENV=off` ne neutralise pas et qui
changent le binaire ; la recette les vide, ce qui donne leurs valeurs par
défaut (aucune expérience, module FIPS 140 `off`) et ne change pas un
binaire construit sans elles ; un script qui met en œuvre la recette les
vide de même, ou refuse de construire quand l'une est non vide dans son
environnement.

**EX-14.7** L'image de conteneur de construction est désignée par son
empreinte (`golang:<version>@sha256:<empreinte>`, R4 F1.26), fixée dans le
fichier de construction en phase 2 et publiée avec chaque version ; les
actions de CI sont épinglées par SHA de commit (R4 F1.27). Révision 0.8 :
elle est fixée dans `.github/workflows/version.yml` (travail
`binaires-conteneur`), aujourd'hui
`golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e`
(index du 2026-12-19), et recopiée dans la note de version ; un second
constructeur, go1.27.5 officiel dont l'archive est vérifiée par son SHA-256
avant extraction, construit à un autre chemin avec un cache neuf et sert de
témoin (EX-14.8) : un octet de différence refuse la préparation.

**EX-14.8** Deux constructions indépendantes (deux machines ou deux
conteneurs, chemins, utilisateurs et caches différents) DOIVENT donner les
mêmes octets ; la CI construit deux fois et compare les SHA-256. R4 a observé
des octets identiques sur une même machine, avec des chemins et des caches
différents, pour le vérificateur indépendant de CT-1 et pour une
construction vendorisée sous `unshare -n` (R4 F1.16, F1.22) ; deux machines ou
deux utilisateurs n'ont pas été essayés. Les archives publiées fixent l'heure
des entrées à la date du commit (`SOURCE_DATE_EPOCH`), l'ordre des entrées et
des propriétaires nuls (R4 F1.07, F1.24 ; Go 1.24.7 ne lit pas cette
variable, R4 F1.25, Go 1.26.9 non plus ; non vérifié pour go1.27.5).

### 14.4 Diffusion, licence, versions

**EX-14.9** Chaque version publie : les binaires (au moins `linux/amd64` et
`linux/arm64`), `SHA256SUMS`, la signature minisign de `SHA256SUMS` dont le
commentaire de confiance porte la version et la date (R4 F4.02), la recette de
14.3, la sortie attendue de `go version -m` (R4 F1.11), et `LICENCES-TIERCES`
(textes de Go, `x/crypto` avec `PATENTS`, decred). Le réviseur reconstruit et
compare par `sha256sum --strict -c SHA256SUMS` (R4 F4.01). Révision 0.8 : les
binaires s'appellent `noortrace-verifier-linux-amd64` et
`noortrace-verifier-linux-arm64`, la sortie de `go version -m` de chacun
`<binaire>.go-version-m.txt` ; le commentaire de confiance est exactement
`noortrace <version> <AAAA-MM-JJ>`, la date étant celle du commit ; la
sortie de `go version -m` de go1.27.5 ne porte pas de ligne `-ldflags`
(relevé du 2027-01-02), et la version passée par `-X main.version` n'y
apparaît donc pas. La préparation (`scripts/publication/preparer-version.mjs`)
écrit ces fichiers sans signer ni publier : la signature et la publication
attendent la décision du porteur sur la clé (qui la détient, où vit sa clé
publique). Complément du 2026-11-19, décision du porteur (empreintes
publiées) : le lieu de publication est la page des versions du dépôt,
https://github.com/noorfinances-eng/NOORTRACE/releases, à laquelle la page
de vérification renvoie (EX-18.5) ; la décision sur la clé reste ouverte, et
tant qu'elle n'est pas prise, aucune version n'y porte de `SHA256SUMS` signé.
Une attestation
de provenance (`actions/attest`), vérifiable hors ligne par `gh attestation
verify --bundle … --custom-trusted-root …` (R4 F4.06 à F4.08), et une
publication GitHub immuable (étiquette et fichiers verrouillés, attestation
de publication contrôlée par `gh release verify` et `gh release
verify-asset`, R4 F4.09 ; vérification hors ligne de cette attestation : non
vérifié) PEUVENT s'y ajouter ; la reproductibilité reste le contrôle fort
(R4 F1.08).

**EX-14.10** Le binaire et son code sont publiés sous licence Apache-2.0 ; la
diffusion d'un binaire reproduit les avis des licences tierces (clause binaire
BSD-3, avis ISC, R4 F3.02, F3.04) et le fichier NOTICE du projet (Apache-2.0
§4(d), R4 F3.12).

**EX-14.11** Un vérificateur de version 0 lit les dossiers, les ancres et les
en-têtes de version 0. Une autre version dans `dossier.json` fait échouer D-1,
et une autre version dans une partie fait échouer la vérification de cette
partie (CT-1 §11.4 pour les parties de CT-1 ; T-1, O-1, R-1, R-3 pour les
parties réservées) : code 1, comme pour toute partie non conforme, ce qui
garde le verdict des dossiers de CT-1, tous de version 0. Une autre version
du fichier d'ancres ou du fichier d'en-têtes rend l'entrée inutilisable
(N-1, N-2 : code 2), puisque ce ne sont pas des pièces du dossier. Un vérificateur
de version 1 lira les dossiers de version 0 et leur appliquera les règles de
version 0 (CT-1 §14, décision 5). La CI lance `govulncheck` sur le code et sur
chaque binaire publié, en lisant son code de retour hors du mode `-json`, qui
rend toujours 0 (R4 F3.15).

## 15. Sûreté du vérificateur

### 15.1 Bornes

**EX-15.1** Le vérificateur lit chaque entrée dans la limite de taille de la
table EX-4.13 (révision 0.3 : la partie `attestation-perimetre.json`
au-delà de 4 Mio n'est lue que pour son SHA-256, en flux, jusqu'au plafond
de 64 Mio d'EX-4.15), puis applique, pendant l'analyse, les bornes
ci-dessous ; une
partie qui en dépasse une est inexploitable et fait échouer la vérification
qui la porte (T-1, O-1, R-1, R-3, ou celle de CT-1 §11.4) ; un fichier
d'ancres ou d'en-têtes qui en dépasse une rend l'entrée inutilisable (N-1,
N-2).

| Structure | Borne |
|---|---|
| jeton RFC 3161 | profondeur DER 32 ; 16 certificats dans le jeton ; chemin de 5 certificats au plus, ancre non comprise ; (révision 0.4) clé RSA de 2048 à 8192 bits, exposant impair de 3 à 2³¹ − 1, contrôlés avant toute vérification de signature (EX-9.23) ; (révision 0.9) au plus 16 × 17 vérifications de signature par autorité du fichier d'ancres, chaque couple (certificat émis, émetteur) n'étant vérifié qu'une fois (EX-9.13) |
| preuve `.ots` | 255 opérations par chemin ; argument de 1 à 4096 octets ; message et résultat de 1 à 4096 octets ; charge d'attestation 8192 octets ; URI de 0 à 1000 octets ; `varuint` 9 octets |
| `registre.json` | 17 entrées (révision 0.2 : au plus une entrée `ancre_point_de_controle`) ; 256 reçus par bloc ; 256 journaux par reçu ; 4 sujets par journal |
| `points-de-controle.json` (révision 0.2) | 1 Mio (EX-4.14) ; base64 de 131 072 caractères au plus par ancre (schéma de CT-1) ; jeton décodé de 64 Kio au plus, preuve décodée de 256 Kio au plus ; `path` de la preuve de cohérence de 64 nœuds au plus (schéma) |
| `certificat-commit.json` | 16 certificats ; 128 lignes de precommit ; ligne de 4 194 304 octets UTF-8 au plus (le schéma `registre-v0` borne de plus `line` à 4 194 304 caractères) ; au-delà, R-1 échoue (révision 0.9) |
| `validateurs.json`, ancre `registry` | 16 jeux de 128 validateurs |
| fichier d'ancres | 32 autorités, 8 intermédiaires chacune ; 64 CRL ; 256 déclarations ; 256 clés d'enregistreur |
| fichier d'en-têtes | 200 000 en-têtes |
| tout JSON | profondeur d'imbrication 128 (EX-4.13) |
| toute entrée JSON (révision 0.9 : parties de CT-1, `dossier.json`, `registre.json`, `certificat-commit.json`, `validateurs.json`, fichier d'ancres, fichier d'en-têtes, second manifeste, document de politique d'AT-6) | nombre de valeurs JSON (scalaires, objets et tableaux, racine comprise) au plus égal à la limite de taille de l'entrée (EX-4.13) divisée par 16, et au moins 4 096 ; au-delà, l'entrée est traitée comme un document qui n'est pas du JSON (EX-4.16) : partie inexploitable (E-8, R-1, ou la vérification qui la porte), ou entrée inutilisable (N-1, N-2, code 2) |
| `approbations.json` (révision 0.9) | 1 024 événements dans `events` (`maxItems` du schéma de CT-1) : au-delà, A-1 échoue par le schéma et A-2 échoue en comptant et en nommant les éléments en trop, qui ne sont ni contrôlés un à un (E-1 à E-11, A-2, E-6, N-3) ni rapportés un à un (CT-1 §11.4, A-2) |
| rapport (révision 0.9) | 64 éléments par liste de détails d'une vérification ou d'un contrôle de CT-1, puis le nombre des éléments omis ; détail, résumé et avertissement de 4 096 caractères au plus, troncature écrite ; une validation de schéma rapporte au plus 64 écarts par conteneur et 1 024 en tout, puis le nombre des écarts omis |

Les bornes de la preuve `.ots` sont celles de la bibliothèque de référence
d'OpenTimestamps (R2-F13, R2-F18, R2-F19, R2-F20), sauf la borne de 9 octets et
la forme minimale des `varuint`, choix de cette spécification (la bibliothèque
n'en a pas, R2-F07). Les autres sont des choix de cette spécification,
au-dessus de ce que les parties produites par CT-4 et CT-5 atteignent (un
certificat mesuré fait de 7 075 à 7 782 octets, R3 F47) ; elles sont aussi
celles des schémas de la section 12 et de `registre-v0.schema.json`.
Révision 0.9 : les bornes du rapport (64 détails, 4 096 caractères, écarts de
schéma) ne changent aucun statut ni aucun verdict ; la borne du nombre de
valeurs vaut pour toute entrée JSON, entrées à part comprises
(`--entetes-bitcoin`, `--second-manifeste`, `--ancres`) et pour le document de
politique décodé d'AT-6 ; elle est appliquée pendant l'analyse, avant toute
matérialisation, de sorte qu'une entrée dans sa limite de taille ne puisse pas
épuiser la mémoire du vérificateur (EX-8.4, EX-15.2). La bibliothèque noyau de
CT-1, le vérificateur de référence et le binaire appliquent les mêmes bornes.

### 15.2 Aucune panique, aucune boucle non bornée

**EX-15.2** Toute récursion est bornée par le code (un débordement de pile ne
se rattrape pas en Go, R4 F5.10). Chaque contrôle s'exécute isolé ; une panique
rattrapée est rendue comme erreur interne du vérificateur (code de la section
8), jamais comme un statut `reussi`, `echoue` ou `non_execute`. Révision 0.4 :
cette règle prévaut sur toute autre consigne (une panique n'est jamais
l'échec d'une vérification ni d'un contrôle) ; le vérificateur rend le code 2,
type `erreur_interne` (EX-8.4), sans verdict, et, avec `--json`, le rapport
d'erreur conforme au schéma (EX-8.5), quel que soit le contrôle où la panique
est survenue. Révision 0.9 : un épuisement de mémoire n'est pas une panique
rattrapable ; c'est pourquoi les bornes d'EX-15.1 sont appliquées pendant
l'analyse, avant toute matérialisation (EX-8.4).

### 15.3 Fuzzing

**EX-15.3** Le binaire porte une cible de fuzzing par analyseur : jeton CMS et
`TSTInfo`, certificat et CRL, `.ots`, fichier d'en-têtes, `registre.json`,
lignes de certificat, fichier d'ancres, JSON et JCS de CT-1 ; corpus de
graines dans `testdata/fuzz/` (vecteurs de l'annexe A, exemples de CT-1 et
CT-2) ; `go test` rejoue le corpus à chaque CI, et une tâche bornée par
`-fuzztime` tourne sur AMD64 ou ARM64, seules architectures instrumentées
(R4 F5.01 à F5.03, pratique de sigstore-go, R4 F5.11).

### 15.4 Algorithmes refusés

SHA-1 et MD5 comme empreinte ou dans une signature, RSA de moins de 2048 bits
(T-5) et, révision 0.4, RSA de plus de 8192 bits ou d'exposant public pair ou
hors de 3 à 2³¹ − 1 (EX-9.23) ; SHA-1 n'est admis que comme identifiant de
certificat (T-4).
Signature secp256k1 à S haut (R-5, et CT-1 E-9). Keccak-256 n'est employé que
là où l'EVM et noorcore l'imposent (`BFTBlockHash`, trie des reçus, journaux,
`anchorFingerprint`).

### 15.5 Attaques considérées

| Attaque | Parade | Vecteur (annexe A) |
|---|---|---|
| Rejeu d'un jeton d'horodatage sur un autre manifeste | T-2 : `hashedMessage` = `periodHash` recalculé | `invalide-t2-jeton-autre-manifeste` |
| Jeton d'une TSA que le réviseur n'accepte pas, ou expirée à `genTime` | T-7 | `invalide-t7-tsa-expiree` |
| Clé de TSA compromise | T-10 (`keyCompromise` invalide tous les jetons), y compris quand le réviseur a épinglé l'unité elle-même et que la CRL est dans son fichier d'ancres (EX-9.16) ; une révocation que le fichier d'ancres ne porte pas n'est pas vue | `invalide-t10-tsa-revoquee`, `invalide-t10-unite-epinglee-revoquee` |
| Rétrogradation d'algorithme | T-5 | `invalide-t5-sha1` |
| (révision 0.4) Faux jeton dont le `sid` ne désigne aucun certificat, pour soustraire le jeton à T-5, T-6 et T-7 et le faire passer pour une ancre absente | T-4 : `echoue` dès que le jeton porte des certificats ou que le fichier d'ancres porte une autorité d'horodatage (EX-9.10) | `invalide-t4-sid-introuvable`, `invalide-t4-sid-introuvable-sans-ancres`, `invalide-t4-jeton-sans-certificat` (EX-A.23) |
| (révision 0.4) Clé RSA démesurée (module de plus de 8192 bits, exposant géant) pour faire durer la vérification, ou pour faire diverger deux implémentations | EX-9.23 : clé refusée avant tout calcul (T-5, T-7, T-10) | `invalide-t5-rsa-8200`, `invalide-t5-exposant` (EX-A.23) |
| (révision 0.4) Faux jeton qui déclare un algorithme ou une clé hors de la version 0, pour échapper à T-6 et T-7 et passer pour un hors-périmètre admis | EX-9.24 : T-5 échoue si la clé et l'algorithme ne vont pas ensemble, ou si une clé hors de la version 0 ne se rattache à aucune autorité du fichier d'ancres | `invalide-t5-algorithme-inconnu`, `invalide-t5-cle-ed25519-non-rattachee` (EX-A.23) |
| Preuve OpenTimestamps d'un autre manifeste | O-2 | `invalide-o2-preuve-autre-manifeste` |
| Chaîne d'en-têtes sans travail, ou d'un autre réseau | O-5 (travail, difficulté, réseau, point de contrôle) | `invalide-o5-chaine-sans-travail` |
| Attestation désignant un autre bloc | O-4 | `invalide-o4-mauvaise-hauteur` |
| Certificat d'une autre chaîne signé par le même jeu | R-4 | `invalide-r4-autre-chaine` |
| Jeu de validateurs substitué (certificat forgé, `validateurs.json` assorti) | R-2 : quorum calculé sur le jeu de l'ancre | `invalide-r2-jeu-substitue` |
| En-tête falsifié | R-6 : `BFTBlockHash` recalculé | `invalide-r6-entete-modifie` |
| Reçu falsifié qui garde le `blockHash` certifié | R-7 : racine des reçus recalculée (R3 F32) | `invalide-r7-recu-falsifie` |
| (révision 0.2) Point de contrôle du journal qui ne couvre pas l'événement (`tree_size ≤ leaf_index`), ou d'une autre période | K-4, K-1 (CT-1 §11.4) | dossiers `invalide-k4-…`, `invalide-k1-…` de `spec/vecteurs/ct-1` (CT-1 §11.5) |
| (révision 0.2) Point d'un autre arbre présenté comme préfixe du manifeste | K-5 : algorithme de cohérence de CT-1 §10.7 exécuté | `invalide-k5-coherence-tronquee` de `spec/vecteurs/ct-1` |
| (révision 0.2) Jeton de la clôture, ou d'un autre point, rejoué comme jeton du point | K-7 (T-2 sur `checkpoint_hash` recalculé) | `invalide-k7-jeton-autre-empreinte` |
| (révision 0.2) Preuve OpenTimestamps d'une autre donnée embarquée pour le point | K-9 (O-2 sur `checkpoint_hash`) | `invalide-k9-preuve-autre-empreinte` |
| (révision 0.2) Référence au registre forgée (empreinte, `docType`, contrat) | K-8 : empreinte et `docType` recalculés, contrat de l'ancre | `invalide-k8-empreinte`, `invalide-k8-contrat` |
| (révision 0.2) Ancre de période relabellisée en ancre de point | R-11 : `docType` du point exigé | `invalide-r11-ancre-de-periode` |
| (révision 0.2) Ancre de point non incluse présentée comme incluse | R-11 ; sans entrée, référence déclarative signalée (AV-K-1), `inclusion` à `declarative` et FK sans clause registre | `valide-point-de-controle-reference-declarative` |
| Événement émis par un autre contrat | R-8 | `invalide-r8-autre-contrat` |
| Clôture ou ancre d'une autre période | R-9 | `invalide-r9-cloture-autre-periode` |
| Ancre absente traitée comme réussie | Statuts de la section 6 : `non_execute` n'est jamais compté comme `reussi`, et l'énoncé ne reprend que les contrôles réussis | `valide-seq-7-complet-sans-ancres` |
| Ancre lue dans le dossier ou sur le réseau | EX-12.1, EX-14.4, EX-14.5 | contrôles de 14.2 |
| Analyseur piégé (longueurs, profondeur, octets en trop, formes non minimales) | 9.3, EX-10.2, 15.1, 15.3 | `invalide-t1-octet-en-trop`, `invalide-o1-octet-en-trop` |

## 16. Décisions de l'architecture touchées et alignement avec le dépôt

La décision qui touche l'architecture : **les trois ancres portent sur
`periodHash`**, et non sur SHA-256 de la racine (9.1). Les autres points
viennent des recherches de CT-6.

| Emplacement | Avant | Attendu | État |
|---|---|---|---|
| `ARCHITECTURE.md`, « Ancrage », point 2 | « Une requête RFC 3161 contenant SHA-256 de R » | « contenant `periodHash`, SHA-256 du manifeste préfixé (CT-1 §10.2), qui engage R, les bornes, la continuité, le journal et la clé » | fait |
| `ARCHITECTURE.md`, « Ancrage », point 3 | « `ots stamp` sur R » | « `ots stamp` sur le manifeste préfixé, d'empreinte `periodHash` » | fait |
| `ARCHITECTURE.md`, « Dossier et vérification », contrôle 4 | « égalité entre l'empreinte du jeton et SHA-256 de R » | « … et `periodHash` recalculé » | fait |
| `ARCHITECTURE.md`, « Dossier et vérification », contrôle 8 | « signé par un quorum du jeu de validateurs fourni » | « signé par un quorum du jeu de validateurs que le réviseur déclare dans ses ancres ; hachage du bloc recalculé (`BFTBlockHash`, pas celui d'Ethereum) ; racine des reçus recalculée » | fait |
| `ARCHITECTURE.md` et `README.md`, registre | — | dire que le hachage de bloc de noorcore n'est pas celui d'Ethereum, et qu'un certificat divulgue les transactions brutes de tout son bloc, y compris celles d'autres organisations (R3 F18, F47) | fait |
| `CT-1` §11.2, lignes `jeton-rfc3161.der` et `preuve.ots` | « sur SHA-256 de la racine », « de la racine » ; schéma « CT-5 » | « sur `periodHash` (CT-6 §9, §10) » ; formats fixés par CT-6 | fait (texte seulement) |
| `CT-1` §11.2, ligne `registre.json` | « Reçu de `submitPeriod` et de `anchor`, valeurs lues (`getPeriod`, `lookup`, `recorderByPubKey`) » | « Entrées de CT-6 §11.2.1 : en-têtes, tous les reçus du bloc, index ; aucune valeur d'état » | fait (texte seulement) |
| `CT-1` §11.2, lignes `certificat-commit.json` et `validateurs.json` | un certificat ; « jeu de validateurs du bloc » | un certificat par bloc (CT-6 §11.2.2) ; jeux déclarés avec hauteurs (§11.2.3) | fait (texte seulement) |
| `CT-1` §11.3, ligne 4 ; §11.4, dernier paragraphe | « égalité avec SHA-256 de la racine » ; « spécifiés par CT-5 et CT-4 » | « égalité avec `periodHash` » ; « spécifiés par CT-6 (T-, O-, R-) » | fait (texte seulement) |
| `CT-1` §11.4, `dossier.json` qui n'est pas du JSON | rangé sous D-1 (code 1) | entrée inutilisable, code 2 (`dossier_illisible`, EX-4.12, EX-5.2) ; un `dossier.json` qui est du JSON mais pas un index conforme reste un échec de D-1 (code 1) | fait (texte de CT-1 §11.4 aligné ; écart de CT-6 au comportement de la version CT-1 : aucun, celle-ci rendait déjà le code 2) |
| `chain/README.md`, « Rétention » | « ≈ 83 h à un bloc par seconde » | « ≈ 83 h à un bloc par seconde ; ≈ 73 h à la cadence de 1,14 bloc/s mesurée » (R3 F46) | fait |
| `scripts/verify/README.md`, « Ce que le vérificateur ne prouve pas » | `BFTBlockHash` non recalculé | renvoi au contrôle 8 de `dossier.mjs` (R-6, R-7), qui recalcule hachage de bloc et racine des reçus | fait |
| `NOTICE` | — | mention des licences tierces livrées avec le binaire (EX-14.10, R4 F3.12) | à faire en phase 2, avec le binaire |
| `ARCHITECTURE.md`, « Dossier et vérification », contenu du dossier | « le reçu de la transaction du registre avec le certificat de commit de son bloc et le jeu de validateurs de ce bloc » | « les entrées du registre (inscription de la clé, ancre, clôture) avec l'en-tête et tous les reçus de leurs blocs, le certificat de commit de chaque bloc, et le jeu de validateurs déclaré » | fait |
| `spec/README.md` | CT-6 « à écrire » ; cinq schémas | CT-6 en revue ; schémas de CT-6 (`ancres-confiance`, `entetes-bitcoin`, `registre`, `validateurs`, et celui du rapport) ; vecteurs `ct-6/` | fait |


Révisions. **Version 0.1** (2026-10-22) : première rédaction, soumise à la
porte 1 ; EX-6.15, EX-9.21, EX-13.12 et EX-13.13 ajoutées par une révision
avant publication (section 0). **Version 0.2** (2026-10-25) : vérification de
la partie facultative `points-de-controle.json` de CT-1 révision 0.3. Ajouts
seuls : aucun code de retour, aucun des huit contrôles, aucune vérification
existante, aucun fragment F0 à F8 n'est retiré ni modifié dans son sens ; les
cinquante dossiers de `spec/vecteurs/ct-6` et les quarante de CT-1 gardent
leur verdict, leur code et leur `attendu.json` (EX-6.18, V-9). Ajouts : famille
K- rattachée aux contrôles (5.4 : EX-5.7 à EX-5.9), fragment FK (EX-6.16),
`facts.checkpoint` (EX-6.17), compatibilité (EX-6.18), V-9, section 7.9
(EX-7.2), ligne `Pt de contrôle` et neuf schémas (EX-8.8, EX-8.9), K-7 (9.9,
EX-9.22, AV-K-2), K-9 (10.9, EX-10.16), rôle `ancre_point_de_controle`, R-11
et K-8 (11.9 : EX-11.23 à EX-11.25, AV-K-1, AV-K-3), fichier d'ancres
inchangé (EX-12.6), exigences à CT-5 pour les points (13.4 : EX-13.14 à
EX-13.19), limites (EX-4.14, 15.1, 15.5, section 17), vecteurs (EX-A.13 à
EX-A.17), sources (annexe B.5). Règles dont le texte est complété en place,
sans changement pour un dossier sans la partie : EX-4.3, EX-5.2, EX-5.6,
EX-6.3, EX-6.4, EX-6.8, EX-6.13, EX-9.18, EX-10.12, EX-11.20, EX-11.21,
EX-12.4 ; tables 2, 3.3, 4.2, 4.5, 5.1, 5.3, 6.2, 6.9, 8.6, 11.2.1, 11.4,
11.6, 12.5, 15.1, 15.5 ; terme « point de contrôle Bitcoin » (section 2).

Alignement de la révision 0.2 avec le dépôt (« fait » : dans cette version de
spécification ; « à faire » : attendu des références JavaScript, des vecteurs,
des vérificateurs Go ou d'une autre spécification, nommés) :

| Emplacement | Avant | Attendu par la révision 0.2 | État |
|---|---|---|---|
| `spec/schemas/rapport-verification-v0.schema.json` | identifiants D- à N- ; `facts` à cinq membres ; AV-T/O/R/N ; rôles `cloture`, `ancre`, `inscription` | identifiants K- et R-11 ; `facts.checkpoint` facultatif (`$defs/faits_point_de_controle`, `faits_ancre_registre_point`) ; `$defs/faits_horodatage` et `faits_bitcoin` partagés avec `facts.timestamp` et `facts.bitcoin` ; AV-K- ; rôle `ancre_point_de_controle` ; un rapport 0.1 reste valide | fait |
| `spec/schemas/registre-v0.schema.json` | trois rôles, 16 entrées | rôle `ancre_point_de_controle` (au plus une entrée), 17 entrées ; tout `registre.json` 0.1 reste valide | fait |
| `spec/schemas/ancres-confiance-v0.schema.json`, `entetes-bitcoin-v0`, `validateurs-v0` | — | inchangés (EX-12.6) | fait |
| `scripts/lib/verificateur.mjs` | index à douze parties ; contrôles sans K- ; huit schémas | index à douze ou treize parties ; K-1 à K-9 (K-1 à K-6 par `journal.mjs`, K-7 par `horodatage.mjs` sur `checkpoint_hash`, K-9 par `ots.mjs`, K-8 par 11.9) ; FK ; `facts.checkpoint` ; ligne `Pt de contrôle` ; neuf schémas ; `points-de-controle.json` dans les fichiers lus, limite 1 Mio | fait (avec CT-5 ; AV-K-4 ajouté par la revue, 9.9) |
| `scripts/lib/registre.mjs` | rôles `cloture`, `ancre`, `inscription` ; R-1 à R-10 | rôle `ancre_point_de_controle` (`ecartsRoles`, `decoderJournal`), R-11, `DOC_TYPE_POINT_DE_CONTROLE`, AV-K-1, AV-K-3, `facts.checkpoint.registry` | fait (avec CT-5) |
| `scripts/lib/horodatage.mjs`, `scripts/lib/ots.mjs` | propositions d'énoncé « le manifeste d'empreinte … » | inchangés pour T- et O- ; `verifierJeton` et `verifierPreuve` appelés avec `checkpoint_hash` pour K-7 et K-9 ; les clauses de FK sont construites par `verificateur.mjs` (EX-6.16) | fait (avec CT-5) |
| `scripts/verify/dossier.mjs` | huit schémas | neuf schémas (`point-de-controle-v0.schema.json` chargé et placé dans le registre) ; même interface, aucune option nouvelle | fait (avec CT-5) |
| `scripts/vecteurs/generer-ct6.mjs`, `scripts/vecteurs/ct6/*`, `spec/vecteurs/ct-6/` | 50 dossiers ; jetons et preuves des périodes ; capture de sept blocs | nouveaux dossiers (EX-A.16), jeton et preuve du point couvrant (EX-A.13, EX-A.14), `chaine-points.json`, capture de l'ancre du point (EX-A.15), `INDEX.md` ; les 50 dossiers et leurs `attendu.json` inchangés octet pour octet ; deux générations identiques | fait (68 dossiers : 50 inchangés et 18 avec la partie, dont `valide-point-de-controle-point-contresigne`, `valide-point-de-controle-point-de-cloture` et `invalide-k1-double-defaut`, EX-A.16) |
| `test/verificateur.test.js`, `test/confrontation.test.js`, `.github/workflows/ci.yml` | exemples 8.5 et 8.6 (huit schémas), 50 dossiers | V-9 ; exemple 8.6 à neuf schémas et `facts.checkpoint` ; nouveaux dossiers ; `openssl ts -verify -digest <checkpoint_hash> -token_in` et `python-opentimestamps` sur les nouveaux vecteurs (EX-A.17) | fait (avec CT-5) |
| Vérificateurs Go (`spec/vecteurs/ct-1/verificateur-independant`, indépendant ; nouveau `spec/vecteurs/ct-5/verificateur-independant`, vérificateur de cohérence des vecteurs, non indépendant depuis le complément du 2026-11-15 de CT-5 A.5) | douze parties, inclusion seule | treize parties, point, cohérence, K-1 à K-6 (CT-1 §17) ; K-7 à K-9 et R-11 hors du périmètre de ces modules, comme les contrôles 4, 5 et 8 | fait (CT-1 §17, CT-5 annexe A.5) |
| CT-1 §11.4, K-3 | « clé absente : non exécuté, l'échec étant porté par E-8 » | la clé du point n'est pas exigée dans `cles.json` par CT-1 §11.2 : K-3 échoue quand elle en est absente (5.4) ; CT-1 à aligner d'un mot | fait (CT-1 §11.4, texte, 2026-10-25) |
| CT-1 §11.4, K-8 | « `chain_id` et `contract` égaux à ceux du fichier d'ancres » | seul `contract` est comparé ; `chain_id` (identifiant EVM) n'a pas d'ancre et reste déclaratif (EX-11.25, section 17) ; CT-1 à aligner d'un mot | fait (CT-1 §11.4, texte, 2026-10-25) |
| CT-5 §9.2 (EX-9.2), §14 | « R-9 étendu au `docType` du point » | vérification R-11 à part, R-9 inchangée (11.9) ; même effet sur les dossiers | fait (CT-5 version 0.1, EX-9.2, EX-10.4 et §14) |
| CT-4 §6.4 | une ligne (`noortrace/periode/v0`) | ligne `noortrace/point-de-controle/v0` = `0x72c486c933f8fb8fef2c726539023e8fd80113cc0ca89e3fdf1314d553932178` (CT-1 §11.2, CT-5 §9.5) | fait (CT-4 révision 0.3, texte) |
| `spec/README.md` | CT-6 version 0.1 | CT-6 version 0.2 ; `-r spec/schemas/point-de-controle-v0.schema.json` dans toute commande `ajv` qui charge `dossier-v0.schema.json` (CT-1 §17) ; vecteurs nouveaux | fait |
| `README.md`, `README.fr.md`, `ARCHITECTURE.md`, `CHANGELOG.md` | vérificateur à huit contrôles sur `periodHash` ; fenêtre « une heure » | le vérificateur vérifie aussi le point de contrôle du journal et énonce la fenêtre bornée au point (7.9) ; révision 0.2 au journal des changements | à faire (documents racine, hors de cette version) |

La révision 0.3 ne touche aucune décision de l'architecture. Alignement de
la révision 0.3 avec le dépôt (« fait » : dans cette version de la spécification ;
« à faire » : attendu des références JavaScript, des vecteurs, des
vérificateurs Go ou d'une autre spécification, nommés) :

| Emplacement | Avant | Attendu par la révision 0.3 | État |
|---|---|---|---|
| `spec/schemas/rapport-verification-v0.schema.json` | identifiants D- à N- et K- ; AV-T/O/R/N/K ; `facts` sans `perimeter` | identifiants AT- (`id_verification`), AV-AT- (`avertissement`), `$defs/faits_perimetre`, `facts.perimeter` facultatif ; tout rapport des révisions 0.1 et 0.2 reste valide | fait |
| `spec/schemas/attestation-perimetre-v0.schema.json` | — | schéma nouveau (CT-7), embarqué par le vérificateur | fait |
| `scripts/lib/verificateur.mjs`, `scripts/verify/dossier.mjs` | treize parties, neuf schémas | quatorze parties ; AT-1 à AT-7 par `scripts/lib/securite.mjs`, exclues des statuts, de `failed_checks`, de `blocking_unexecuted` et de la borne ; FP, `facts.perimeter`, AV-AT-, ligne `Périmètre` ; dix schémas | fait (code de l'attestation) |
| `scripts/vecteurs/generer-ct6.mjs`, `spec/vecteurs/ct-6/` | 68 dossiers | dossiers nouveaux de CT-7 annexe A.7 (famille `ct-6`) ; les 68 inchangés | fait (code de l'attestation ; 73 dossiers) |
| `test/verificateur.test.js` | V-1 à V-9 | V-10 ; exemple annoté `faits_perimetre` validé ; exemple de 8.6 régénéré avec dix schémas et `facts.perimeter` | fait (code de l'attestation) |
| `spec/README.md` | CT-6 version 0.2 | CT-6 version 0.3 ; table des schémas : `attestation-perimetre-v0` | fait |
| `README.md`, `README.fr.md`, `ARCHITECTURE.md`, `CHANGELOG.md` | vérificateur sans attestation de périmètre | attestation jointe vérifiée, rapportée « déclarée, non prouvée », sans effet sur le verdict (fragment FP, `facts.perimeter`) | à faire (alignement des documents racine) |

**Version 0.4** (2026-11-03). La construction du binaire Go depuis le seul
texte (section 14, `verificateur/LISEZMOI.md`, « Lectures », 24 points) et
celle de la bibliothèque noyau depuis le seul texte de CT-1
(`paquets/noyau/LISEZMOI.md`, « Lectures de CT-1 ») ont relevé des passages
que le texte ne tranchait pas, des contradictions et des erreurs ; leur
confrontation a relevé un désaccord sur le contrôle 8 d'un dossier sans
événement exploitable ; la relecture du binaire a relevé deux défauts de
sûreté. La révision les tranche dans le texte, par cet ordre de choix : ce que
les vecteurs publiés fixent ; sinon ce que les implémentations font de
concert quand c'est sûr ; sinon la règle sûre, justifiée. Aucune décision de
l'architecture n'est touchée ; aucune règle n'est retirée ni renumérotée ;
aucun schéma ne change (la borne de 128 niveaux, les formats de désignation
et les raisons employées sont déjà ceux des schémas). Sections touchées : 0
(conventions et liste des règles), 2 (terme « Exploitable »), 4.2 (EX-4.2,
EX-4.3),
4.4 (EX-4.9), 4.5 (EX-4.11, EX-4.12, EX-4.13 corrigée, EX-4.16, EX-4.17),
5.3 (EX-5.4), 5.4 (EX-5.9, K-6), 5.6 nouvelle (EX-5.13 à EX-5.20), 6.2 (table, `ancre_absente`),
6.5 (EX-6.16), 6.7 (EX-6.22), 6.9 (V-7 : compte des dossiers de CT-1), 7.1, 7.3, 7.4 (T-4), 8.2 (EX-8.2), 9.5 (table,
EX-9.10 corrigée, EX-9.11 corrigée, EX-9.15, EX-9.23, EX-9.24), 9.6
(EX-9.18), 10.5 (EX-10.12), 11.3.3 (EX-11.6), 11.4 (EX-11.10, EX-11.12,
EX-11.14 corrigée), 11.5 (EX-11.20), 11.9 (EX-11.25, AV-K-1), 12.4 (EX-12.2, EX-12.3), 13.1 (EX-13.1), 14.1 (EX-14.1
corrigée), 14.3 (EX-14.3 corrigée), 15.1, 15.2, 15.4, 15.5, 16, annexe A
(A.7 : compte des dossiers de CT-1 ; A.9 nouvelle : EX-A.22 à EX-A.24, dont
les dossiers `valide-o3-hors-profil-seul` et
`invalide-proposition-membre-mal-type`), annexe B (B.7 nouvelle).

Règles qui changent un comportement, et implémentation qui doit changer :

| Règle | Cas | Comportement exigé | Binaire Go | Référence JavaScript |
|---|---|---|---|---|
| EX-9.10 | `sid` qui ne désigne aucun candidat, jeton avec `certificates` ou fichier d'ancres avec une autorité d'horodatage | T-4 `echoue`, T-5 à T-11 `prerequis_en_echec`, contrôle 4 `echoue`, code 1 | à changer (`ancre_absente`, code 0 ; complément du 2026-11-23 : ce code 0 sur un dossier d'essai est devenu 3) | à changer (idem) |
| EX-9.23 | clé RSA de plus de 8192 bits, exposant pair ou hors de 3 à 2³¹ − 1 | refus avant calcul : T-5 `echoue` (clé de `S`), signature non comptée dans T-7, CRL écartée (AV-T-3) | à changer (aucune borne de module ; exposant pair admis) | à changer (aucune borne ; au-delà de 16 384 bits, refus d'OpenSSL rendu comme une signature fausse, T-6) |
| EX-9.24 | `signatureAlgorithm` non admis sous une clé admise (ou l'inverse) ; clé hors de la version 0 sans rattachement à une autorité fournie | T-5 `echoue`, T-6, T-7, T-10, T-11 `prerequis_en_echec`, contrôle 4 `echoue`, code 1 avec ou sans `--exiger 4` ; clé hors de la version 0 rattachée : `hors_perimetre_version` admise, avec les textes d'EX-9.24 ; sans autorité : `ancre_absente` | à changer (`hors_perimetre_version`, code 0 ; complément du 2026-11-23 : code 3 sur un dossier d'essai) | à changer (idem ; essai : code 0, code 3 avec `--exiger 4` ; complément du 2026-11-23 : code 3 dans les deux cas, pièces d'essai) |
| EX-9.15 | `serialNumber` de plus de 160 bits (ou négatif) | aucun effet sur T-9 ; rapporté tel qu'encodé | conforme pour la taille (essai : code 0 ; complément du 2026-11-23 : code 3, pièces d'essai) | à changer (T-9 `echoue`, code 1 ; borne `bitsNumeroSerie` et refus du signe à retirer) |
| EX-5.13 (complément) | voisin qui n'est pas un objet (présent) | E-1, C-1, C-2, C-3, P-3 en échec ; E-2 à E-11 `non_execute` (`prerequis_en_echec`) faute d'échec ailleurs ; ni A-4 ni K-6 n'échouent pour lui | à changer (essai : E-2 à E-11 rapportées réussies) | conforme (essai) |
| EX-5.13 (complément) | membre `previous` ou `next` absent | C-1, C-2, C-3, P-3 en échec ; pas E-1 | à changer (essai : fait aussi échouer E-1) | à changer (essai : seule C-1 échoue) |
| EX-5.13 (complément) | `approval` ni nul ni objet ; `execution.tool` qui n'est pas une chaîne | A-1 à A-4 en échec (A-4 compris) ; E-3 en échec | conforme (essai) | à changer (essai : A-4 `piece_hors_dossier` ; E-3 réussie) |
| EX-5.15 (complément) | événement inexploitable et échec sur une autre partie | l'échec l'emporte (P-1, P-5, E-8…) | conforme (essai : E-1, E-8, P-1, P-5) | conforme (essai) |
| EX-4.11, EX-5.16 (complément) | `approval` nul, `approbations.json` déclarée présente, fichier absent | D-2 et A-1 en échec | conforme (essai) | conforme (essai) |
| EX-5.9 (complément) | K-6, `voisins.json` inexploitable, `last_seq` = `seq` de l'événement prouvé | K-6 jugée sur l'événement prouvé | conforme (relevé du binaire) | à vérifier sur le vecteur nouveau |
| EX-10.12 (complément) | preuve dont toutes les attestations sont sous une opération hors profil | contrôle 5 `hors_perimetre_version`, textes « aucune date établie » | à vérifier : textes d'EX-10.12 | à vérifier : textes d'EX-10.12 |
| EX-11.6 (complément) | membre connu d'un corps de proposition ou de vote mal typé | ligne refusée, R-5 en échec | à changer (relevé : corps de proposition contrôlé sur les seules formes de la table) | conforme (`CHAMPS_PROPOSITION`, `CHAMPS_VOTE`) |
| EX-9.24 (complément) | cas 2, `genTime` illisible | aucun rattachement, T-5 en échec | conforme (relevé) | à vérifier |
| EX-A.3 (complément) | attendu d'un cas « avec `--exiger 4` » et d'un cas en code 2 | `exit_code_exiger_4` ; `exit_code` 2 et `error_kind` | sans objet (banc de rejeu : lire ces noms) | conforme pour `exit_code_exiger_4` (attendus publiés) |
| EX-11.25 (AV-K-1) | K-8 en échec ou non exécutée, parties du contrôle 8 absentes | pas d'AV-K-1 | à changer (lève AV-K-1 ; essai) | conforme |
| EX-11.14, EX-11.6 | corps de precommit sans `Type`, `Type` `null` ou entier de 0 à 255 différent de 2 ; `proposer` fait de blancs | ligne acceptée, AV-R-2 | à changer (exige `Type` = 2 ; refuse un `proposer` fait de blancs) | conforme |
| EX-5.15, EX-5.4, EX-11.20 | `evenement.json` inexploitable, parties réservées présentes | P-1, T-2, O-2, R-9, R-10 `non_execute` (`prerequis_en_echec`) ; contrôles 4, 5, 8 `non_execute` (`prerequis_en_echec`) ; N-4 absente ; contrôle 1 `echoue` ou `non_execute`, jamais `reussi` | conforme | à changer (P-1, T-2, O-2, R-9, R-10, N-4 `reussi`, contrôles 4, 5, 8 `reussi` ; contrôle 1 et E-1 `reussi` pour un `evenement.json` absent du répertoire) |
| EX-5.9 | K-6 quand `voisins.json` est inexploitable | `non_execute`, `prerequis_en_echec` | à changer (CT-1 révision 0.5, table d'alignement) | à changer (idem) |
| EX-5.16 | `approval` nul et `approbations.json` déclarée absente sous une autre raison que « aucune approbation liée » | A-1 `echoue`, A-2 à A-4 `prerequis_en_echec` | à changer (CT-1 révision 0.5) | à changer (idem) |
| EX-5.14 | D-1 quand `evenement.json` est inexploitable | `non_execute` (`prerequis_en_echec`) | à changer (`reussi`) | à changer (`reussi`) |
| EX-4.11, point 1 | partie réservée déclarée présente, absente du répertoire ou non ordinaire | D-2 seule en échec ; T-1, O-1, R-1, R-3 `non_execute` (`prerequis_en_echec`) ; contrôle `non_execute` (`prerequis_en_echec`) | conforme | à changer (T-1, R-1 ou R-3 `echoue`) |
| EX-4.11, point 2 | partie au-delà de sa limite | D-2 ne compare pas la partie ; la vérification qui la porte échoue | conforme | à changer (D-2 `echoue`) |
| EX-4.11, point 3 | index contraire à son schéma | D-1 `echoue`, rien n'est lu, tout le reste `prerequis_en_echec` | conforme | à changer (vérifie les parties) |
| EX-4.11, point 3 | index de plus de 1 Mio, qui est du JSON | comme un index contraire à son schéma : D-1 `echoue`, code 1 | conforme | à changer (code 2, `taille_depassee`) |
| EX-4.12, point 2 | `dossier.json` sans forme canonique | E-2 `echoue`, code 1 | conforme | à changer (code 2, `dossier_illisible`) |
| EX-4.12, point 3 | second manifeste sans forme canonique | code 2, `entree_illisible` | à changer (P-5 `echoue`, code 1) | conforme |
| EX-4.16, point 1 | partie avec marque d'ordre d'octets ou UTF-8 mal formé | pas du JSON : vérification qui porte la partie en échec (E-1 pour `evenement.json`) | conforme | à changer (E-2) |
| EX-4.16, point 1 | substitut encodé en UTF-8 (`ED A0 80`) | défaut de forme canonique (E-2) | à changer (E-1) | conforme |
| EX-4.16, point 3 | profondeur 128 et 129 | 128 admise, 129 refusée (partie inexploitable), comptage de CT-1 §4, règle 7 | à changer (compte un niveau de plus : refuse 128 conteneurs imbriqués dont le dernier n'est pas vide) | à changer au 2026-11-03 matin (aucune borne) ; borne de 128 comptée sur les conteneurs appliquée par défaut depuis l'alignement du même jour (option `profondeurMax`), comme CT-1 §16 le constate |
| EX-4.17 | `--ancres`, `--entetes-bitcoin`, `--second-manifeste` ou pièce qui est un lien symbolique | code 2 | conforme | à changer (suit le lien) |
| EX-6.22 | `org_id` ou `execution.tool` hors format | membres annulés un à un | à changer (annule `org_id` et `journal_id` ensemble, et `event` pour `tool`) | conforme |
| EX-5.17 | E-3 : cohérence d'un appel d'outil (décision, statut, `approval`, effets), `approval` d'un échange, effets d'une décision, et les autres règles de CT-1 §5.3 (révision 0.5) | règle exacte de CT-1 §5.3, révision 0.5, sur l'événement prouvé, les voisins et les décisions jointes | à changer (sa lecture 13 omet la cohérence d'un appel, l'`approval` d'un échange et les effets d'une décision) | à changer selon la table d'alignement de CT-1 révision 0.5 |

Cas tranchés sans changement (les deux implémentations le font déjà) :
EX-4.2 (le binaire rend le code 2 tant qu'un contrôle n'est pas construit ;
la référence vérifie toutes les parties), EX-4.12 point 3 pour les fichiers
d'ancres et d'en-têtes, EX-5.13, EX-5.16, EX-5.18, EX-5.19, EX-5.20, EX-6.16,
EX-8.2, EX-9.18, EX-10.12 et EX-11.20 (K- en échec, partie requise absente),
EX-11.10, EX-11.12, EX-12.2 (identifiants de validateurs), EX-15.2 ;
EX-14.1 et EX-14.3 décrivent ce que fait le module `verificateur/` (`go.mod` :
`go 1.27`, `toolchain go1.27.5`, deux modules requis ; `go.sum` : les six
lignes ; `vendor/modules.txt` : `cryptobyte`, `cryptobyte/asn1`,
`secp256k1`, `secp256k1/ecdsa`).

Alignement de la révision 0.4 avec le dépôt (« fait » : dans cette révision ou,
le 3 novembre 2026, par l'alignement des implémentations, des vecteurs et
des autres spécifications, en salle blanche à partir de ce texte ; « à
faire » : encore attendu) :

| Emplacement | Avant | Attendu par la révision 0.4 | État |
|---|---|---|---|
| `verificateur/` (binaire Go) | lectures 1 à 24 de son `LISEZMOI.md` | comportements de la table ci-dessus ; « Lectures » remplacées par des renvois aux règles de CT-6 | fait (`go test ./...` dans `verificateur/`, dont `moteur/revision04_test.go` et `horodatage/revision04_test.go` ; section « Règles des révisions » de son `LISEZMOI.md`) |
| `scripts/lib/verificateur.mjs`, `scripts/lib/journal.mjs` (vérifications de CT-1 du dossier), `scripts/lib/horodatage.mjs`, `scripts/lib/registre.mjs`, `scripts/lib/certificat-commit.mjs`, `scripts/lib/ots.mjs`, `scripts/verify/dossier.mjs` | comportements de la colonne « Référence JavaScript » | règles de la table ci-dessus | fait (`test/verificateur.test.js`, `test/horodatage.test.js`, `test/journal.test.js`, `test/registre.test.js`) |
| `scripts/vecteurs/generer-ct6.mjs`, `scripts/vecteurs/ct6/*`, `spec/vecteurs/ct-6/` | 73 dossiers | clés, jetons, ancres et dossiers d'EX-A.22 à EX-A.24 ; les 73 dossiers et leurs attendus inchangés | fait (93 dossiers, dont `valide-o3-hors-profil-seul` et `invalide-proposition-membre-mal-type`, ajoutés avec les compléments d'EX-10.12 et d'EX-11.6 ; 39 cas dans `rfc3161/attendu.json`) |
| CT-1 §11.4 (révision 0.5) | P-1, D-1, E-2, E-3, A-1 à A-4, E-9 sans les cas d'EX-5.13 à EX-5.20 | mêmes règles, du côté de CT-1 | fait (CT-1 révision 0.5) |
| `spec/README.md` | CT-6 version 0.3 | CT-6 version 0.4 | fait |

Alignement de la révision 0.5 avec le dépôt (relecture adversariale de
l'étape 5 de la construction, 2026-11-09) :

| Emplacement | Avant | Attendu par la révision 0.5 | État |
|---|---|---|---|
| `verificateur/` (binaire Go), paquets `ots` et `horodatage` | arbre `.ots` lu sans contrôle des doublons ; `SubjectPublicKeyInfo` lu à T-5 (`lireCle`), clé RSA mal formée « refusée » par T-5 | deux attestations ou deux opérations identiques sous un même nœud : O-1 en échec, `doublon` (§10.2) ; `SubjectPublicKeyInfo` et `RSAPublicKey` lus selon §9.3 à la lecture du certificat, T-1 en échec (EX-9.7) | fait (`ots/format.go`, `horodatage/certificat.go` ; `ots/format_test.go`, `horodatage/revision05_test.go`, rejeu des vecteurs) |
| `scripts/lib/ots.mjs`, `scripts/lib/horodatage.mjs` (référence JavaScript) | idem ; extensions connues décodées par T-7 et T-8, une valeur mal formée jugée là | mêmes règles ; `basicConstraints`, `keyUsage`, `extKeyUsage` et `subjectKeyIdentifier` décodées à la lecture du certificat | fait (`test/ots.test.js`, `test/horodatage.test.js`) |
| `scripts/vecteurs/ct6/*`, `spec/vecteurs/ct-6/` | 12 preuves, 26 jetons, 20 et 39 cas | `o1-attestation-en-double.ots` (21 cas), `tsa-cle-longueur-non-minimale.pem`, `tsa-extension-mal-formee.pem`, `t1-cle-longueur-non-minimale.der`, `t1-extension-mal-formee.der` (28 jetons, 41 cas) ; les 93 dossiers inchangés | fait |
| `confrontation/ots`, `confrontation/rfc3161` | lecture `acceptee` ou `refusee` ; T-1 établi par les seuls chargeurs d'OpenSSL | lecture `acceptee_en_ecrasant` (resérialisation différente) tenue pour O-1 en échec ; longueurs non minimales (`asn1parse`, `hl`) et extension connue indécodable (`x509 -purpose`, `code=-1`) tenues pour T-1 en échec | fait (`sorties/ots.txt`, `sorties/rfc3161.txt`) |
| `spec/README.md` | CT-6 version 0.4 | CT-6 version 0.5 | fait |

**Version 0.6** (2026-11-11). Page de vérification : section 18, nouvelle
(EX-18.1 à EX-18.13). Une page statique publique, servie sur une origine
distincte de toute console et de toute application d'exploitant, exécute
dans un travailleur du navigateur le programme `cmd/noortrace-verifier`
compilé pour `GOOS=js GOARCH=wasm`, sur un dossier (répertoire, `.zip`,
`.tar`, `.tar.gz`), un fichier d'ancres et un fichier d'en-têtes que
l'utilisateur choisit, sans rien envoyer ; elle affiche, octet pour octet, le
rapport lisible, le rapport JSON, la sortie d'erreur et le code du binaire
pour les mêmes entrées et les mêmes options, l'énoncé dans les deux langues,
et n'affirme rien pour le code 2. Elle fixe la confiance ajoutée (l'origine et
le navigateur), la construction reproductible de l'artefact et le contrôle de
son empreinte, les fichiers de la page et leur intégrité, l'arbre de fichiers
présenté au programme, la politique de sécurité des contenus et les autres
en-têtes, et les épreuves. Le périmètre de la section 1 est complété (point
10, table des livrables) ; l'export du dossier reste hors périmètre, fonction
de l'enregistreur (CT-2 §15.7, révision 0.8). Sections touchées : en-tête, 0
(liste des règles), 1, 8.1 (renvoi qui complète EX-8.1, sans effet normatif
nouveau), 16, 17, 18 ; annexe B (B.8). Aucune règle existante n'est modifiée
ni retirée ; aucun schéma, aucun vecteur, aucun code de retour, aucun
contrôle ni aucun verdict ne change.

Alignement de la révision 0.6 avec le dépôt :

| Emplacement | Avant | Attendu par la révision 0.6 | État |
|---|---|---|---|
| `verificateur/` (module Go) | binaire natif seulement ; aucune construction `js/wasm` | artefact `noortrace-verifier.wasm` par la recette d'EX-18.3, deux constructions comparées (EX-18.4), `go list -deps` sous `GOOS=js GOARCH=wasm` sans `net/http`, `crypto/tls` ni `os/exec` ; aucun fichier source propre à `js` | fait (étape 6 : `verificateur/scripts/construire-wasm.sh`, go1.27.3, deux constructions aux mêmes octets, 6 460 exécutions sans écart, B.9) ; essai de faisabilité du 2026-11-11 en go1.24.7 : construction reproductible et 760 exécutions sans écart sous Node (EX-18.4) |
| Page de vérification (fichiers de 18.3, script de construction du dépôt) | absente | fichiers et contenu de 18.3, intégrité d'EX-18.6, entrées d'EX-18.7, arbre d'EX-18.8, exécutions et affichage d'EX-18.9 et EX-18.10, contrôle d'EX-18.5 | fait (étape 6 : `paquets/verification-web`) |
| Hébergement de la page | — | origine distincte et en-têtes d'EX-18.11 et EX-18.12 | à faire |
| Publication (EX-14.9) | binaires, `SHA256SUMS` | `noortrace-verifier.wasm` et les fichiers de la page dans `SHA256SUMS`, résultats des épreuves d'EX-18.13 | à faire, avec la première version publiée |
| CT-2 §0.2, ligne « §11 Dossier » | « CT-6 en fixe la ligne de commande » (de l'export) | l'export a sa commande dans CT-2 15.7 ; CT-6 ne fixe que celle du vérificateur | fait (CT-2 révision 0.8) |
| Plan de tests | — | cas d'EX-18.13 et des refus d'EX-18.7 | fait (révision 0.8 du plan de tests : TE-23 et TA-101 exécutables) |
| `spec/README.md` | CT-6 version 0.5 | CT-6 version 0.6 (page de vérification) | fait |

Révision 0.7 (2026-11-11). La construction de la page à l'étape 6 a mesuré ce
que la révision 0.6 laissait « non vérifié » et relevé des écarts entre le
texte et ce que go1.27.3 et Chromium 141 font ; la révision les inscrit en
place, sans règle nouvelle ni retirée, sans changer aucun contrôle, verdict,
code de retour, schéma ni vecteur : recette d'EX-14.6 et d'EX-18.3 qui vide
`GOEXPERIMENT`, `GOFIPS140` et, pour l'artefact, `GOWASM`, que `GOENV=off` ne
neutralise pas (mêmes octets qu'avant pour une construction sans elles) ;
paquets de la bibliothèque standard qui importent `syscall/js` sous go1.27.3
(`syscall` et `time`, EX-18.3) ; mesures de la construction et de l'épreuve
d'identité (EX-18.4) ; attribut `crossorigin="anonymous"` exigé par
`Integrity-Policy` (EX-18.6) ; bornes d'une archive précisées, archive mal
formée refusée, mêmes bornes pour un répertoire, noms d'une archive `zip -X`
(EX-18.7) ; `writeSync` et `--langue` toujours passée (EX-18.8) ; minuteries
d'une exécution, sens des codes en anglais (EX-18.9) ; comportement de
Chromium 141 sous `Integrity-Policy` (EX-18.12) ; message d'une destination
non prise en charge, qui n'est pas une violation (EX-18.13) ; faits datés en
annexe B.9, nouvelle. Sections touchées : en-tête, 0, 14.3 (EX-14.6), 16,
18 ; annexe B (B.9).

| Emplacement | Avant | Attendu par la révision 0.7 | État |
|---|---|---|---|
| `verificateur/scripts/construire.sh` | `GOEXPERIMENT` et `GOFIPS140` héritées de l'environnement | vidées, ou construction refusée quand l'une est non vide (EX-14.6) | fait (étape 6 : vidées par la recette et refusées si non vides) |
| `verificateur/scripts/construire-wasm.sh` | — | `GOWASM`, `GOEXPERIMENT` et `GOFIPS140` refusées si non vides | fait (étape 6) |
| `paquets/verification-web` | aucune borne pour un répertoire choisi | bornes d'EX-18.7 appliquées au répertoire avant toute lecture | fait (étape 6) |
| `spec/README.md` | CT-6 version 0.6 | CT-6 version 0.7 | fait (étape 6) |

Révision 0.8 (2026-11-12), textuelle et minimale. La construction de
l'étape 7 prépare la publication du binaire sans rien publier : travail de
version de l'intégration continue, déclenché à la main ou par une étiquette,
et script de préparation qui rejoue la production hors réseau public. La
révision fixe ce que le texte laissait « en phase 2 » : l'image de
construction et le second constructeur témoin (EX-14.7), les noms des
fichiers et la forme du commentaire de confiance (EX-14.9). Aucune règle
nouvelle ni retirée ; aucun contrôle, verdict, code de retour, schéma ni
vecteur ne change. Sections touchées : en-tête, 14.3 (EX-14.7), 14.4
(EX-14.9), 16.

| Emplacement | Avant | Attendu par la révision 0.8 | État |
|---|---|---|---|
| `.github/workflows/version.yml` | — | binaires amd64 et arm64 par la recette dans l'image épinglée, second constructeur témoin, `SHA256SUMS`, `go version -m`, `LICENCES-TIERCES`, `NOTICE`, note de version et provenance préparées ; aucune étape de publication, de signature ni d'attestation | fait (étape 7) |
| `scripts/publication/` | — | `preparer-version.mjs`, gabarit de la note de version, procédure (essai à blanc, puis pas de publication après décision) | fait (étape 7) |
| Signature minisign de `SHA256SUMS`, publication | — | après décision du porteur sur la clé | à faire |
| `spec/README.md` | CT-6 version 0.7 | CT-6 version 0.8 | fait (étape 7) |

Révision 0.9 (2026-11-14). La revue de sécurité interne de l'étape 8 a relu
le binaire, le vérificateur de référence et la page de vérification, et les
corrections qui l'ont suivie ont demandé que le texte porte les règles
qu'ils appliquent, ou tranche ce qu'il laissait ouvert ; les décisions du
porteur du 14 novembre 2026 qui s'y rattachent sont appliquées. Aucun format,
aucun code de retour, aucun des huit contrôles n'est retiré ; les
changements de statut sont dits en place. Sections touchées : en-tête, 4.2
(EX-4.6, EX-4.16), 6.5 (EX-6.17, EX-6.18), 8.3 (EX-8.4, EX-8.5), 8.5
(EX-8.6), 9.3 (EX-9.4, EX-9.6, EX-9.7), 9.5 (EX-9.11, EX-9.13, EX-9.16), 11
(EX-11.6, EX-11.14, EX-11.19, EX-11.24), 12.4 (EX-12.4), 15.1 (EX-15.1),
15.2 (EX-15.2), 16, 18 (EX-18.7, EX-18.9, EX-18.11, EX-18.13) :

- **Bornes** (EX-15.1, EX-8.4, EX-15.2) : nombre de valeurs de toute entrée
  JSON, 1 024 événements d'`approbations.json` jugés un à un (CT-1 révision
  0.6, A-2), détails et écarts du rapport bornés sans effet sur le verdict,
  16 × 17 vérifications de signature par autorité (EX-9.13), ligne de
  `certificat-commit.json` en octets ; une borne dépassée rend un statut,
  jamais un arrêt.
- **Rapport lisible** (EX-8.5, EX-8.6, EX-18.9) : chaînes d'entrée
  neutralisées (`\uXXXX`, `\xXX`), aucun saut de ligne venu d'une entrée.
- **Contrôle 4** : profil DER de la bibliothèque de référence écrit dans
  EX-9.4 et appliqué à tout le jeton (décision de la revue : les vecteurs
  figés sont jugés par la référence ; six formes que le binaire admettait
  deviennent T-1 en échec) ; ordre et unicité des champs de fin du
  `TBSCertificate` (EX-9.7) ; CRL à extension critique non lue écartée avec
  AV-T-3 (EX-9.16) ; numéro de série non minimal d'une CRL du fichier
  d'ancres non refusé par N-1 (EX-9.6) ; longueur du sel RSASSA-PSS
  (EX-9.11).
- **Contrôle 6** : N-3 compare chaque clé employée par le verdict ; un
  dossier signé sous un `key_id` absent des enregistreurs du fichier d'ancres
  ne rend plus le contrôle 6 `reussi` (EX-12.4).
- **Contrôle 8** : lecture des littéraux (EX-11.6), hauteur 0 refusée par R-1
  (EX-11.14), R-10 sans entrée `inscription` jugée avant les prérequis
  (EX-11.19), R-11 `prerequis_en_echec` quand R-10 n'a pas réussi (EX-11.24),
  présence de R-11 d'après la lecture stricte (EX-6.18).
- **Pièces et lecture** : pièce cherchée pour un `sha256` au motif seulement
  (EX-4.6) ; nombre de toute longueur lisible (EX-4.16) ; `rewrite_window_ms`
  exacte (EX-6.17).
- **Page de vérification** : chemin de 64 composants et 4 096 octets, fichier
  de 512 Mio, parcours d'un répertoire arrêté à la première entrée en trop
  (EX-18.7) ; arrêt par l'utilisateur, version du rapport comparée, chaînes
  rendues visibles (EX-18.9, EX-18.11) ; cas d'épreuve (EX-18.13).
- **Demandées après la première rédaction de cette révision**
  (application des corrections préparées, régénération consolidée des
  vecteurs) : annexe A.11, `valide-provenance-mixte` (N-3 et contrôle 6
  non exécutés sous EX-12.4, provenance `mixte` dossier et registre) ;
  EX-11.19 (AV-R-1 seulement quand P-1 a réussi) ; EX-11.14 (l'outil du
  certificat seul garde le refus structurel de la hauteur 0) ; annexe A.8
  (le refus d'OpenSSL sur le témoin `integer-non-minimal` est une limite de
  l'outil).
- **Complément du 2026-11-15, décision du porteur** : dans la table de la
  révision 0.2, la ligne des vérificateurs Go ne dit plus indépendant le
  module de `ct-5`, en partie recopié de la référence (CT-5 A.5). Aucune
  règle ne change.
- **Complément du 2026-11-16, décision du porteur** : énoncé de
  l'approbation. Le fragment F3 (EX-6.8) nomme, pour une approbation et pour
  un refus, la demande que les approbateurs ont signée, par son
  `request_hash` et son `ticket` (EX-6.11, valeurs nouvelles), au lieu de
  dire l'événement prouvé « approuvé » : les signatures portent sur la
  demande (CT-1 §6.3), non sur l'appel prouvé. La puce du contrôle 7 de 7.2
  le dit ; une puce nouvelle de 7.2 nomme la limite (le lien entre la
  demande et l'appel relayé n'est pas prouvé par le dossier) ; la ligne
  « Opérateur » de 3.4 nomme ce qu'il peut encore faire (joindre une
  approbation authentique à un autre appel du même journal). Les exemples
  de 8.5 et 8.6 et la ligne de `valide-decision-refusee` de l'annexe A
  suivent. Aucun contrôle, statut, verdict, code de retour ni schéma ne
  change ; l'énoncé des dossiers dont le contrôle 7 réussit sur une
  approbation ou un refus change (V-5 le compare octet pour octet). La
  jonction de la demande au dossier d'un appel relayé, comparée par A-4
  (outil, référence des arguments, délégation), est à l'ordre du jour de la
  prochaine révision de CT-1 (CT-1 section 15).
- **Complément du 2026-11-17, décision du porteur (présentation des
  écrans)** : présentation de la page de vérification (section 18). La page
  écrit au-dessus du code un mot tiré du seul code de retour, puis la liste
  des huit contrôles, tirée du membre `controls` du rapport JSON, et les
  avertissements ; elle ne calcule aucun statut et n'affiche aucune liste
  quand elle ne lit pas `controls` exactement (EX-18.9). Le rapport
  lisible, le rapport JSON, l'énoncé dans l'autre langue et la ligne de
  commande équivalente peuvent être offerts dans des blocs repliés ; le
  verdict, le code et son sens, les contrôles, les avertissements, l'énoncé
  dans la langue de la page et tout refus ne le sont jamais (EX-18.9). La
  phrase de l'empreinte peut être repliée sous la phrase d'EX-18.2
  (EX-18.5) ; les fichiers facultatifs et les options sont offerts dans un
  bloc replié dont le titre résume les choix (EX-18.7) ; `page.js` est
  chargé dans l'en-tête du document (EX-18.6) ; la page a deux états
  d'affichage, sombre et clair, sans mémoire du choix (EX-18.11) ; la
  feuille de style commence par le bloc commun aux écrans (18.3). Les
  risques admis sont écrits à EX-18.5 et à EX-18.9. Aucune règle du
  vérificateur, aucun contrôle, statut, verdict, code de retour, schéma ni
  vecteur ne change ; la liste des fichiers de la page (18.3), ses en-têtes
  et l'identité d'EX-18.10 ne changent pas ; les empreintes de `index.html`,
  `page.css` et `page.js` changent avec leur contenu.
- **Complément du 2026-11-18, décision du porteur (langage des écrans)** :
  langage de la page de vérification (section 18). Sous le mot du verdict, la
  page écrit une phrase en langage courant fixée par code de retour (table
  d'EX-18.9) ; le code et son sens tels que 8.3 les fixe, entiers, ouvrent la
  rubrique « Pour les spécialistes », hors de tout bloc replié (point 6,
  risque admis écrit). Un avertissement connu de la table d'EX-18.9 est dit
  par sa phrase, qui dit aussi sa conséquence, suivie de son texte exact ; un
  avertissement hors de la table n'a que son texte exact. Une phrase de ces
  tables ne dit jamais plus que la section qui fixe le code ou lève
  l'avertissement ; cette section et le texte exact prévalent. L'énoncé reste
  affiché en entier, caractère pour caractère, découpé en membres de phrase à
  l'affichage seulement, suivi de « Ce que ce résultat ne dit pas » (7.2, 7.4)
  et « Et maintenant ? ». La phrase d'EX-18.2 reste affichée, mot pour mot,
  hors de tout bloc replié, sous le résultat après un rapport, un refus ou une
  vérification non faite (risque admis écrit). Les fichiers facultatifs ont un
  nom courant, la consigne de vérifier d'où vient la liste est à la taille du
  texte courant et dit qu'elle doit venir par un autre moyen que le dossier,
  un refus est dit en langage courant puis tel quel, là où la chose refusée a
  été choisie, et « Vérifier » reste inactif tant qu'il est affiché ; les
  étapes se réduisent à une ligne après un rapport (EX-18.7) ; un artefact
  altéré est précédé d'une phrase courante, et la mise en garde dit où se
  trouvent les empreintes publiées (EX-18.5). « Échec » et « Non exécuté » du
  complément du 2026-11-17 deviennent « Échoué » et « Non fait » ; la phrase
  d'un contrôle non fait suit la raison du rapport, le contrôle et les pièces
  ajoutées à l'étape 2, la raison exacte et les références des vérifications
  en échec en tête de « Pour les spécialistes », une pièce que le dossier
  déclare absente se distinguant d'une pièce d'une forme non contrôlée, et le
  résumé de chaque contrôle est replié (EX-18.9, point 8). Points 14 à 19 : la
  présentation ne peut que restreindre ce que le code de retour dit, et ce
  qu'elle ajoute se tire du seul rapport JSON, lu exactement. Sous le code 0,
  la teinte pleine n'est gardée que pour huit contrôles `reussi` sans
  avertissement, dont aucun ne repose sur les seules clés ou les seuls
  approbateurs que le dossier déclare lui-même (en version 0, le contrôle 7
  réussi en repose toujours) ; sinon une mention fixée suit le mot du verdict,
  à la même taille (tout n'est pas prouvé, des réserves, ou les deux), et une
  phrase dit ce que le dossier ne prouve pas (point 14) ; un contrôle `reussi`
  qu'un avertissement vise se dit « Réussi, avec réserve », et « Sans valeur
  de preuve » quand l'avertissement le dit sans valeur de preuve hors des essais (AV-O-3), le
  contrôle comptant alors parmi ce qui n'est pas prouvé ; un contrôle des
  signatures fait avec les clés ou les approbateurs que le dossier fournit
  lui-même se dit « Cohérent », l'identité de qui a signé restant non prouvée,
  n'est pas compté parmi les réussis et dit ce qui reste à établir ; un
  contrôle exigé que le rapport dit sans valeur de preuve n'est pas dit
  satisfait, le vérificateur rendant pourtant 0 (7.5 ; point 15) (point que le
  complément du 2026-11-19 remplace : ce contrôle rend désormais le code 3) ;
  un même identifiant d'avertissement se dit une fois, ses textes exacts restant tous
  affichés (point 16) ; « En résumé » recopie dans des gabarits fixes le
  numéro d'ordre de l'action, le nom de l'outil appelé, la période, les
  signatures de l'approbation et l'instant « au plus tard » de l'autorité,
  chaque ligne seulement si son champ se lit et si son contrôle est `reussi`,
  sous les codes 0 et 3, et dit que les heures du registre ne sont comparées à
  rien, un écart n'étant ni signalé ni expliqué (point 17) ; le détail d'une
  vérification en échec est sur la ligne de son contrôle (point 18) ; sous le
  code 2, la pièce en cause est dite d'après le type de l'erreur (point 19).
  Un refus s'intitule « Fichier refusé » (ou d'après ce qui a été choisi), la
  mention « aucun rapport » restant affichée, et la ligne d'un rapport dit
  « Dossier examiné » (EX-18.7). La page ne calcule toujours aucun statut : le
  mot et la phrase viennent du seul code de retour, les états et les
  avertissements du rapport JSON. Aucune règle du vérificateur, aucun
  contrôle, statut, verdict, code de retour, schéma ni vecteur ne change ; la
  liste des fichiers de la page (18.3), ses en-têtes, sa politique de sécurité
  de contenu et l'identité d'EX-18.10 ne changent pas ; les empreintes de
  `index.html`, `page.css` et `page.js` changent avec leur contenu.
- **Complément du 2026-11-19, décision du porteur (pièces d'essai et
  empreintes publiées)** : jusque-là, seul `regtest` était signalé
  (AV-O-3), et `--exiger 5` était satisfait sur `regtest` (ancien 7.5).
  Section 6.10, nouvelle : une pièce d'essai est désignée par une valeur
  exacte des données que le texte fixe, jamais par un nom (EX-6.23 :
  certificat de l'autorité retenue, identifiant de chaîne du réseau de
  développement, clés de `rec-test-01` à `rec-test-03`, leurs clés de chaîne,
  comptes Hardhat par défaut) ; elle lève AV-T-5, AV-R-4, AV-N-1 ou AV-N-2
  (EX-6.24), sur le modèle d'AV-O-3 ; un contrôle exigé dont ce qu'il établit
  repose sur une pièce d'essai n'est pas satisfait et rend le code 3
  (EX-6.25, EX-6.7, 7.5, 8.3, ligne `Résultat` d'EX-8.6). Sans signe sûr, et
  donc non signalés : le fichier d'ancres lui-même, et les pièces d'essai
  créées hors des vecteurs publiés ; un membre `purpose` est proposé pour une
  version suivante du format d'ancres. L'énoncé, les schémas et les codes ne
  changent pas ; les `attendu.json` de `ct-6/` reçoivent les avertissements
  nouveaux, comme le rapport lisible
  `acceptation-attestation/rapport.txt` de `ct-7/` ; aucun code de retour
  attendu ne change. La page de vérification
  ne garde plus le cas « Valide, mais ce que vous avez exigé n'est pas
  prouvé » (EX-18.9, points 6, 14, 15), dit les pièces d'essai « Sans valeur
  de preuve » et donne l'adresse des empreintes publiées, la page des
  versions du dépôt (EX-14.9, EX-18.5), par un lien qu'elle n'ouvre pas
  elle-même.
- **Complément du 2026-11-23, décision du porteur (dossiers d'essai)** :
  jusque-là, sans `--exiger`, un dossier qui porte des pièces d'essai
  gardait le verdict `valide`, code 0, et la page affichait « Valide, avec
  des réserves ». Un rapport qui porte au moins un avertissement d'EX-6.24
  n'a plus jamais le verdict `valide` : si rien n'a échoué, il est
  `incomplet`, code 3, avec ou sans `--exiger`, et une seule pièce suffit,
  quel que soit le seuil (EX-6.26, EX-6.7, 7.1, 7.5, 8.3, EX-8.4). Le rapport
  JSON reçoit le membre facultatif `incomplete_reasons` (EX-8.7, EX-8.12 ;
  schéma `rapport-verification-v0`, ajout compatible), la ligne `Résultat`
  nomme les pièces d'essai (EX-8.6, point 11), et la page de vérification
  écrit « Incomplet : ce dossier repose sur des pièces d'essai » avec la
  raison et la liste des pièces (EX-18.9, point 20) ; les cas « Valide, mais
  … avec des réserves » dus à des pièces d'essai disparaissent. La table
  d'EX-6.23, les avertissements, les statuts et les schémas des dossiers ne
  changent pas ; tous les dossiers publiés des vecteurs passent du code 0 au
  code 3, et le code 0 est éprouvé sur un dossier construit au moment de
  l'essai avec des clés tirées au hasard (EX-A.11). Décision du porteur
  prise ensuite le même jour : l'énoncé fait suivre chaque pièce d'essai
  qu'il nomme de « (pièce d'essai, sans valeur de preuve hors des essais) »
  (EX-6.8, EX-6.16, EX-6.19, 7.1 ; `regtest` avec les mêmes mots, EX-10.15),
  et les détails français d'EX-6.24 prennent ces mots ; l'énoncé de tout
  dossier d'essai change par cette seule mention, les `attendu.json` de
  `ct-6/`, le rapport de `ct-7` et les exemples de ce texte suivent.

| Emplacement | Avant | Attendu par la révision 0.9 | État |
|---|---|---|---|
| `verificateur/` (binaire Go) | bornes de taille et de profondeur seules ; chaînes recopiées ; profil DER partiel ; N-3 `reussi` sur une clé ; `rewrite_window_ms` saturée | EX-15.1, EX-8.5, EX-9.4, EX-9.7, EX-9.11, EX-9.13, EX-9.16, EX-12.4, EX-11.14, EX-11.19, EX-6.17 | fait (correction de la revue de sécurité de l'étape 8 ; profil DER, EX-9.16, EX-12.4, EX-11.14, EX-11.19 appliqués avec leurs vecteurs) |
| `scripts/lib/verificateur.mjs`, `horodatage.mjs`, `registre.mjs`, `certificat-commit.mjs`, `journal.mjs` (référence) | bornes partielles ; R-11 règle 3 appliquée sous R-10 non réussie ; hauteur 0 refusée en R-5 | mêmes règles que le binaire ; EX-11.24, EX-11.14, EX-12.4, EX-9.16 | fait (EX-11.24, EX-11.14, EX-12.4, EX-9.16 appliqués à l'étape 8 avec leurs vecteurs ; AV-K-1 sur une R-11 non exécutée sous `prerequis_en_echec` corrigé, EX-11.25) |
| `paquets/noyau` (bibliothèque de CT-1) | A-2 sans borne | 1 024 événements (EX-15.1 ; CT-1 A-2) | fait |
| `paquets/ancrage` (composant) | profil DER partiel ; `TBSCertificate` sans contrôle d'ordre ; vérifications de chemin non bornées | EX-9.4, EX-9.7, EX-9.13, EX-9.16 | fait (profil DER, borne, CRL à extension critique non lue : corrections de l'étape 8) |
| `paquets/verification-web` (page) | ni borne de chemin ni de taille de fichier ; aucun arrêt | EX-18.7, EX-18.9, EX-18.11, EX-18.13 | fait |
| `spec/vecteurs/ct-6/dossiers`, `ancres/`, `rfc3161/` | — | un vecteur par règle tranchée : formes DER refusées et témoin admis, CRL à extension critique inconnue, clé non ancrée (N-3), hauteur 0, R-10 sans inscription sous P-1 en échec, journal altéré (R-7, R-11), nombre long, chaînes à neutraliser ; référence et binaire confrontés sur chacun | régénérés à l'étape 8 (93 → 121 dossiers, jetons, ancres et CRL ; deux générations identiques) ; publication par l'assemblage |
| `spec/README.md` | CT-6 version 0.8 | CT-6 version 0.9 | fait |

Alignement du complément du 2026-11-16 avec le dépôt :

| Emplacement | Avant | Attendu par le complément | État |
|---|---|---|---|
| `scripts/lib/verificateur.mjs` (référence) | F3 « a été approuvé par », « porte un refus signé par » | F3 d'EX-6.8, valeurs d'EX-6.11 | fait |
| `verificateur/` (binaire Go) | même F3 que la référence | F3 d'EX-6.8, valeurs d'EX-6.11 ; rejeu des dossiers de `ct-1` et de `ct-6` sans discordance | fait |
| `paquets/verification-web` (page) | affiche l'énoncé que rend le binaire | aucun changement : la page ne construit pas l'énoncé | sans objet |
| `spec/vecteurs/ct-6/dossiers` | 47 `attendu.json` à F3 `approuve` ou `refuse` | énoncé régénéré par la référence ; aucun autre champ ne change, sauf la description de `valide-decision-refusee` | fait (deux générations identiques) |

Alignement du complément du 2026-11-17 avec le dépôt :

| Emplacement | Avant | Attendu par le complément | État |
|---|---|---|---|
| `paquets/verification-web` (page) | résultat en un seul flot : fichiers choisis, ligne de commande, code, rapport lisible, énoncés, sortie d'erreur ; un seul état d'affichage | verdict, contrôles et avertissements d'emblée, blocs repliés, deux états d'affichage (18.3, EX-18.5, EX-18.6, EX-18.7, EX-18.9, EX-18.11) | fait (`test/verification-page-presentation.test.js` ; les essais existants de la page restent verts) |
| `verificateur/` (binaire Go), `scripts/lib/verificateur.mjs` (référence) | — | aucun changement : la page n'ajoute rien au rapport et n'en retire rien | sans objet |
| `spec/vecteurs/ct-6/` | — | aucun vecteur ne change | sans objet |

Alignement du complément du 2026-11-18 avec le dépôt :

| Emplacement | Avant | Attendu par le complément | État |
|---|---|---|---|
| `paquets/verification-web` (page) | verdict, code et son sens, contrôles et avertissements dans les mots du vérificateur ; mise en garde d'EX-18.2 seule, toujours en tête | phrase courante par code de retour et par avertissement au-dessus du texte exact, énoncé entier en membres de phrase, « Ce que ce résultat ne dit pas », « Et maintenant ? », noms courants des pièces complémentaires, étapes réduites après un rapport, mise en garde sous le résultat ; mention qui restreint le verdict, à la taille du mot, « Réussi, avec réserve » ou « Sans valeur de preuve », clés et approbateurs du dossier dits « Cohérent », identité non prouvée, contrôle exigé sans valeur de preuve non dit satisfait, réserves regroupées et dites avec leur conséquence, « En résumé » tiré du rapport ; code et son sens en tête de « Pour les spécialistes » ; phrase d'un contrôle non fait d'après les pièces ajoutées à l'étape 2 ; après un refus, « Vérifier » inactif (EX-18.2, EX-18.5, EX-18.7, EX-18.9, points 6 à 19) | fait (`test/verification-page-presentation.test.js` : les tables de la page sont, mot pour mot et dans les deux langues, celles d'EX-18.9 ; les essais existants de la page restent verts) |
| `verificateur/` (binaire Go), `scripts/lib/verificateur.mjs` (référence) | — | aucun changement : la page n'ajoute rien au rapport, n'en retire rien et ne calcule aucun statut | sans objet |
| `spec/vecteurs/ct-6/` | — | aucun vecteur ne change | sans objet |

Alignement du complément du 2026-11-23 avec le dépôt :

| Emplacement | Avant | Attendu par le complément | État |
|---|---|---|---|
| `scripts/lib/verificateur.mjs`, `scripts/verify/dossier.mjs` (référence) | `valide`, code 0, sur un dossier de pièces d'essai sans `--exiger` | EX-6.26, EX-6.7, EX-8.6 (point 11), EX-8.12 | fait |
| `verificateur/` (binaire Go) | idem | idem ; référence et binaire confrontés sur les dossiers de `ct-6`, avec et sans `--exiger` | fait |
| `spec/schemas/rapport-verification-v0.schema.json` (et sa copie embarquée par le binaire) | sans `incomplete_reasons` | membre facultatif, concordant avec `verdict` (EX-8.12) | fait |
| `scripts/lib/verificateur.mjs`, `scripts/lib/ots.mjs` (référence) ; `verificateur/rapport/enonce.go`, `commun/essai.go`, `ots/verifier.go` (binaire) | énoncé sans mention des pièces d'essai ; détails « sans valeur probante hors des tests » | mention après chaque pièce d'essai nommée, `regtest` avec les mêmes mots, détails « sans valeur de preuve hors des essais » (EX-6.8, EX-6.24) ; les deux implémentations confrontées sur les dossiers de `ct-6` | fait |
| `spec/vecteurs/ct-6/` | 48 `attendu.json` à `exit_code` 0 | `exit_code` 3 par le générateur ; `valid` inchangé ; aucun dossier, aucune ancre ne change | fait (deux générations identiques) |
| `spec/vecteurs/ct-1/INDEX.md`, `ct-7/acceptation-attestation/rapport.txt`, `ct-8/paquets/` | code 0 dit ou attendu sur des dossiers d'essai | code 3, par leurs générateurs | fait |
| `paquets/verification-web` (page) | « Valide, avec des réserves » sur un dossier d'essai | « Incomplet : ce dossier repose sur des pièces d'essai », raison, liste des pièces, lignes « Et maintenant ? » (EX-18.9, point 20) ; « Valide » sous le seul code 0 | fait |
| essais et intégration continue | code 0 attendu sur des dossiers d'essai | code 3 ; code 0 éprouvé sur un dossier à clés tirées au hasard, construit au moment de l'essai (EX-A.11) | fait |

Alignement du complément du 2026-11-19 avec le dépôt :

| Emplacement | Avant | Attendu par le complément | État |
|---|---|---|---|
| `scripts/lib/verificateur.mjs` (référence ; `horodatage.mjs` et `registre.mjs` inchangés, la liste des bibliothèques jointes au paquet du réviseur aussi) | AV-O-3 seul ; `--exiger` satisfait par un contrôle réussi | EX-6.23 à EX-6.25, EX-6.7, EX-8.6 | fait |
| `verificateur/` (binaire Go) | idem ; familles d'avertissements K avant T à vérification égale | idem ; ordre d'EX-6.15 | fait ; référence et binaire confrontés sur les dossiers de `ct-6`, avec et sans `--exiger` |
| `spec/vecteurs/ct-6/` | `attendu.json` sans les avertissements de pièce d'essai | avertissements posés par construction par le générateur ; aucun dossier, aucune ancre, aucun code attendu ne change | fait (deux générations identiques) |
| `spec/vecteurs/ct-7/acceptation-attestation/rapport.txt` | rapport lisible d'un dossier de CT-1 sans avertissement | une ligne `AV-N-1` (clé d'essai `rec-test-02`), par `generer-ct7.mjs` | fait (deux générations identiques ; aucun autre fichier de `ct-7` ne change) |
| `paquets/verification-web` (page) | « Valide, mais ce que vous avez exigé n'est pas prouvé » sous le code 0 ; seul AV-O-3 dit sans valeur de preuve ; adresse des empreintes non donnée | cas retiré, le code 3 le dit ; AV-T-5, AV-R-4, AV-N-1, AV-N-2 dits sans valeur de preuve ; adresse de la page des versions (EX-18.5, EX-18.9) | fait |

## 17. Ce que cette version ne couvre pas

- **Le statut qualifié établi par le vérificateur** : la lecture des listes de
  confiance (ETSI TS 119 615 §4.6 pour l'UE, règles du schéma suisse pour
  ZertES) et la vérification de leurs signatures XAdES restent au réviseur,
  qui en écrit le résultat dans l'ancre (T-11).
- **OCSP**, les CRL delta ou partielles, les CRL indirectes : remplacés par une
  déclaration du réviseur (T-10).
- **DSA, EdDSA, SLH-DSA, XMSS, LMS**, que ETSI TS 119 312 exige des
  vérificateurs de jetons (R1 F3.06) : `non_execute` en version 0.
- **La validation à long terme** des jetons après la fin de validité du
  certificat de l'unité (réhorodatage, EN 319 421 annexe D, R1 F3.18) ;
  l'extension `privateKeyUsagePeriod` n'est pas lue.
- **Les opérations OpenTimestamps `02`, `03`, `67`, `f2`, `f3`**, les
  attestations Litecoin et Ethereum, les réseaux `testnet` et `signet` ; la
  détection d'une réorganisation sous le point de contrôle.
- **L'heure exacte de Bitcoin** : seule l'antériorité au bloc est prouvée
  (10.6).
- **La preuve Merkle-Patricia d'un seul reçu** à la place de tous les reçus du
  bloc, et **le certificat réduit aux precommits** (R3 NV1).
- **Les faits d'état du registre** : `getPeriod`, `lookup`,
  `recorderByPubKey`, appartenance au `CuratorSet`, non-révocation d'une clé
  d'enregistreur, dernière période d'un journal (R3 F41) ; l'absence d'un
  événement.
- **Le code des contrats** aux adresses de l'ancre (R3 NV7) et **la provenance
  du jeu de validateurs** (R3 NV5).
- **L'identifiant EVM de la chaîne** et le lien entre `transaction_hash` et le
  reçu.
- **La légitimité des approbateurs** d'un événement (contrôle 7) à l'instant de
  la décision : le registre la constate pour la clôture (R3 F36) mais pas pour
  chaque décision.
- **Le binaire** lui-même (phase 2) et le lieu de publication de la clé
  publique minisign.
- (révision 0.2) **Une exigence sur le point de contrôle du journal par
  `--exiger`** : l'option ne nomme que les huit contrôles ; la borne au point
  se lit dans l'énoncé (FK) et dans `facts.checkpoint`.
- (révision 0.2) **L'identifiant EVM de la chaîne** dans la référence
  `anchors.registry` (`chain_id`), déclaratif ; **la série des points**
  (chaînage, monotonie, cadence, premier point couvrant), hors du dossier
  (CT-1 §10.9, CT-5 §10) ; **plusieurs points** dans un dossier (la partie en
  porte un).
- (révision 0.2) **L'émetteur de l'ancre d'un point** quand aucune inscription
  de la clé du point n'est jointe (AV-K-3), et la comparaison de la clé du
  point à la clé en vigueur à `checkpoint_ts` (CT-1 §10.5, règle 5), que le
  dossier ne permet pas sans la série.

- (révision 0.3) **Le périmètre de capture** : une attestation retenue est
  une déclaration signée ; aucune vérification ne prouve que le périmètre
  est exact ni complet (7.10). **Une exigence d'attestation par
  `--exiger`** : l'option ne nomme que les huit contrôles. **L'appartenance
  des signataires au `CuratorSet`** à la date des signatures : le jeu est
  déclaré par le dossier, sans ancre d'approbateurs. **L'inclusion et la
  date de l'événement d'inscription** : elles se prouvent par son propre
  dossier.
- (révision 0.6) Pour la **page de vérification** (section 18) : les
  options `--pieces` et `--second-manifeste` ; la règle d'EX-4.17 sur un
  lien symbolique d'un répertoire choisi dans le navigateur, que la page ne
  voit pas (EX-18.8) ; un dossier dont une archive dépasse 256 Mio
  décompressés ; un fichier d'ancres ou un dossier fourni par la page
  elle-même, qu'elle ne fournit jamais (EX-18.2) ; la page servie depuis le
  poste du réviseur sans les en-têtes d'EX-18.12. L'export du dossier reste
  une fonction de l'enregistreur (CT-2 §15.7).

## 18. Page de vérification (révision 0.6)

La page de vérification permet à quelqu'un qui n'a pas installé le binaire de
vérifier un dossier dans son navigateur. Elle n'est pas une implémentation de
plus : elle exécute le binaire de la section 14, compilé en WebAssembly, sur
des fichiers que l'utilisateur choisit et qui ne quittent pas son poste, et
elle affiche le rapport que ce binaire écrit. Elle ne change ni les contrôles,
ni les verdicts, ni le rapport. Les sous-sections disent ce que l'utilisateur
croit en plus (18.1), comment l'artefact se construit et se contrôle (18.2),
de quels fichiers la page est faite (18.3), ce qu'elle lit (18.4), comment elle
exécute et ce qu'elle affiche (18.5), comment elle est servie (18.6) et comment
on l'éprouve (18.7). « Le projet » désigne qui construit et publie la page,
« l'hébergeur » qui la sert ; ce peut être le réviseur lui-même.

### 18.1 Objet et confiance

**EX-18.1** La page de vérification est une page statique et publique : elle
n'exige aucun compte, sert à tout visiteur les mêmes fichiers et n'a aucune
partie dynamique côté serveur. Elle exécute, dans un travailleur dédié du
navigateur (Web Worker), le programme `cmd/noortrace-verifier` du module
`verificateur/` de la section 14, compilé pour `GOOS=js GOARCH=wasm`
(18.2), sur le dossier, le fichier d'ancres et le fichier d'en-têtes Bitcoin
que l'utilisateur choisit (18.4). Elle ne vérifie rien que le binaire ne
vérifie et n'écrit aucun rapport que le binaire n'écrive (EX-18.10). Elle ne
remplace pas le binaire publié (EX-14.9), qui reste la voie d'un réviseur qui
ne croit pas l'hébergeur. Tenu par le projet.

**EX-18.2** **Ce que l'utilisateur croit en plus.** Au-delà de ce que le
vérificateur croit (3.1), l'utilisateur de la page croit l'origine qui sert
ses fichiers et son navigateur (moteur WebAssembly, application de la
politique de sécurité des contenus et de l'intégrité des sous-ressources). Un
hébergeur qui servirait d'autres fichiers pourrait exécuter un autre
programme et afficher n'importe quel rapport, empreinte comprise.
L'intégrité des sous-ressources (EX-18.6) protège contre un `page.css`, un
`page.js` ou un `verificateur-wasm.js` changé sous un `index.html` intact,
et le contrôle de l'empreinte par le travailleur (EX-18.5), contre un
artefact changé sous un `travailleur.js` intact ; rien, dans la page, ne
protège contre un `travailleur.js` changé, qu'aucun attribut d'intégrité ne
couvre et qui porte lui-même l'empreinte attendue et son contrôle : seul
`SHA256SUMS` le couvre (EX-18.4, EX-18.6) ; rien ne protège non plus contre
l'hébergeur lui-même. Contre l'un et l'autre valent les empreintes publiées et
signées de chaque fichier de la page, que l'utilisateur compare à ce qu'il a
reçu, la reconstruction (EX-18.4), ou le binaire. La page ne fournit aucun
fichier d'ancres, n'en propose aucun par défaut et n'en garde aucun d'une
vérification à l'autre : les ancres sont celles que le réviseur prépare
(EX-12.1, 12.5). La page affiche en permanence, dans sa langue, la phrase
fixe : « Cette page exécute dans votre navigateur le vérificateur
noortrace-verifier <version>, compilé en WebAssembly ; aucun fichier ne
quitte votre poste. Elle vaut ce que vaut l'origine qui la sert : pour ne pas
en dépendre, comparez les empreintes publiées ou employez le binaire. » (« This
page runs the noortrace-verifier <version> verifier, compiled to WebAssembly,
in your browser; no file leaves your computer. It is only as trustworthy as
the origin serving it: to avoid depending on it, compare the published
digests or use the binary. »).
Complément du 2026-11-18, décision du porteur (langage des écrans) : la phrase
fixe reste affichée en permanence, mot pour mot, hors de tout bloc replié ;
elle est précédée de la même mise en garde en langage courant, qui n'affirme
rien de plus, et introduite par « Mention exacte : » (« Exact notice: »). La
phrase qui la précède est : « Le contrôle est fait par un programme, le
vérificateur, que cette page fait fonctionner dans votre navigateur : vous
faites donc confiance au site qui vous fournit la page. Un spécialiste peut
s'en passer : il compare la page aux empreintes que le projet NOORTRACE publie
avec chaque version, dans un fichier, sur la page des versions de son dépôt
(l'adresse est dans « Pour les spécialistes : empreinte du vérificateur »,
ci-dessous), ou refait la vérification avec le programme autonome. » (« The
check is made by a program, the verifier, which this page runs in your
browser: you are therefore trusting the site that gives you the page. A
specialist can do without it, by comparing the page with the fingerprints
that the NOORTRACE project publishes with each version, in a file, on the
releases page of its repository (the address is in “For specialists:
fingerprint of the verifier”, below), or by running the same verification
with the standalone program. »). Complément du 2026-11-23, décision du
porteur : « dans un fichier », « in a file », et non plus « dans un fichier
signé », « in a signed file » (voir la fin de cette section). Sous le titre de la page, la
garantie est dite seule : « La vérification se fait sur votre ordinateur.
Aucun fichier ne quitte votre poste. » (« The verification runs on your
computer. No file leaves your computer. »). Un bloc replié « Comment ça
marche » (« How it works ») de cinq lignes dit ce qu'est un dossier de preuve,
ce que la page contrôle, ce que veut dire le résultat et quoi faire ensuite ;
il ne porte aucune affirmation sur un dossier. Place : à l'ouverture de la
page, la mise en garde, la phrase fixe et le bloc de l'empreinte (EX-18.5)
sont affichés avant le choix du dossier ; dès qu'un rapport, un refus ou une
« vérification non faite » a été affiché, ils sont placés sous le résultat,
juste avant les blocs des spécialistes (EX-18.9, point 12), entiers, hors de
tout bloc replié, pour que le résultat se lise d'abord ; la garantie reste
sous le titre. Ils reviennent en tête quand le vérificateur est altéré ou n'a
pas pu se charger (EX-18.5). Cette exigence ne fixait pas la place de la
phrase, seulement son affichage permanent. Risque admis : après un résultat,
qui ne descend pas jusque-là ne relit pas la mise en garde ; il l'a eue sous
les yeux avant de choisir son dossier, et la garantie reste en tête. Tenu par
le projet.

### 18.2 Artefact WebAssembly

**EX-18.3** **Recette.** L'artefact `noortrace-verifier.wasm` se construit
depuis le même commit, le même répertoire `vendor/` et la même version de Go
que les binaires de la version (go1.27.5 exactement, EX-14.3), par la recette
d'EX-14.6 avec `GOOS=js GOARCH=wasm` :

```bash
GOTOOLCHAIN=local GOENV=off GOFLAGS=-mod=vendor GOPROXY=off GOSUMDB=off CGO_ENABLED=0 \
GOEXPERIMENT= GOFIPS140= GOWASM= \
GOOS=js GOARCH=wasm \
go build -trimpath -buildvcs=false -ldflags='-buildid= -X main.version=<version>' \
  -o noortrace-verifier.wasm ./cmd/noortrace-verifier
```

`<version>` est celle des binaires de la même version ; `GOAMD64`, sans effet
pour `GOARCH=wasm`, est omis. Le paquet principal est celui des binaires : le
module n'a aucun fichier source propre à `js` ou à `wasm` (aucune contrainte
de construction ne nomme `js` ni `wasm` ; le seul fichier qui change avec la
cible est celui de contrainte `!unix`, EX-18.8), et aucun de ses paquets n'importe
`syscall/js`, qu'emploient seuls, sous `js/wasm`, des paquets de la
bibliothèque standard. Révision 0.7 : constaté avec go1.27.3 le 2026-11-11,
parmi les dépendances de `cmd/noortrace-verifier`, ce sont `syscall` et
`time` (`time/zoneinfo_js.go`, qui lit le décalage horaire du navigateur),
et non `os` comme la révision 0.6 l'écrivait ; le vérificateur ne lit pas
l'horloge (EX-3.2), et son rapport ne dépend pas du fuseau du navigateur
(épreuve d'EX-18.10). `GOWASM`, comme `GOEXPERIMENT` et `GOFIPS140`
(EX-14.6), change l'artefact et n'est pas neutralisé par `GOENV=off` : la
recette le vide (révision 0.7). EX-14.1 et EX-14.5 valent pour
l'artefact : `GOOS=js GOARCH=wasm go list -deps ./cmd/noortrace-verifier` ne
nomme ni `net/http`, ni `crypto/tls`, ni `os/exec` ; les preuves par
`go tool nm`, `unshare -n` et `strace` d'EX-14.5 sont propres à un binaire
natif, et l'absence de réseau dans la page tient à la politique d'EX-18.12.
Le fichier de soutien `wasm_exec.js` est celui de go1.27.5,
`$(go env GOROOT)/lib/wasm/wasm_exec.js` (les fichiers de soutien de
WebAssembly sont sous `lib/wasm` depuis Go 1.24, annexe B.8), recopié sans
changement. Tenu par le projet.

**EX-18.4** **Reproductibilité et publication.** Deux constructions
indépendantes de l'artefact DOIVENT donner les mêmes octets, comme les
binaires (EX-14.8) ; l'intégration continue le construit deux fois et compare
les SHA-256. Chaque version publie `noortrace-verifier.wasm` et chaque fichier
de la page (18.3) dans le `SHA256SUMS` d'EX-14.9 (dont la signature attend
la décision du porteur sur la clé, section 14 ; la page n'en parle pas tant
qu'elle n'existe pas, complément du 2026-11-23) ; le réviseur
reconstruit et compare par `sha256sum --strict -c SHA256SUMS`. Essai de
faisabilité du 2026-11-11, fait avec go1.24.7, la seule chaîne alors
installée, `go.mod` ramené à `go 1.24` pour l'essai seulement : deux
constructions depuis deux copies des sources à deux chemins différents, avec
deux caches vides, ont donné les mêmes 10 408 737 octets ; sur les 190
dossiers de `spec/vecteurs/ct-1` et `spec/vecteurs/ct-6`, avec et sans
`ancres-test.json` et `chaine.json`, en rapport lisible et en JSON (760
exécutions), l'artefact exécuté par Node 22 (`wasm_exec_node.js`, système de
fichiers de Node et non celui de la page) et le binaire natif de la même
construction ont rendu les mêmes codes, la même sortie standard et la même
sortie d'erreur, octet pour octet. Ni go1.27.3 ni un navigateur n'ont été
essayés : non vérifié. Révision 0.7 : mesure de la construction de l'étape 6
(2026-11-11), avec go1.27.3 (archive `go1.27.3.linux-amd64.tar.gz` de
SHA-256 `65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40`,
égal à celui que publie `go.dev/dl`) : deux constructions depuis deux copies
à deux chemins, avec deux caches vides, donnent le même artefact de
11 762 554 octets ; l'épreuve d'identité d'EX-18.10 sous Node 22 (190
dossiers, avec et sans ancres et `chaine.json`, en français et en anglais,
avec et sans `--exiger 4,5,8`, et `--detail`, en lisible et en JSON :
6 460 exécutions) ne donne aucun écart avec le binaire natif de la même
construction ; la page fonctionne dans Chromium 141 sous les en-têtes
d'EX-18.12. Gecko et WebKit n'ont pas été essayés. Tenu par le projet.

**EX-18.5** **Contrôle de l'empreinte par la page.** Le travailleur calcule le
SHA-256 des octets de l'artefact qu'il reçoit (`crypto.subtle.digest`) avant
de le compiler et le compare à la constante `EMPREINTE_WASM` que la
construction écrit dans `travailleur.js` ; s'ils diffèrent, il ne compile
rien, et la page affiche « artefact du vérificateur altéré : empreinte
<calculée> au lieu de <attendue> ; aucune vérification » (« verifier
artefact altered: digest <computed> instead of <expected>; no
verification ») et aucun rapport. Sinon, la page affiche la version et
l'empreinte, en hexadécimal `0x` (CT-1 §3), à côté de la phrase d'EX-18.2,
pour que l'utilisateur la compare à la ligne `noortrace-verifier.wasm` du
`SHA256SUMS` de la version. Complément du 2026-11-17, décision du porteur
(présentation des écrans) : la phrase qui porte la version et l'empreinte PEUT
figurer dans un bloc replié (élément `details`) placé juste sous la phrase
d'EX-18.2, dont le titre nomme l'empreinte et que l'utilisateur ouvre d'un
geste ; la phrase d'EX-18.2, qui porte la version, reste affichée en
permanence hors de tout bloc replié, comme l'état du vérificateur (en
chargement, prêt, indisponible). Le message d'un artefact altéré et celui
d'un vérificateur qui n'a pas pu se charger ne sont jamais repliés. Risque
admis : un utilisateur qui n'ouvre pas le bloc ne voit pas l'empreinte ; elle
est calculée par la page elle-même, ne protège pas contre l'origine (EX-18.2)
et ne sert qu'à qui la compare à `SHA256SUMS`, ce que la phrase d'EX-18.2
demande.
Complément du 2026-11-18, décision du porteur (langage des écrans) : le
message d'un artefact altéré et celui d'un vérificateur qui n'a pas pu se
charger restent affichés tels quels, jamais repliés, sous une phrase en
langage courant qui dit ce qui s'est passé et quoi faire, et sous
l'introduction « Message exact : » (« Exact message: »). Cinquième lecture,
même date : le bloc replié de l'empreinte dit d'abord qui publie les
empreintes et dans quel fichier (EX-18.4, EX-14.9) : « Le projet NOORTRACE
publie avec chaque version, sur la page des versions de son dépôt (adresse
ci-dessous), un fichier, SHA256SUMS, qui donne l'empreinte de chaque fichier
de cette page et du vérificateur. Comparez l'empreinte ci-dessous à la ligne
noortrace-verifier.wasm de ce fichier. » (« With each version, the NOORTRACE
project publishes, on the releases page of its repository (address below), a
file, SHA256SUMS, which gives the fingerprint of each file of this page and
of the verifier. Compare the fingerprint below with the noortrace-verifier.wasm
line of this file. ») (« un fichier », « a file », depuis le complément du
2026-11-23, décision du porteur : empreintes publiées) ; la mise en garde d'EX-18.2 y
renvoie. Complément du 2026-11-19, décision du porteur (empreintes publiées) :
l'adresse de cette publication est la page des versions du dépôt du projet,
https://github.com/noorfinances-eng/NOORTRACE/releases, où chaque version
portera le `SHA256SUMS` d'EX-14.9. La mise en garde courante dit où (la
page des versions du dépôt) et renvoie au bloc de l'empreinte, qui donne
l'adresse, en clair et sous « Page des versions du projet NOORTRACE, où se
trouve le fichier SHA256SUMS : » (« Releases page of the NOORTRACE project,
where the SHA256SUMS file is found: »), comme un lien que la personne ouvre
elle-même : la page n'ouvre aucune connexion vers cette adresse et ne charge
rien d'elle (EX-18.6). Tenu par la page.
Complément du 2026-11-23, décision du porteur (empreintes publiées) : la
page ne dit plus que le fichier `SHA256SUMS` est « signé ». Fait vérifié le
2026-11-23 : la page des versions ne porte aucune version, et aucune clé de
signature n'a été créée (section 14 : tant que la décision sur la clé n'est
pas prise, aucune version n'y porte de `SHA256SUMS` signé). Ce qui change :
la mise en garde courante d'EX-18.2 dit « dans un fichier » (« in a file »)
et le bloc de l'empreinte « un fichier, SHA256SUMS » (« a file, SHA256SUMS »),
phrases fixées ci-dessus dans leur nouvelle forme ; aucun libellé de la page
ne dit « signé », « signature » ni « signed » des empreintes publiées ou de
`SHA256SUMS` (les signatures du dossier, de l'enregistreur et des
approbateurs, ne sont pas concernées). Ce qui ne change pas : EX-14.9 et la
signature minisign de `SHA256SUMS`, qui restent le travail à faire après la
décision du porteur sur la clé (table des travaux de la section 14) ; le
jour où une version est signée, la mention revient par un complément.
Raison : la page ne promet que ce qui existe.

### 18.3 Fichiers de la page

| Fichier | Contenu |
|---|---|
| `index.html` | la page ; aucun script ni style en ligne, aucun attribut de gestionnaire d'événement, aucune ressource d'une autre origine |
| `page.css` | les styles ; polices du système |
| `page.js` | fil principal : choix des fichiers, lecture des archives (EX-18.7), transmission au travailleur, affichage (EX-18.9) |
| `verificateur-wasm.js` | l'artefact en base64 : exactement `globalThis.NOORTRACE_VERIFICATEUR_WASM = "`, puis les octets de `noortrace-verifier.wasm` en base64 (RFC 4648 §4, avec remplissage, sans saut de ligne), puis `";` et `\n` ; l'artefact est porté par un script parce que `connect-src 'none'` interdit `fetch` (EX-18.12) |
| `travailleur.js` | le prélude du travailleur (système de fichiers et processus d'EX-18.8), puis `wasm_exec.js` de go1.27.5 sans changement (qui ne définit `globalThis.fs` et `globalThis.process` que s'ils sont absents), puis le pilote (constante `EMPREINTE_WASM`, exécutions d'EX-18.9) |
| `noortrace-verifier.wasm` | l'artefact, publié pour comparaison et téléchargement ; la page ne le charge pas |

Complément du 2026-11-17, décision du porteur (présentation des écrans) : la
liste des fichiers ne change pas. `page.css` commence par le bloc de style
commun aux écrans NOORTRACE, entre les repères `/* noor-theme:debut */` et
`/* noor-theme:fin */`, identique à l'octet dans les feuilles de style de la
console d'approbation (CT-3 §13) et de l'outil d'inscription (CT-4 §7) ; les
règles propres à la page le suivent. La feuille ne porte aucune adresse
(`url`), aucune importation et aucune police : elle nomme une police de
préférence, que le système sert s'il l'a, puis les polices du système. Les
icônes sont des tracés SVG écrits dans `index.html` ou construits élément par
élément par `page.js`, sans image ni HTML inséré.

**EX-18.6** Les fichiers de la page sont produits depuis le commit et
l'artefact par un script du dépôt, de façon déterministe (aucune date, aucun
aléa, aucun chemin de la machine de construction). `index.html` charge
`page.css` par un élément `link` et `page.js` et `verificateur-wasm.js` par
des éléments `script`, chacun avec l'attribut `integrity` (SHA-384,
intégrité des sous-ressources) et, révision 0.7, l'attribut
`crossorigin="anonymous"` : sous `Integrity-Policy` (EX-18.12), un script
classique de même origine qui porte `integrity` sans `crossorigin` est
demandé en mode `no-cors` et bloqué (constaté dans Chromium 141 le
2026-11-11) ; `page.js` crée le travailleur depuis
`travailleur.js`, même origine, qu'aucun attribut d'intégrité ne peut
couvrir : son contenu est couvert par `SHA256SUMS` (EX-18.4), et c'est lui qui
contrôle l'artefact (EX-18.5). Complément du 2026-11-17, décision du porteur
(présentation des écrans) : l'élément `script` de `page.js` est dans
l'en-tête du document, celui de `verificateur-wasm.js` à la fin du corps.
`page.js` pose l'état sombre ou clair de la page (EX-18.11) avant le premier
affichage, puis attend la fin de la lecture du document pour lier l'interface
et remettre l'artefact au travailleur ; les attributs des deux éléments et ce
qu'ils couvrent ne changent pas. Tenu par le projet.

### 18.4 Entrées

**EX-18.7** **Ce que la page lit.** Le dossier, obligatoire ; le fichier
d'ancres (`--ancres`) et le fichier d'en-têtes Bitcoin (`--entetes-bitcoin`),
facultatifs, chacun un seul fichier lu tel quel. Options offertes :
`--exiger` (numéros de 1 à 8 ou `tous`, que la page écrit sous la forme
canonique d'EX-8.2, numéros croissants), `--langue` (`fr` ou `en`, la langue
de la page par défaut) et `--detail` ; `--json` sert à la seconde exécution
d'EX-18.9. `--pieces` et `--second-manifeste` ne sont pas offertes : elles
restent au binaire (section 17). Formes admises du dossier :

| Forme | Règle |
|---|---|
| répertoire | choisi par le sélecteur de répertoire du navigateur ou déposé sur la page ; le dossier est le répertoire choisi, chaque fichier lu sous son chemin relatif |
| `.zip` | entrées stockées (méthode 0) ou comprimées par `deflate` (méthode 8) ; aucune entrée chiffrée ; pas de ZIP64 ; noms en UTF-8 (bit 11 des drapeaux) ou en ASCII |
| `.tar` | en-têtes POSIX `ustar`, `pax` (en-têtes `x` pour `path` et `size`, en-têtes `g` ignorés) ou GNU (noms longs `L`) ; types d'entrée `0` ou NUL (fichier) et `5` (répertoire) |
| `.tar.gz`, `.tgz` | un `.tar` comprimé par gzip (RFC 1952) |

Avant tout examen, la page normalise le chemin de chaque entrée d'une
archive : elle retire la barre oblique finale d'une entrée de répertoire et
tout préfixe `./` répété, et ignore une entrée réduite à `.` (ou `./`),
qu'écrit par exemple `tar -C <dossier> -cf x.tar .` ; un chemin normalisé
vide est refusé. Dans une archive, le dossier est alors la racine si
`dossier.json` y figure, sinon l'unique répertoire de premier niveau ; une
archive sans `dossier.json` à sa racine qui n'a pas exactement un répertoire
de premier niveau, et rien d'autre à ce niveau, est refusée ; une entrée de
répertoire n'a pas à figurer dans l'archive pour qu'un fichier en dessous y
soit admis. La page refuse aussi, avant toute exécution, une archive dont
une entrée a, après normalisation, un chemin absolu, un composant `.`, `..`
ou vide, une barre oblique inverse, un nom en double ou un nom qui n'est pas
de l'UTF-8 valide ; une entrée d'un autre type que fichier ou répertoire (lien
symbolique, lien physique, périphérique, tube) ; une forme hors de la table ;
(révision 0.9) un chemin d'entrée de plus de 64 composants ou de plus de
4 096 octets UTF-8, borné avant tout autre examen du chemin (un dossier de la
section 4 a ses parties à la racine : deux composants au plus dans une
archive) ; un fichier de plus de 512 Mio, refusé d'après la taille que le
navigateur déclare, avant toute lecture ;
plus de 4 096 entrées ; plus de 256 Mio décompressés en tout (la somme des
limites d'EX-4.13 pour un dossier est d'environ 247 Mio). Un refus affiche la
raison, « aucun rapport » (« no report ») et aucun code : le vérificateur ne
s'est pas exécuté. Révision 0.7 : les 4 096 entrées sont les entrées de
fichier et de répertoire telles qu'elles figurent dans l'archive, une entrée
`.` comprise, sans les en-têtes `x`, `g` et `L` ; les 256 Mio sont la somme
des tailles décompressées déclarées des entrées d'un `.zip`, et la longueur
du flux tar, après décompression pour un `.tar.gz` ou un `.tgz` ; la page
refuse aussi, comme « archive mal formée », une archive dont un en-tête a une
somme de contrôle fausse, dont une entrée a un CRC-32 ou une taille qui ne
concorde pas avec ses données, dont le flux comprimé est invalide ou
tronqué, ou qui porte, après sa fin, autre chose que des blocs nuls ; un
répertoire choisi est soumis aux mêmes bornes, comptées sur ses fichiers et
sous-répertoires et sur la somme des tailles de ses fichiers, avant toute
lecture. Révision 0.9 : le parcours d'un répertoire déposé sur la page
s'arrête à la première entrée au-delà de 4 096 et au premier chemin au-delà
des bornes, avant toute lecture de fichier. Une archive `zip -X` (Info-ZIP 3.0) d'un dossier dont un nom n'est
pas en ASCII n'a ni le bit 11 ni le champ Unicode, et est refusée pour ce
nom, avec sa raison : la page ne devine pas l'encodage d'un nom. Complément du
2026-11-17, décision du porteur (présentation des écrans) : le choix du
dossier et le bouton qui lance la vérification sont affichés d'emblée ; le
fichier d'ancres, le fichier d'en-têtes et les options sont offerts dans un
bloc replié (élément `details`) dont le titre résume les choix faits. Chaque
option y porte un libellé en langage courant, et son nom de la ligne de
commande entre parenthèses (`--ancres`, `--entetes-bitcoin`, `--exiger`,
`--langue`, `--detail`) ; chaque contrôle à exiger porte un nom courant et son
numéro. Les valeurs transmises au programme ne changent pas (EX-18.8).
Complément du 2026-11-18, décision du porteur (langage des écrans) : le
fichier d'ancres s'appelle à l'écran « Liste des références de confiance »
(« List of trust references ») et le fichier d'en-têtes « Extrait de la chaîne
Bitcoin » (« Bitcoin chain extract ») ; ce sont des « pièces
complémentaires », et non des options : sous chacune, la page dit sans détour
ce que son absence empêche (sans fichier d'ancres, les contrôles 4, 5 et 8 ne
sont pas exécutés, table 5.1 et EX-4.9 ; sans fichier d'en-têtes, le contrôle
5, EX-4.5) et que le résultat le signalera. Les noms de la ligne de commande
ne figurent plus à côté des libellés : ils sont réunis, chacun entre
parenthèses après son libellé, dans un bloc replié placé à la fin du bloc des
pièces et des options. Le titre du bloc résume les choix : un seul contrôle
exigé y est écrit avec son numéro et son nom (« n° 7 (…) »), plusieurs avec
leurs numéros (« n° 4, 5 et 8 »), pour qu'un numéro ne se lise pas comme un
nombre de contrôles. Un refus affiche toujours la raison, « aucun rapport » et
aucun code : la raison est écrite d'abord en langage courant, avec ce qu'il
faut faire (une phrase par raison de refus ; une raison que la page ne connaît
pas n'en reçoit aucune), puis telle quelle, introduite par « Raison exacte : »
(« Exact reason: »), jamais repliée. Après un rapport (codes 0 à 3), le choix
du dossier, les pièces, les options et le bouton qui lance la vérification se
réduisent à une ligne placée sous le titre du résultat, qui nomme le dossier
examiné et porte le bouton « Vérifier un autre dossier » (« Verify another
dossier ») ; ce bouton, le choix ou le dépôt d'un autre dossier les ramènent.
Un refus et une « vérification non faite » les laissent affichés. Le bouton
d'arrêt (EX-18.9) ne paraît que pendant une vérification. Seconde lecture,
même date : la mention « aucun rapport » reste affichée, hors de tout bloc
replié, en tête de la rubrique des spécialistes (EX-18.9, point 12),
introduite par « Mention fixée pour un refus : » (« Fixed notice for a
refusal: ») ; le résultat s'ouvre sur un titre courant qui dit ce qui est
refusé : « Fichier refusé » (« File refused ») pour un fichier, dossier
compressé ou pièce complémentaire, « Dossier de fichiers refusé » (« Folder of
files refused ») pour un répertoire, « Choix refusé » (« Choice refused »)
pour un dépôt que la page n'a pas pu prendre. Tant que ce refus est affiché,
ce qui est refusé est dit refusé là où il a été choisi (le dossier, ou la
pièce), sans marque de réussite ; le bouton qui lance la vérification est
inactif, et l'aide qui le suit dit pourquoi et quoi choisir ; un autre
dossier, ou une autre pièce à la place de la pièce refusée, efface le refus.
La ligne réduite nomme le « dossier examiné », et non « vérifié » : sous un
code 1 ou 2, « vérifié » se lirait « trouvé bon ». Sous « Liste des références
de confiance », la page dit de qui vient cette pièce (l'organisation qui a
remis le dossier la fournit ; c'est un fichier dont le nom finit par .json) et
ce qui se passe sans elle (les contrôles 4, 5 et 8 ne sont pas faits, la
signature de l'enregistreur n'est contrôlée qu'avec les clés que le dossier
déclare, EX-6.8, et le résultat le dit), puis, dans une phrase à part, à la
taille du texte courant, la consigne de sûreté « Vérifiez d'où vient cette
liste : c'est elle qui désigne les tiers de confiance. Cette liste doit vous
parvenir par un autre moyen que le dossier lui-même (courrier, site de
l'organisation, remise en main propre). Si elle vient avec le dossier, elle ne
prouve rien de plus que lui. » (« Check where this list comes from: it is the
list that names the trusted third parties. This list must reach you by another
means than the dossier itself (post, the organisation's website, delivery by
hand). If it comes with the dossier, it proves nothing more than the dossier
does. »). Quatrième lecture, même date : la page ne dit nulle part que la
liste vient avec le dossier. Tenu par la page.

**EX-18.8** **Arbre présenté au programme.** Le travailleur présente au
programme un système de fichiers en lecture seule :

```text
/entrees/dossier/…              les fichiers du dossier, avec leurs sous-répertoires
/entrees/ancres.json            le fichier d'ancres, s'il est choisi
/entrees/entetes-bitcoin.json   le fichier d'en-têtes, s'il est choisi
```

Le répertoire de travail est `/entrees`, l'environnement est vide (EX-8.3),
et les arguments sont `noortrace-verifier dossier`, puis `--ancres ancres.json`
et `--entetes-bitcoin entetes-bitcoin.json` pour les fichiers choisis, puis
les options d'EX-18.7 dans cet ordre : `--exiger`, `--langue`, `--detail`,
`--json` ; révision 0.7 : `--langue` est toujours passée, avec la langue
choisie ou, à défaut, celle de la page, et `--exiger tous` s'écrit `tous`. Les noms que l'utilisateur a donnés à ses fichiers ne sont ni dans
l'arbre ni dans le rapport ; la page les affiche à côté, avec la ligne de
commande équivalente, que l'utilisateur peut rejouer avec le binaire.
L'arbre met en œuvre, de l'interface `fs` que le paquet `syscall` de Go
emploie sous `js/wasm` (la forme à fonctions de rappel de l'API `fs` de
Node), les opérations de lecture (`open` en lecture, `fstat`, `lstat`,
`stat`, `read`, `readdir`, `close`), `write` sur les descripteurs 1 et 2,
dont le travailleur recueille les octets (EX-18.9), ainsi que `writeSync` sur
ces deux descripteurs, par lequel l'environnement d'exécution de Go écrit
ses messages d'arrêt (révision 0.7), et l'objet
`fs.constants`, que le paquet `syscall` lit à son initialisation (`O_WRONLY`,
`O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_EXCL` et `O_DIRECTORY`, aux
valeurs de Node sous Linux) ; toute autre opération, et toute ouverture en
écriture, est refusée (`EROFS`, ou `ENOSYS` pour une opération qui n'est pas
une écriture). Ses erreurs sont des objets dont le membre `code` est le nom
POSIX de l'erreur (`ENOENT`, `ENOTDIR`, `EISDIR`, `EROFS`, `ENOSYS`, `EBADF`),
que le paquet `syscall` traduit (un code qu'il ne connaît pas arrête le
programme) ; ses répertoires ont le mode `S_IFDIR | 0555`, ses fichiers
`S_IFREG | 0444` et leur taille exacte, chaque entrée un couple (`dev`, `ino`)
stable, que `lstat` et `fstat` rendent à l'identique, `uid` et `gid` 0 et des
instants nuls ; chaque objet d'état porte, numériques, tous les membres que
lit le paquet `syscall` (`dev`, `ino`, `mode`, `nlink`, `uid`, `gid`, `rdev`,
`size`, `blksize`, `blocks`, `atimeMs`, `mtimeMs`, `ctimeMs`) et la méthode
`isDirectory()`. Le prélude remplace aussi l'objet `process` de `wasm_exec.js`,
qui n'en définit un que s'il est absent : `cwd()` rend `/entrees`, `chdir`
est refusé (`ENOSYS`), `pid` vaut 1 et `ppid` 0, `getuid`, `getgid`,
`geteuid` et `getegid` rendent 0, `getgroups` un tableau vide et `umask`
`0o022` ; et l'objet `path`, dont `resolve` résout un chemin relatif contre
`process.cwd()` et normalise le résultat, comme Node, puisque le paquet
`syscall` garde le chemin résolu d'un fichier ouvert (annexe B.8). Motif : sous `js/wasm`,
`js` n'étant pas un système `unix` pour Go, le module compile
`entree/ouvrir_autre.go` (contrainte `!unix`) et non `entree/ouvrir_unix.go`,
qui ouvre avec `O_NOFOLLOW` ; le contrôle de fichier ordinaire d'EX-4.17
repose alors sur `Lstat` avant l'ouverture, puis sur `fstat` et `os.SameFile`
après, qui comparent ce couple (`entree/entree.go`, fonction `ouvrir`). Le
navigateur ne présente à la page que des
fichiers : un lien symbolique d'un répertoire choisi y est lu comme le fichier
qu'il désigne ou omis, selon le navigateur (non vérifié), et l'arbre n'en
contient jamais ; pour un dossier qui contient un lien, seul le binaire
applique EX-4.17. Tenu par la page.

### 18.5 Exécution et rapport

**EX-18.9** **Exécutions et affichage.** Une vérification fait deux
exécutions du programme, chacune dans une instance neuve de l'artefact
compilé : l'une sans `--json` (rapport lisible), l'autre avec `--json`, les
autres arguments étant les mêmes. Le travailleur recueille les octets écrits
sur les sorties 1 et 2 et le code de sortie du programme. La page affiche :
le rapport lisible tel quel, comme texte (jamais interprété comme du HTML),
dans un élément préformaté, chaque caractère de commande, séparateur de ligne
ou marque de direction d'une chaîne affichée étant rendu sous une forme
visible (révision 0.9 ; EX-8.5) ; le code et son sens selon la table de 8.3 ;
pour les codes 0, 1 et 3, l'énoncé en français et en anglais, tiré de
`statement.fr` et `statement.en` du rapport JSON ; pour le code 2, aucun
énoncé, le message d'erreur (`error.message`) et la phrase « Aucune
affirmation sur ce dossier. » (« No statement about this dossier. ») ; la
sortie d'erreur, qui porte les avertissements (EX-8.5). Elle PEUT offrir
d'enregistrer les deux rapports. Si les deux exécutions rendent des codes
différents, si une exécution s'achève sans code de sortie (erreur du
moteur, mémoire épuisée, compilation refusée par le navigateur), si la
`version` du bloc `verifier` du rapport JSON n'est pas celle que la page
annonce (EX-18.2, EX-18.10), ou si l'utilisateur arrête la vérification
(révision 0.9), la page
affiche « vérification non faite » (« verification not done ») avec la
cause, aucun rapport et aucun énoncé : rien n'est affirmé, comme pour le
code 2. Révision 0.9 : la page offre d'arrêter une vérification en cours :
elle met fin au travailleur, affiche « vérification non faite » avec la
cause, et crée un travailleur neuf auquel elle remet l'artefact ; elle
n'impose aucun délai. Révision 0.7 : aucune minuterie qu'une exécution laisse programmée
ne s'exécute après sa sortie (le pilote les annule ; sous go1.27.3, leur
échéance lèverait une erreur dans l'exécution suivante) ; la page anglaise
donne le sens des codes de la table de 8.3 en ces termes :

| Code | Sens affiché par la page anglaise |
|---|---|
| 0 | valid. No failed check; every check not run has an admitted reason; every control required by --exiger passed; no test piece. Statement about the dossier: the statement. |
| 1 | invalid. At least one check failed, or was not run without an admitted reason. Statement about the dossier: this dossier does not prove the event. |
| 2 | no verdict. Unusable input: incorrect usage, unreadable dossier, schemas, anchors file or separate input, size limit exceeded, internal error of the verifier. Statement about the dossier: none. |
| 3 | incomplete. As 0, but a control required by --exiger did not pass, or the dossier rests on at least one test piece: the statement remains exact, but this dossier is not worth as evidence outside tests. Statement about the dossier: the statement, which proves less than required, or is not worth outside tests. |

Complément du 2026-11-17, décision du porteur (présentation des écrans). La
page met en avant ce que le rapport dit, sans rien y ajouter ni en retirer :

1. **Verdict.** Au-dessus du code et de son sens, qui restent affichés en
   entier, la page écrit un mot : « Valide » pour le code 0, « Non valide »
   pour 1, « Aucun verdict » pour 2, « Incomplet » pour 3 (page anglaise :
   « Valid », « Not valid », « No verdict », « Incomplete »). Ce mot ne se
   tire que du code de retour.
2. **Contrôles.** Pour les codes 0, 1 et 3, la page affiche la liste des huit
   contrôles, tirée du membre `controls` du rapport JSON (EX-8.7) : pour
   chacun, son numéro, un nom en langage courant, le statut que le rapport
   lui donne (« Réussi », « Échec », « Non exécuté » ; page anglaise :
   « Passed », « Failed », « Not run »), pour un contrôle non exécuté sa
   raison de 6.2 dite en clair, avec son code entre parenthèses, et son
   `summary` tel quel. La page ne calcule aucun statut : un contrôle que le
   rapport ne dit pas `reussi` n'est jamais présenté comme réussi (EX-6.1,
   EX-6.6). Sous le code 0, si un contrôle au moins n'est pas `reussi`, la
   page l'écrit sous le verdict, avec les numéros de ces contrôles :
   « Valide, avec des contrôles non exécutés : … » (« Valid, with controls
   not run: … ») ; elle n'écrit que les huit contrôles ont réussi que si le
   rapport les dit tous `reussi`. Sous le code 3, elle nomme les contrôles de
   `inputs.required_controls` qui ne sont pas `reussi` ; sous le code 1, les
   vérifications de `failed_checks` et de `blocking_unexecuted` (EX-6.7). Si
   `controls` ne se lit pas exactement (huit contrôles numérotés de 1 à 8
   dans l'ordre, un statut d'EX-6.1, une raison pour un contrôle non exécuté
   et pour lui seul), ou contredit le code de retour (sous le code 0 ou 3, un
   contrôle `echoue` ou non exécuté pour `prerequis_en_echec`), la page
   n'affiche aucune liste et le dit ; le verdict, l'énoncé et les rapports
   restent affichés.
3. **Avertissements.** Les avertissements du rapport JSON (`warnings`, avec
   leur identifiant et leur vérification) et la sortie d'erreur, quand elle
   n'est pas vide, sont affichés sous le verdict.
4. **Blocs repliés.** L'énoncé dans la langue de la page est affiché tel
   quel. L'énoncé dans l'autre langue, le rapport lisible (toujours tel quel,
   dans un élément préformaté), le rapport JSON (la sortie standard de la
   seconde exécution, affichée selon les mêmes règles que le rapport
   lisible), la ligne de commande équivalente avec les noms des fichiers
   choisis (EX-18.8) et la mention d'une sortie d'erreur vide PEUVENT figurer
   dans des blocs repliés (éléments `details`), que l'utilisateur ouvre d'un
   geste et que la page ouvre à l'impression. Ne sont jamais repliés : le
   mot du verdict, le code et son sens, ce que la page écrit sous le verdict,
   la liste des contrôles, les avertissements et la sortie d'erreur non vide,
   l'énoncé dans la langue de la page, le message d'erreur du code 2 et la
   phrase qui le suit, « vérification non faite » et sa cause, la raison
   d'un refus et « aucun rapport » (EX-18.7).
5. **Copie.** La page PEUT offrir de copier un texte préformaté dans le
   presse-papiers, à la demande de l'utilisateur : c'est le texte affiché ;
   la copie ne fait ni requête ni stockage (EX-18.11).

Risque admis : un lecteur qui ne déplie rien ne lit plus le rapport lisible,
mais lit d'emblée le verdict, sa borne, les contrôles et les avertissements,
qui étaient jusque-là dans le corps du rapport. La liste des contrôles peut
être lue à la place du rapport : elle ne montre donc que des valeurs du
rapport, et la page se tait quand elle ne les lit pas. L'identité d'EX-18.10
porte sur les mêmes textes : le rapport lisible, le rapport JSON, la sortie
d'erreur et le code.

Complément du 2026-11-18, décision du porteur (langage des écrans). La page
s'adresse à une personne qui n'a pas lu cette spécification (auditeur,
juriste, client, autorité de contrôle). Ce qu'elle lit sans rien ouvrir est
écrit en langage courant ; chaque texte du vérificateur et chaque phrase que
cette section fixe mot pour mot restent affichés tels quels, sans coupe,
précédés d'une phrase en langage courant qui n'affirme rien de plus. Le
vérificateur, ses rapports et ses codes ne changent pas, et la page ne calcule
toujours aucun statut. Les points 6 à 13 complètent les points 1 à 5 ; là où
ils le disent, ils en remplacent les mots.

6. **Phrase du verdict.** Sous le mot du verdict (point 1), la page écrit une
   phrase en langage courant fixée par code de retour, table ci-dessous. Elle
   ne se tire que du code de retour, et un code hors de la table n'en reçoit
   aucune. Elle dit ce que le code veut dire (table de 8.3) et rien de plus :
   « valide » n'y devient ni « authentique » ni « huit contrôles réussis »
   (6.4, 7.1, EX-7.1). Le code et son sens restent affichés en entier, jamais
   repliés, en plus petit, introduits par « Formule exacte du vérificateur : »
   (« Exact wording of the verifier: ») : en tête de la rubrique des
   spécialistes (point 12), et non dans le cadre du verdict, qui n'est écrit
   qu'en langage courant ; aucune exigence de cette section ne les y plaçait
   (points 1 et 4). Risque admis : qui ne descend pas jusque-là ne lit pas la
   formule ; il lit le mot, la phrase qui dit ce que le code veut dire, et
   l'énoncé.

| Code de retour | Phrase de la page française | Phrase de la page anglaise |
|---|---|---|
| 0 | Ce dossier a passé la vérification : rien n'a échoué. Ce qui n'a pas pu être vérifié a une raison admise, indiquée ci-dessous. Si vous avez exigé des contrôles, chacun a réussi. Aucune pièce de ce dossier n'est une pièce d'essai. Ce que le dossier prouve est écrit plus bas, mot pour mot. | This dossier passed the verification: nothing failed. What could not be checked has an admitted reason, given below. If you required controls, each one passed. No piece of this dossier is a test piece. What the dossier proves is written further down, word for word. |
| 1 | Ce dossier ne prouve pas l'action qu'il présente : au moins une vérification a échoué, ou n'a pas pu être faite sans raison admise. Le détail ci-dessous dit laquelle. | This dossier does not prove the action it presents: at least one check failed, or could not be done without an admitted reason. The detail below says which one. |
| 2 | Le vérificateur n'a pas pu examiner ce dossier : une pièce fournie est illisible ou trop volumineuse, ou le vérificateur a rencontré une erreur. Il ne dit rien de ce dossier, ni pour ni contre. Le message ci-dessous donne la cause. | The verifier could not examine this dossier: a document you supplied is unreadable or too large, or the verifier met an error. It says nothing about this dossier, neither for nor against. The message below gives the cause. |
| 3 | Rien n'a échoué, mais un contrôle que vous avez exigé n'a pas réussi, ou repose sur une pièce d'essai : ce dossier prouve moins que ce que vous demandiez. Ce qu'il prouve est écrit plus bas, mot pour mot. | Nothing failed, but a control you required did not pass, or rests on a test piece: this dossier proves less than you asked for. What it proves is written further down, word for word. |

   Complément du 2026-11-19, décision du porteur (pièces d'essai) : un
   contrôle exigé sans valeur de preuve rend le code 3 (EX-6.25) ; la phrase
   restreinte du code 0 que la cinquième lecture réservait à ce cas est
   retirée, et la phrase du code 3 le dit.

   « vérification non faite » et « aucun rapport » (EX-18.7) gardent leurs
   mots ; chacun est suivi de sa phrase :

| Cas | Phrase de la page française | Phrase de la page anglaise |
|---|---|---|
| vérification non faite | La vérification n'a pas abouti : la page n'a obtenu aucun résultat sûr. Rien n'est dit de ce dossier, ni pour ni contre. La cause est indiquée ci-dessous. | The verification did not complete: the page obtained no reliable result. Nothing is said about this dossier, neither for nor against. The cause is given below. |
| refus d'un dossier | La page n'a pas pu ouvrir ce que vous avez choisi : la vérification n'a pas commencé. Rien n'est dit de ce dossier, ni pour ni contre. | The page could not open what you chose: the verification did not start. Nothing is said about this dossier, neither for nor against. |

7. **Réserves.** Sous un code 0 ou 3, quand le membre `warnings` du rapport
   JSON porte au moins un avertissement, ou ne se lit pas, la page écrit sous
   la phrase du verdict la ligne fixe « Attention : ce résultat a des
   réserves. Lisez-les ci-dessous : elles limitent ce que ce dossier prouve. »
   (« Warning: this result has reservations. Read them below: they limit what
   this dossier proves. »). Ce n'est pas un statut calculé : c'est la présence
   d'avertissements dans le rapport. Les avertissements suivent aussitôt le
   verdict, avant la liste des contrôles. Chacun est écrit d'abord en langage
   courant, par la phrase que la table ci-dessous donne à son identifiant, qui
   dit ce qui est signalé puis sa conséquence pour qui lit (« Conséquence :
   … »), puis tel quel (`detail`, identifiant et vérification, point 3),
   introduit par « Texte exact du vérificateur : » (« Exact text of the
   verifier: »). Un identifiant hors de la table ne reçoit aucune phrase :
   seul son texte exact est affiché. Sous le code 1, les avertissements sont
   affichés de même, sans la ligne fixe : le dossier ne prouve pas l'événement
   (7.4). Une phrase de la table ne dit jamais plus que la section qui lève
   l'avertissement (5.5, 9.7, 9.9, 10.7, 11.6, 11.9) ; en cas de doute, cette
   section et le texte exact prévalent.

| Avertissement | Phrase de la page française | Phrase de la page anglaise |
|---|---|---|
| AV-T-1 | La preuve de date de l'autorité d'horodatage est écrite d'une façon inhabituelle, mais admise. Conséquence : aucune ; cela ne change aucun contrôle. | The proof of date from the time-stamping authority is written in an unusual but accepted way. Consequence: none; this changes no control. |
| AV-T-2 | Le nom de l'autorité inscrit dans la preuve de date a une forme que le vérificateur ne compare pas. Conséquence : ce dossier ne prouve pas que ce nom est celui de l'autorité qui a signé la preuve de date. | The name of the authority written in the proof of date has a form the verifier does not compare. Consequence: this dossier does not prove that this name is that of the authority that signed the proof of date. |
| AV-T-3 | Une liste de révocation (la liste des certificats que leur émetteur a retirés) n'était pas utilisable : le vérificateur l'a écartée. Conséquence : rien, dans ce résultat, ne repose sur cette liste. | A revocation list (the list of certificates withdrawn by their issuer) was not usable: the verifier set it aside. Consequence: nothing in this result rests on this list. |
| AV-T-4 | L'heure que l'enregistreur a notée pour l'action est postérieure à l'heure attestée par l'autorité d'horodatage : l'horloge de l'enregistreur avançait, ou l'heure notée est fausse. Un écart d'horloge de quelques secondes suffit à déclencher cette réserve. Conséquence : l'heure notée par l'enregistreur ne prouve pas l'heure de l'action. | The time the recorder noted for the action is later than the time attested by the time-stamping authority: the recorder's clock was ahead, or the noted time is false. A clock gap of a few seconds is enough to trigger this reservation. Consequence: the time noted by the recorder does not prove the time of the action. |
| AV-T-5 | L'autorité d'horodatage employée est une autorité d'essai : son certificat est l'un des certificats d'essai que le projet NOORTRACE publie. Conséquence : en dehors d'un test, cette preuve de date ne prouve rien, même quand le contrôle est dit réussi. | The time-stamping authority used is a test authority: its certificate is one of the test certificates published by the NOORTRACE project. Consequence: outside a test, this proof of date proves nothing, even when the control is said to have passed. |
| AV-O-1 | La preuve de date par la chaîne Bitcoin contient une attestation qui ne concorde pas, à côté d'une autre qui concorde. Conséquence : l'attestation qui ne concorde pas ne prouve rien. | The proof of date from the Bitcoin chain holds an attestation that does not match, next to another one that does. Consequence: the attestation that does not match proves nothing. |
| AV-O-2 | La preuve de date par la chaîne Bitcoin contient une attestation dont le vérificateur ne s'est pas servi : elle n'est pas encore confirmée, ou sa forme n'est pas prise en charge. Conséquence : cette attestation ne prouve rien. | The proof of date from the Bitcoin chain holds an attestation the verifier did not use: it is not confirmed yet, or its form is not supported. Consequence: this attestation proves nothing. |
| AV-O-3 | La preuve de date par la chaîne Bitcoin a été contrôlée sur un réseau d'essai. Conséquence : en dehors d'un test, elle ne prouve rien, même quand le contrôle est dit réussi. | The proof of date from the Bitcoin chain was checked on a test network. Consequence: outside a test, it proves nothing, even when the control is said to have passed. |
| AV-R-1 | Le dossier ne contient pas l'inscription de la clé de l'enregistreur au registre public : rien ne relie à un enregistreur le compte qui a inscrit la preuve de date. Conséquence : ce dossier ne prouve pas que ce compte est celui de l'enregistreur. | The dossier does not hold the registration of the recorder's key in the public registry: nothing links the account that entered the proof of date to a recorder. Consequence: this dossier does not prove that this account is the recorder's. |
| AV-R-2 | Une ligne de signature d'un validateur du registre public est écrite d'une façon inhabituelle, mais admise. Conséquence : aucune ; cela ne change aucun contrôle. | A signature line of a validator of the public registry is written in an unusual but accepted way. Consequence: none; this changes no control. |
| AV-R-3 | La clé de l'enregistreur est inscrite au registre public sous deux comptes ; l'un des deux est celui qui a inscrit la preuve de date. Conséquence : le contrôle s'appuie sur l'inscription faite sous ce compte-là ; l'autre n'y entre pas. | The recorder's key is registered in the public registry under two accounts; one of the two is the account that entered the proof of date. Consequence: the control relies on the registration made under that account; the other one plays no part in it. |
| AV-R-4 | Le registre public employé est le réseau de développement de NOORTRACE, un registre d'essai. Conséquence : en dehors d'un test, l'inscription au registre ne prouve rien, même quand le contrôle est dit réussi. | The public registry used is the NOORTRACE development network, a test registry. Consequence: outside a test, the registry entry proves nothing, even when the control is said to have passed. |
| AV-N-1 | Une clé de l'enregistreur employée par ce dossier est une clé d'essai, dont la clé secrète est publiée. Conséquence : n'importe qui peut signer avec elle ; en dehors d'un test, ce qu'elle signe ne prouve rien, même quand le contrôle est dit réussi. | A recorder key used by this dossier is a test key, whose secret key is published. Consequence: anyone can sign with it; outside a test, what it signs proves nothing, even when the control is said to have passed. |
| AV-N-2 | Un approbateur est un compte d'essai, dont la clé secrète est publique. Conséquence : n'importe qui peut produire sa signature ; en dehors d'un test, elle ne prouve rien. | An approver is a test account, whose secret key is public. Consequence: anyone can produce its signature; outside a test, it proves nothing. |
| AV-K-1 | Le dossier déclare que la preuve de date d'un relevé intermédiaire du journal est inscrite au registre public, sans le prouver. Conséquence : ce dossier ne prouve pas cette inscription, et le texte exact du vérificateur ne la compte pas parmi ses preuves. | The dossier declares that the proof of date of an intermediate statement of the log is entered in the public registry, without proving it. Consequence: this dossier does not prove this entry, and the exact text of the verifier does not count it among its proofs. |
| AV-K-2 | L'heure que l'enregistreur a notée sur le relevé intermédiaire du journal est postérieure à l'heure attestée par l'autorité d'horodatage : l'horloge de l'enregistreur avançait, ou l'heure notée est fausse. Conséquence : seule sa preuve de date, et non l'heure notée, date ce relevé. | The time the recorder noted on the intermediate statement of the log is later than the time attested by the time-stamping authority: the recorder's clock was ahead, or the noted time is false. Consequence: only its proof of date, not the noted time, dates this statement. |
| AV-K-3 | Rien, dans le dossier, ne relie à un enregistreur le compte qui a inscrit au registre public la preuve de date du relevé intermédiaire du journal. Conséquence : ce dossier ne prouve pas que ce compte est celui de l'enregistreur. | Nothing in the dossier links to a recorder the account that entered in the public registry the proof of date of the intermediate statement of the log. Consequence: this dossier does not prove that this account is the recorder's. |
| AV-K-4 | La preuve de date du relevé intermédiaire du journal est postérieure de plus d'une heure à l'heure que l'enregistreur y a notée : elle a été obtenue tard, ou le relevé a été produit après coup. Conséquence : ce relevé n'est daté que par cette preuve de date tardive. | The proof of date of the intermediate statement of the log is more than one hour later than the time the recorder noted on it: it was obtained late, or the statement was produced afterwards. Consequence: this statement is dated only by this late proof of date. |
| AV-AT-1 | La déclaration de périmètre jointe au dossier (ce que l'organisation déclare faire enregistrer) n'a pas été retenue. Conséquence : ce dossier ne prouve rien de ce que dit cette déclaration ; cela ne change ni les contrôles ni le résultat. | The scope declaration attached to the dossier (what the organisation declares it records) was not retained. Consequence: this dossier proves nothing of what this declaration says; this changes neither the controls nor the result. |
| AV-AT-2 | La déclaration de périmètre et les approbations du dossier ne donnent pas la même liste d'approbateurs, ou pas le même nombre d'approbations requises. Conséquence : ce dossier ne prouve pas laquelle des deux est la bonne ; cela ne change ni les contrôles ni le résultat. | The scope declaration and the approvals of the dossier do not give the same list of approvers, or not the same number of approvals required. Consequence: this dossier does not prove which of the two is right; this changes neither the controls nor the result. |
| AV-AT-3 | La version des règles sous laquelle l'action a été enregistrée n'est pas celle de l'inscription de la déclaration de périmètre au journal. Conséquence : ce dossier ne prouve pas que cette déclaration valait pour l'action ; cela ne change ni les contrôles ni le résultat. | The version of the rules under which the action was recorded is not that of the entry of the scope declaration in the log. Consequence: this dossier does not prove that this declaration applied to the action; this changes neither the controls nor the result. |

8. **Contrôles.** Les mots du statut sont « Réussi », « Échoué » et « Non
   fait » (page anglaise : « Passed », « Failed », « Not done ») ; ils
   remplacent ceux du point 2. Chaque contrôle tient en une ligne : son
   statut, son numéro, son nom en langage courant et ce qu'il sert à prouver
   (d'après 7.7). Sous un contrôle non fait, la phrase de la table ci-dessous,
   choisie d'après sa raison de 6.2, son numéro et les pièces complémentaires
   que la personne a ajoutées à l'étape 2 (un état de la page, non un statut
   calculé) ; le code de la raison n'est plus sur la ligne : il est donné,
   avec le numéro du contrôle, en tête de la rubrique des spécialistes (point
   12), hors de tout bloc replié, à la place de « avec son code entre
   parenthèses » du point 2 ; sous un contrôle échoué, une phrase qui le dit,
   puis ce que le vérificateur en dit (point 18). Le `summary` de chaque
   contrôle, tel quel, figure dans un bloc replié de la liste, avec ce que le
   contrôle sert à prouver ; il n'est plus exigé sur la ligne du contrôle
   (risque admis : qui n'ouvre pas ce bloc ne lit plus le résumé d'un contrôle
   réussi ou non fait ; son statut, sa raison et l'énoncé restent affichés, et
   le résumé reste dans le rapport lisible). La ligne écrite sous le code 0
   quand un contrôle au moins n'est pas `reussi` devient « Contrôles qui n'ont
   pas pu être faits : n° … » (« Controls that could not be done: no. … ») et
   remplace celle du point 2, le mot du verdict portant alors la mention du
   point 14 ; les autres règles du point 2 ne changent pas. Quand la liste ne
   se lit pas, la page écrit « Le détail des contrôles ne peut pas être
   affiché ; le résultat ci-dessus reste valable. » (« The detail of the
   controls cannot be displayed; the result above still stands. »). Les
   vérifications de `failed_checks` et de `blocking_unexecuted` sont
   présentées comme des références utiles à un spécialiste, en tête de la
   rubrique des spécialistes (point 12), hors de tout bloc replié, et non plus
   sous le verdict.

| Raison, contrôle, pièces ajoutées à l'étape 2 | Phrase de la page française | Phrase de la page anglaise |
|---|---|---|
| `ancre_absente`, liste des références de confiance non ajoutée | Non fait : vous n'avez pas ajouté la liste des références de confiance (étape 2). Demandez-la à l'organisation qui vous a remis le dossier, puis recommencez. | Not done: you did not add the list of trust references (step 2). Ask the organisation that gave you the dossier for it, then start again. |
| `ancre_absente`, liste ajoutée (contrôle 5 : sans extrait de la chaîne Bitcoin) | Non fait : la liste que vous avez ajoutée ne contient pas la référence qu'il faut pour ce dossier. Demandez la bonne liste à l'organisation qui vous a remis le dossier. | Not done: the list you added does not hold the reference this dossier needs. Ask the organisation that gave you the dossier for the right list. |
| `ancre_absente`, contrôle 5, liste et extrait ajoutés | Non fait : la liste que vous avez ajoutée ne contient pas la référence qu'il faut pour ce dossier, ou l'extrait de la chaîne Bitcoin que vous avez ajouté ne va pas assez loin. Demandez la bonne liste et le bon extrait à l'organisation qui vous a remis le dossier. | Not done: the list you added does not hold the reference this dossier needs, or the Bitcoin chain extract you added does not go far enough. Ask the organisation that gave you the dossier for the right list and the right extract. |
| `partie_absente`, contrôle 5, ni liste ni extrait ajoutés | Non fait : vous n'avez ajouté ni la liste des références de confiance ni l'extrait de la chaîne Bitcoin (étape 2), sans lesquels ce contrôle ne peut pas être fait. Demandez-les à l'organisation qui vous a remis le dossier, puis recommencez. | Not done: you added neither the list of trust references nor the Bitcoin chain extract (step 2), without which this control cannot be done. Ask the organisation that gave you the dossier for them, then start again. |
| `partie_absente`, contrôle 5, liste ajoutée sans extrait | Non fait : vous n'avez pas ajouté l'extrait de la chaîne Bitcoin (étape 2), sans lequel ce contrôle ne peut pas être fait. Demandez-le à l'organisation qui vous a remis le dossier, puis recommencez. | Not done: you did not add the Bitcoin chain extract (step 2), without which this control cannot be done. Ask the organisation that gave you the dossier for it, then start again. |
| `partie_absente`, autre cas | Non fait : une pièce dont ce contrôle a besoin manque dans le dossier, ou n'y est pas encore complète. Ajouter la liste ou l'extrait de l'étape 2 n'y change rien : demandez un dossier complet à l'organisation qui vous l'a remis. | Not done: a document this control needs is missing from the dossier, or is not complete in it yet. Adding the list or the extract at step 2 changes nothing: ask the organisation that gave you the dossier for a complete dossier. |
| `hors_perimetre_version`, une partie requise du contrôle déclarée absente « hors périmètre CT-1 » dans `absent_parts` | Non fait : le dossier a été préparé sans la pièce dont ce contrôle a besoin, et il le déclare lui-même. Ajouter la liste ou l'extrait de l'étape 2 n'y change rien : si vous avez besoin de ce contrôle, demandez à l'organisation qui vous a remis le dossier un dossier qui contient cette pièce. | Not done: the dossier was prepared without the document this control needs, and the dossier itself says so. Adding the list or the extract at step 2 changes nothing: if you need this control, ask the organisation that gave you the dossier for a dossier that contains this document. |
| `hors_perimetre_version`, aucune partie requise du contrôle déclarée absente ainsi | Non fait : une pièce dont ce contrôle a besoin est dans le dossier, mais sous une forme que cette version du vérificateur ne sait pas contrôler ; elle ne prouve donc rien ici. Ajouter la liste ou l'extrait de l'étape 2 n'y change rien : si vous avez besoin de ce contrôle, faites examiner cette pièce par un spécialiste, ou demandez-la sous une autre forme à l'organisation qui vous a remis le dossier. | Not done: a document this control needs is in the dossier, but in a form this version of the verifier cannot check; it therefore proves nothing here. Adding the list or the extract at step 2 changes nothing: if you need this control, have this document examined by a specialist, or ask the organisation that gave you the dossier for it in another form. |
| `hors_perimetre_version`, `absent_parts` illisible | Non fait : le dossier a été préparé sans cette pièce, ou la pièce a une forme que cette version du vérificateur ne sait pas contrôler. Ajouter la liste ou l'extrait de l'étape 2 n'y change rien : si vous avez besoin de ce contrôle, adressez-vous à l'organisation qui vous a remis le dossier. | Not done: the dossier was prepared without this document, or the document has a form this version of the verifier cannot check. Adding the list or the extract at step 2 changes nothing: if you need this control, contact the organisation that gave you the dossier. |
| `piece_hors_dossier` | Non fait : l'élément à contrôler n'est pas dans le dossier. | Not done: the item to check is not in the dossier. |
| `prerequis_en_echec` | Non fait : un contrôle dont celui-ci dépend a échoué, ou une pièce dont il dépend est inutilisable. Le vérificateur ne l'accepte pas comme raison de ne pas faire un contrôle. | Not done: a control this one depends on failed, or a document it depends on is unusable. The verifier does not accept this as a reason for not doing a control. |
| raison hors de la table | Non fait, pour une raison que cette page ne sait pas expliquer. | Not done, for a reason this page cannot explain. |

   Motif : sans fichier d'ancres, les vérifications qui en ont besoin sont
   `ancre_absente` (EX-4.9) ; sans fichier d'en-têtes, O-5 est
   `partie_absente` (EX-4.5) ; EX-6.5 fait passer `partie_absente` avant
   `ancre_absente`, et, la page n'offrant pas d'autre entrée à part,
   `partie_absente` ne vise, hors du contrôle 5, qu'une partie du dossier. Une
   phrase ne dit que ce que la raison et le choix de la personne établissent :
   une pièce non ajoutée sans laquelle le contrôle ne peut pas être fait ; ou,
   quand ils laissent deux causes, les deux. Sous `hors_perimetre_version`,
   que EX-6.5 fait passer avant les deux autres, et sous `partie_absente` hors
   du contrôle 5, aucune pièce de l'étape 2 ne change la raison : la phrase le
   dit, sans dire de ne pas ajouter la liste, qui sert aussi au contrôle 6
   (point 15). Les deux causes de `hors_perimetre_version` (6.2) se
   distinguent par le membre `absent_parts` du rapport : si l'une des parties
   requises du contrôle (table 5.1, par son fichier) y est déclarée absente
   avec la raison exacte « hors périmètre CT-1 » (EX-4.3), le dossier a été
   préparé sans elle ; sinon, la pièce est présente et d'une construction que
   la version 0 ne vérifie pas. Si `absent_parts` ne se lit pas, la phrase dit
   les deux causes.
9. **Énoncé.** L'énoncé dans la langue de la page est affiché tel quel, sous
   un titre qui dit qu'il est le texte exact du vérificateur et sous des
   phrases qui disent où y lire l'action concernée, le journal et les preuves
   de date, qu'il est la seule phrase du résultat à citer (7.1), et ce que
   sont les longues suites de caractères. Avant l'énoncé, la page ne recopie
   du rapport que les champs du point 17. Chaque membre de phrase de l'énoncé,
   c'est-à-dire le texte coupé après chaque « ; » suivi d'une espace, est
   rendu comme un bloc à part ; aucun caractère n'est retiré ni ajouté : le
   texte de l'élément est l'énoncé, comme le texte que copie le bouton de
   copie ou une sélection faite dans l'énoncé. Risque examiné : une valeur
   venue du dossier qui porterait « ; » ferait un bloc de plus ; elle fait
   déjà, dans la phrase elle-même, un membre de plus, « ; » étant le
   séparateur des fragments d'EX-6.8 : la mise en blocs ne montre que la
   ponctuation du texte, et le rapport lisible, que cette règle ne touche pas,
   reste tel quel (EX-8.5).
10. **Ce que ce résultat ne dit pas.** Sous les codes 0, 1 et 3, la page
    affiche sous ce titre (« What this result does not say ») les lignes fixes
    de la table ci-dessous, tirées de 7.2 (« Le vérificateur ne prouve pas »)
    et, pour le code 1, de 7.4. Elles ne remplacent pas la section 7 et
    n'ajoutent aucune portée à l'énoncé ; sous le code 2, la page n'en affiche
    aucune.

| Code de retour | Ligne de la page française | Ligne de la page anglaise |
|---|---|---|
| 0, 3 | Il ne dit pas que l'action a eu lieu à l'heure que l'enregistreur a notée : seule une date limite, « au plus tard », peut être prouvée. | It does not say that the action took place at the time the recorder noted: only a latest date, “no later than”, can be proven. |
| 0, 3 | Il ne dit pas que l'agent logiciel a fait ce que l'action enregistrée décrit, ni que les effets déclarés se sont produits. | It does not say that the software agent did what the recorded action describes, nor that the declared effects occurred. |
| 0, 3 | Il ne dit pas que toutes les actions de l'agent ont été enregistrées. | It does not say that all the agent's actions were recorded. |
| 0, 3 | Il ne dit pas que les approbateurs nommés avaient le droit d'approuver, ni qu'ils ont lu ce qu'ils approuvaient. | It does not say that the named approvers had the right to approve, nor that they read what they approved. |
| 0, 3 | Il ne dit pas quelle entreprise se trouve derrière l'identifiant de l'organisation. | It does not say which company stands behind the identifier of the organisation. |
| 1 | Il ne dit pas que l'action enregistrée est fausse : il dit que ce dossier ne l'établit pas. Une erreur dans la préparation du dossier et une falsification donnent le même résultat. | It does not say that the recorded action is false: it says that this dossier does not establish it. A mistake in preparing the dossier and a forgery give the same result. |

11. **Et maintenant ?** Après un rapport, un refus ou une « vérification non
    faite », la page affiche sous ce titre (« What now? ») deux ou trois
    lignes fixes par cas, qui disent quoi faire : conserver le dossier et le
    résultat, citer l'énoncé sans le résumer, ne pas s'appuyer sur un dossier
    non valide et prévenir qui l'a remis, fournir les pièces complémentaires,
    recommencer. Ce sont des conseils d'usage, sans portée normative. Après un
    rapport, l'explication du haut de la page (à quoi elle sert, « Comment ça
    marche ») s'efface avec les étapes (EX-18.7) et revient avec elles ; la
    phrase fixe d'EX-18.2 reste. Après un rapport, la page PEUT offrir
    d'imprimer le résultat : l'impression ne fait ni requête ni stockage
    (EX-18.11).
12. **Pour les spécialistes.** Le rapport lisible, le rapport JSON et la ligne
    de commande équivalente gardent leurs blocs repliés (point 4), sous ce
    titre (« For specialists »). En tête de cette rubrique, hors de tout bloc
    replié : après un rapport, le code et son sens (point 6), puis les
    références dans les mots du vérificateur : « Raisons exactes des contrôles
    non faits, par numéro de contrôle : {liste}. » (« Exact reasons of the
    controls not done, by control number: {liste}. »), {liste} donnant chaque
    contrôle non fait par son numéro et le code de sa raison entre
    parenthèses, et, sous le code 1, les références du point 8 ; après un
    refus, la mention « aucun rapport » (EX-18.7). Le message d'erreur du code
    2 reste affiché tel quel, introduit par « Message exact du
    vérificateur : » (« Exact message of the verifier: »), et la cause d'une
    « vérification non faite » est dite en langage courant, avec les valeurs
    en cause.
13. **Marques.** Tout élément dont le texte est celui du vérificateur ou une
    phrase fixée par cette section porte l'attribut `data-exact` ; toute
    valeur venue des données et posée dans une phrase de la page (nom de
    fichier, code d'une raison, référence d'une vérification) est dans un
    élément qui porte `data-valeur`. L'épreuve du langage (aucun terme de
    technicien hors de ces éléments et des blocs repliés fermés) s'appuie sur
    ces marques.

Risque admis : la phrase du verdict, les phrases des avertissements et la
liste « ce que ce résultat ne dit pas » peuvent être lues à la place de
l'énoncé. Elles sont donc fixées ici, mot pour mot, ne se tirent que du code
de retour ou de l'identifiant d'un avertissement, n'affirment rien que les
sections 6 à 11 n'affirment, et laissent toujours visible, sans rien ouvrir,
le texte exact qu'elles introduisent.

Seconde lecture, même date, décision du porteur (langage des écrans). Une
règle gouverne les points 14 à 19 : la présentation ne peut que restreindre,
jamais étendre, ce que le code de retour dit. Ce qu'elle ajoute se tire du
seul rapport JSON, lu exactement, par les tables et les gabarits fixés ici ;
quand le rapport ne se lit pas, la page se tait.

14. **Mot « Valide » restreint.** Le mot du verdict vient toujours du code de
    retour (point 1). Sous le code 0, la teinte pleine du verdict et son signe
    ne sont gardés que si le rapport JSON donne les huit contrôles `reussi` et
    aucun avertissement. Si un contrôle au moins n'est pas `reussi`, est sans
    valeur de preuve ou est réussi avec les seules clés ou les seuls
    approbateurs que le dossier déclare (point 15), ou si `warnings` porte au
    moins un avertissement, le verdict prend la teinte et le signe de
    l'avertissement, et une mention fixe suit le mot, dans le titre, d'un seul
    tenant et à la même taille que lui, table ci-dessous. Si la liste des
    contrôles ou les avertissements ne se lisent pas, le mot est seul, en
    teinte neutre, avec la ligne « résumé indisponible » du point 8 ou celle
    des avertissements illisibles ; jamais la teinte pleine. Les codes 1, 2 et
    3 gardent leur présentation.

| Cas, sous le code 0 | Mention de la page française | Mention de la page anglaise |
|---|---|---|
| un contrôle non réussi, aucun avertissement | , mais tout n'est pas prouvé | , but not everything is proven |
| huit contrôles réussis, un avertissement | , avec des réserves | , with reservations |
| un contrôle non réussi, sans valeur de preuve ou réussi avec ce que le dossier déclare, et un avertissement | , mais tout n'est pas prouvé, et avec des réserves | , but not everything is proven, and with reservations |

    Juste sous le titre, en gras et avant toute autre phrase, quand un
    contrôle au moins n'est pas `reussi`, est sans valeur de preuve ou est
    réussi avec ce que le dossier déclare, la page dit en mots ce que le
    dossier ne prouve pas : pour un élément, « Ce dossier ne prouve pas
    {liste}. » (« This dossier does not prove {liste}. ») ; pour plusieurs,
    « Ce dossier ne prouve ni {liste}. » (« This dossier does not prove
    {liste}. »), les éléments joints par « , ni » (page anglaise : « , » puis,
    devant le dernier, « or »). Les éléments sont ceux de la table ci-dessous,
    dans l'ordre des numéros ; comme dans le fragment F7 de l'énoncé (EX-6.8),
    la date n'est dite qu'une fois quand ni le contrôle 4 ni le contrôle 5 n'a
    réussi.

| Contrôle non réussi, sans valeur de preuve, ou réussi avec ce que le dossier déclare | Élément de la page française | Élément de la page anglaise |
|---|---|---|
| 1 | le contenu de l'action enregistrée | the content of the recorded action |
| 2 | la place de l'action dans le journal | the position of the action in the log |
| 3 | son rattachement à la période close et signée | its link to the closed and signed period |
| 4 et 5 | sa date | its date |
| 4 seul | sa date par une autorité d'horodatage | its date from a time-stamping authority |
| 5 seul | sa date par la chaîne Bitcoin | its date from the Bitcoin chain |
| 6 | la signature de l'enregistreur | the recorder signature |
| 7 | une approbation | an approval |
| 8 | son inscription au registre public | its entry in the public registry |
| 6, réussi avec les clés du dossier | que la signature est bien celle de l'enregistreur | that the signature is really the recorder's |
| 7, réussi avec les approbateurs du dossier | l'identité des approbateurs | the identity of the approvers |

15. **Contrôle réussi avec réserve.** Un avertissement est rattaché à un
    contrôle par le rapport lui-même : la vérification qu'il nomme (`check`)
    figure dans la liste `checks` de ce contrôle (8.6). Aucune table de la
    page n'y supplée : sans vérification nommée, ou si aucun contrôle ne la
    porte, aucune ligne de contrôle ne change. La ligne d'un contrôle `reussi`
    auquel un avertissement au moins est rattaché porte, à la place de
    « Réussi », le mot « Réussi, avec réserve » (« Passed, with a
    reservation »), dans la teinte de l'avertissement, puis un renvoi aux
    réserves, où le texte exact de chaque avertissement porte son identifiant.
    Sous le code 0, « Les huit contrôles ont réussi. » devient « Les huit
    contrôles ont réussi, dont {n} avec réserve. » (« All eight controls
    passed, {n} of them with a reservation. »), et le décompte de la liste le
    dit de même. Le statut reste celui du rapport : la page ne dit pas qu'un
    tel contrôle a échoué. Quatrième lecture, même date. **Sans valeur de
    preuve** : quand un avertissement de la table ci-dessous est rattaché à un
    contrôle `reussi`, son texte dit que ce contrôle ne prouve rien ; la ligne
    porte « Sans valeur de preuve ({raisons}) » (« No evidential value
    ({raisons}) »), {raisons} étant sa raison courte, puis « Le vérificateur a
    fait ce contrôle, mais une réserve le dit sans valeur de preuve :
    {renvoi}. » (« The verifier did this control, but a reservation says it
    has no evidential value: {renvoi}. ») ; il n'est pas compté parmi les
    réussis (« Sans valeur de preuve : {n} », « Without evidential value:
    {n} ») ; sous le code 0, quand les huit sont `reussi`, la ligne du verdict
    devient un décompte : « {n} contrôles réussis » (« {n} controls passed »),
    ou, avec une réserve sur un autre, « {n} contrôles réussis, dont {m} avec
    réserve » (« {n} controls passed, {m} of them with a reservation »), puis,
    après « ; », « {k} sans valeur de preuve ({raisons}) » (« {k} without
    evidential value ({raisons}) »), puis, s'il y a lieu, « {j} sans preuve de
    l'identité des signataires » (« {j} with no proof of the signers'
    identity »), et un point ; sinon, sous les codes 0 et 3, « Contrôles sans
    valeur de preuve : n° {liste} ({raisons}). » (« Controls without
    evidential value: no. {liste} ({raisons}). ») s'ajoute ; il compte comme
    non prouvé au point 14, et sa ligne du point 17 devient « {controle} :
    sans valeur de preuve ({raisons}). Voir les réserves, plus haut. »
    (« {controle}: without evidential value ({raisons}). See the reservations
    above. »). Y figurent AV-O-3 (10.7) et, depuis le complément du
    2026-11-19, AV-T-5, AV-R-4, AV-N-1 et AV-N-2 (6.10) : leur texte dit la
    pièce « sans valeur de preuve hors des essais ». La page applique EX-6.25
    à la lettre, par couple (avertissement, vérification) : le contrôle 4
    par AV-T-5 de T-7, le 5 par AV-O-3 de O-5, le 6 par AV-N-1 de E-8 ou P-5,
    le 8 par AV-R-4 de R-4 ou AV-N-1 de N-4, le 7 par un AV-N-2 quand les
    adresses de `facts.approval.approvers` hors de la liste d'EX-6.23 sont
    moins nombreuses que `facts.approval.required` (sous les codes 0 et 3,
    EX-6.13 ; sans ces faits, jamais). Levés par K-3, K-7 ou K-9, ou rattachés
    à un autre contrôle par leur vérification (AV-N-1 de P-5 sert aussi le
    contrôle 3), ils n'y sont qu'une réserve : la page ne dit rien de plus.
    Les seize autres ne retirent au contrôle qu'une partie de ce qu'il
    établit, ou rien : AV-K-1 et AV-K-3 ne visent que le relevé intermédiaire
    du journal, la clôture de la période restant prouvée par le contrôle 8 ;
    AV-R-1 et AV-R-3 laissent l'inscription prouvée ; AV-O-1 et AV-O-2
    laissent une attestation qui concorde ; dans le doute, la ligne reste
    « Réussi, avec réserve ». Cinquième lecture, même date. **Contrôle exigé
    sans valeur de preuve** : complément du 2026-11-19, décision du porteur
    (pièces d'essai) : un contrôle de `inputs.required_controls` sans valeur
    de preuve rend désormais le code 3 (EX-6.25, 7.5), dont le mot est
    « Incomplet » ; sous ce code, « Contrôles que vous avez exigés et qui
    reposent sur une pièce d'essai : n° {liste} ({raisons}). Ils sont sans
    valeur de preuve : c'est pourquoi le résultat est « Incomplet ». »
    (« Controls you required that rest on a test piece: no. {liste}
    ({raisons}). They have no evidential value: that is why the result is
    “Incomplete”. ») s'ajoute sous le verdict. La mention du point 14, la
    phrase du point 6 et la troisième ligne de « Et maintenant ? » que la
    cinquième lecture réservait à ce cas sous le code 0 sont retirées : le
    verdict ne le dit plus satisfait.

| Avertissement | Raison courte, page française | Raison courte, page anglaise |
|---|---|---|
| AV-O-3 | réseau d'essai | test network |
| AV-T-5 | autorité d'horodatage d'essai | test time-stamping authority |
| AV-R-4 | registre d'essai | test registry |
| AV-N-1 | clé d'essai | test key |
| AV-N-2 | approbateur d'essai | test approver |

    **Clés du dossier** : sous les codes 0 et 3 (EX-6.13), quand
    `facts.recorder_keys` donne la provenance `dossier` (EX-6.8) à toutes les
    clés que le contrôle 6 a employées (avec `facts.checkpoint.key_source`
    s'il y en a une), ou à l'une d'elles, la ligne `reussi` du contrôle 6
    porte « Cohérent ; identité du signataire non prouvée » (« Consistent;
    signer's identity not proven ») dans la teinte de l'avertissement, puis la
    phrase de la table ci-dessous, selon que la personne a ajouté la liste à
    l'étape 2 (un état de la page) ; quand `facts.approval.set_source` vaut
    `dossier` (toujours en version 0 : aucune ancre pour le contrôle 7, table
    5.1), celle du contrôle 7 porte « Cohérent ; identité des approbateurs non
    prouvée » (« Consistent; approvers' identity not proven ») et sa phrase,
    qui ne renvoie pas à l'étape 2. Le statut reste celui du rapport.
    Cinquième lecture, même date : la pastille dit ce qui est prouvé (le
    dossier est cohérent) et ce qui ne l'est pas (l'identité de qui a signé) ;
    elle passe avant celle d'une réserve, dont la ligne reste. Un tel contrôle
    n'est pas compté parmi les réussis (« Identité des signataires non
    prouvée : {n} », « Signers' identity not proven: {n} ») et compte comme
    non prouvé au point 14. En version 0, `set_source` vaut toujours
    `dossier` : sous le code 0, un rapport dont le contrôle 7 est réussi n'a
    donc jamais la teinte pleine.

| Contrôle, provenance, liste ajoutée à l'étape 2 | Phrase de la page française | Phrase de la page anglaise |
|---|---|---|
| contrôle 6, toutes les clés du dossier, liste non ajoutée | Le vérificateur a fait ce contrôle avec les clés que le dossier fournit lui-même : cela montre que le dossier est cohérent, pas qui l'a signé. Pour savoir qui l'a signé, ajoutez la liste des références de confiance (étape 2). | The verifier did this control with the keys that the dossier supplies itself: this shows that the dossier is consistent, not who signed it. To know who signed it, add the list of trust references (step 2). |
| contrôle 6, toutes les clés du dossier, liste ajoutée | Le vérificateur a fait ce contrôle avec les clés que le dossier fournit lui-même : cela montre que le dossier est cohérent, pas qui l'a signé. La liste que vous avez ajoutée ne donne pas ces clés : pour savoir qui l'a signé, demandez la bonne liste à l'organisation qui vous a remis le dossier. | The verifier did this control with the keys that the dossier supplies itself: this shows that the dossier is consistent, not who signed it. The list you added does not give these keys: to know who signed it, ask the organisation that gave you the dossier for the right list. |
| contrôle 6, une clé au moins du dossier, liste non ajoutée | Le vérificateur a fait ce contrôle, mais l'une au moins des clés employées est celle que le dossier fournit lui-même : pour elle, cela montre que le dossier est cohérent, pas qui l'a signé. Pour savoir qui l'a signé, ajoutez la liste des références de confiance (étape 2). | The verifier did this control, but at least one of the keys used is the one the dossier supplies itself: for it, this shows that the dossier is consistent, not who signed it. To know who signed it, add the list of trust references (step 2). |
| contrôle 6, une clé au moins du dossier, liste ajoutée | Le vérificateur a fait ce contrôle, mais l'une au moins des clés employées est celle que le dossier fournit lui-même : pour elle, cela montre que le dossier est cohérent, pas qui l'a signé. La liste que vous avez ajoutée ne donne pas cette clé : pour savoir qui l'a signé, demandez la bonne liste à l'organisation qui vous a remis le dossier. | The verifier did this control, but at least one of the keys used is the one the dossier supplies itself: for it, this shows that the dossier is consistent, not who signed it. The list you added does not give this key: to know who signed it, ask the organisation that gave you the dossier for the right list. |
| contrôle 7, jeu déclaré par le dossier | Le vérificateur a fait ce contrôle avec les approbateurs que le dossier déclare lui-même : cela montre que le dossier est cohérent, pas qui sont ces approbateurs. Aucune pièce de l'étape 2 ne permet de le vérifier : comparez les adresses des signataires, dans le texte exact, à une liste d'approbateurs obtenue par un autre moyen que le dossier. | The verifier did this control with the approvers that the dossier declares itself: this shows that the dossier is consistent, not who these approvers are. No document of step 2 makes it possible to check this: compare the addresses of the signers, in the exact text, with a list of approvers obtained by a means other than the dossier. |

16. **Réserve signalée plusieurs fois.** Les avertissements qui ont le même
    identifiant de la table du point 7, donc la même phrase courante, forment
    une seule réserve, à la place du premier : la phrase une fois, suivie de
    la phrase « Le vérificateur la signale {n} fois dans ce dossier. » (« The
    verifier reports it {n} times in this dossier. »), puis le texte exact de
    chacun, dans l'ordre du rapport. Aucun texte exact n'est retiré. Un
    avertissement hors de la table reste seul.
17. **En résumé.** Avant l'énoncé, sous ce titre (« In short »), la page
    recopie quelques champs du rapport JSON dans les gabarits fixes de la
    table ci-dessous, et rien d'autre. Aucune ligne hors des codes 0 et 3
    (EX-6.13), ni si la liste des contrôles ne se lit pas. Chaque ligne ne
    paraît que si son champ se lit exactement et si le contrôle dont elle
    dépend est `reussi` dans le rapport. Aucune empreinte n'y figure. Un
    instant est écrit en toutes lettres, en temps universel, sans conversion
    de fuseau, selon le gabarit « {jour} {mois} {annee} à {heure} h {minute}
    min {seconde} s » (« {jour} {mois} {annee} at
    {heure}:{minute}:{seconde} »), le premier jour d'un mois s'écrivant
    « 1er » dans la page française ; les bornes de la période, que le rapport
    donne en secondes, sont converties par division entière ; un instant qui
    porte une fraction de seconde n'est pas recopié, et la ligne manque. Le
    nombre de signatures est le nombre d'adresses de `approvers`, comme dans
    le fragment F3. Le rapport ne donne pas, pour la preuve par la chaîne
    Bitcoin, d'instant « au plus tard » établi sans hypothèse (section 10) :
    la ligne renvoie à l'énoncé. Les heures des blocs du registre ne sont
    comparées à rien (7.1) : la ligne du contrôle 8 le dit, sans rien en
    conclure : un écart avec la période n'est ni signalé, ni expliqué, ni
    contrôlé par le vérificateur. Le nom de l'outil de l'action (`event.tool`,
    EX-6.22) est recopié tel quel, sans traduction, en chasse fixe ; la ligne
    manque s'il n'est pas une chaîne de 1 à 256 caractères, ou s'il porte un
    caractère de commande, de fin de ligne ou de sens d'écriture : c'est la
    désignation que le dossier donne à l'outil, que le contrôle 1 lie à
    l'empreinte de l'action, et non la preuve de ce que l'outil a fait (7.2).
    Le bloc se termine par « Ce résumé aide à lire ; seul le texte exact
    ci-dessous fait foi. » (« This summary helps reading; only the exact text
    below is authoritative. »).

| Champ du rapport, contrôle dont la ligne dépend | Gabarit de la page française | Gabarit de la page anglaise |
|---|---|---|
| `event.seq`, contrôle 1 | Ce dossier porte sur l'action n° {seq} du journal (son numéro d'ordre). | This dossier is about action no. {seq} of the log (its sequence number). |
| `event.tool`, contrôle 1 | Outil appelé : {outil} | Tool called: {outil} |
| `period.period_start` et `period.period_end`, contrôle 3 | Le journal range cette action dans la période du {debut} au {fin}, temps universel. Ces deux instants sont déclarés par le journal : ils ne prouvent pas l'heure de l'action. | The log places this action in the period from {debut} to {fin}, Universal Time. These two instants are declared by the log: they do not prove the time of the action. |
| `facts.approval`, décision `approuve`, contrôle 7 | L'action porte l'approbation d'une demande. Nombre de signatures : {n}. Nombre exigé, tel que le dossier le déclare : {requis} sur {taille} approbateurs. | The action carries the approval of a request. Number of signatures: {n}. Number required, as the dossier declares it: {requis} of {taille} approvers. |
| `facts.approval`, décision `refuse`, contrôle 7 | L'action porte le refus d'une demande. Nombre de signatures : {n}. Nombre exigé, tel que le dossier le déclare : {requis} sur {taille} approbateurs. | The action carries the refusal of a request. Number of signatures: {n}. Number required, as the dossier declares it: {requis} of {taille} approvers. |
| `facts.approval`, décision `expire`, contrôle 7 | L'action porte une demande d'approbation expirée sans signature. Nombre de signatures exigé, tel que le dossier le déclare : {requis} sur {taille} approbateurs. | The action carries an approval request that expired without signature. Number of signatures required, as the dossier declares it: {requis} of {taille} approvers. |
| `facts.timestamp.upper_bound`, contrôle 4 | Preuve de date par une autorité d'horodatage : le relevé signé de cette période existait au plus tard le {limite}, temps universel. | Proof of date from a time-stamping authority: the signed statement of this period existed no later than {limite}, Universal Time. |
| `facts.bitcoin`, contrôle 5 | Preuve de date par la chaîne Bitcoin : réussie. Ce qu'elle établit se lit dans le texte exact, ci-dessous. | Proof of date from the Bitcoin chain: passed. What it establishes is to be read in the exact text below. |
| `facts.registry`, contrôle 8 | Inscription au registre public : les heures que le texte exact donne pour le registre public sont celles que le registre a notées lui-même. Le vérificateur ne les compare pas à la période et n'en tire aucune date : un écart entre ces heures et la période, même une heure antérieure au début de la période, n'est ni signalé, ni expliqué, ni contrôlé par lui. Si vous en relevez un, demandez-en l'explication à l'organisation qui vous a remis le dossier. | Entry in the public registry: the times the exact text gives for the public registry are those the registry recorded itself. The verifier does not compare them with the period and draws no date from them: a gap between these times and the period, even a time before the start of the period, is neither reported, nor explained, nor checked by it. If you notice one, ask the organisation that gave you the dossier to explain it. |

    Risque admis : ce bloc peut être lu à la place de l'énoncé. Il ne recopie
    donc que des champs du rapport, dit que les bornes de la période sont
    déclarées par le journal et ne prouvent pas l'heure de l'action (7.2), et
    renvoie à l'énoncé, qui seul fait foi.
18. **Ce qui a échoué.** Sous le code 1, sur la ligne d'un contrôle `echoue`,
    la page écrit ce que le vérificateur dit de chaque vérification en échec
    que ce contrôle porte : le `detail` de la vérification (membre `checks` du
    rapport), tel quel, d'abord, puis son identifiant entre parenthèses, selon
    le gabarit « Le vérificateur dit : {detail} ({id}) » (« The verifier says:
    {detail} ({id}) ») ; à défaut de `detail` lisible, le `summary` du
    contrôle, tel quel. Une vérification en échec qu'aucun contrôle échoué ne
    porte est dite de même sous le verdict. Les références du point 8 restent.
19. **Pièce en cause.** Sous le code 2, avant le message d'erreur exact, la
    page dit en clair quelle pièce est en cause, d'après le type de l'erreur
    (`error.kind`, EX-4.12) et, pour `entree_illisible`, d'après
    `error.check` ; un type hors de la table ne reçoit aucune phrase.

| Type de l'erreur | Phrase de la page française | Phrase de la page anglaise |
|---|---|---|
| `dossier_illisible` | La pièce que le vérificateur n'a pas pu lire est le dossier lui-même, pas une pièce complémentaire. | The document the verifier could not read is the dossier itself, not a supporting document. |
| `ancres_inutilisables` | La pièce que le vérificateur n'a pas pu employer est la liste des références de confiance, ajoutée à l'étape 2 : ce n'est pas le dossier. | The document the verifier could not use is the list of trust references, added at step 2: it is not the dossier. |
| `entree_illisible`, vérification `N-2` | La pièce que le vérificateur n'a pas pu employer est l'extrait de la chaîne Bitcoin, ajouté à l'étape 2 : ce n'est pas le dossier. | The document the verifier could not use is the Bitcoin chain extract, added at step 2: it is not the dossier. |
| `entree_illisible`, autre | La pièce que le vérificateur n'a pas pu employer est une pièce complémentaire : ce n'est pas le dossier. | The document the verifier could not use is a supporting document: it is not the dossier. |
| `taille_depassee` | Une pièce dépasse la taille que le vérificateur accepte. | A document exceeds the size the verifier accepts. |
| `usage` | Le défaut ne vient pas d'une pièce illisible : c'est la demande faite au vérificateur qui est incorrecte. | The fault does not come from an unreadable document: the request made to the verifier is incorrect. |
| `schemas_illisibles`, `erreur_interne` | Le défaut ne vient pas d'une pièce illisible : c'est le vérificateur lui-même qui n'a pas pu travailler. | The fault does not come from an unreadable document: the verifier itself could not work. |

Complément du 2026-11-23, décision du porteur (dossiers d'essai). Le
vérificateur ne rend plus jamais le code 0 sur un dossier qui porte une
pièce d'essai (EX-6.26) : les cas « Valide, mais … avec des réserves » que
les points 14 et 15 décrivaient pour les avertissements de pièce d'essai
sous le code 0 ne se présentent plus que sur un rapport antérieur à ce
complément, que la page lit comme avant ; sous le code 0, les réserves qui
restent sont celles qui ne sont pas des pièces d'essai (AV-T-1 à AV-T-4,
AV-O-1, AV-O-2, AV-R-1 à AV-R-3, AV-K-, AV-AT-). Le point 20 dit ce que la
page écrit sous le code 3 d'après le rapport ; la page ne calcule toujours
aucun statut.

20. **Incomplet par pièce d'essai.** Sous le code 3, la page lit le membre
    `incomplete_reasons` du rapport JSON (EX-8.12), exactement : une liste de
    `exigence_non_remplie` et `piece_essai`, chacune au plus une fois. Quand
    il porte `piece_essai` et que `warnings` porte au moins un avertissement
    de la table du point 15 (AV-O-3, AV-T-5, AV-R-4, AV-N-1, AV-N-2), le mot
    du verdict devient « Incomplet : ce dossier repose sur des pièces d'essai » (« Incomplete: this dossier rests on test pieces »), la
    phrase du point 6 est remplacée par celle de la table ci-dessous (seule,
    ou avec l'exigence quand il porte aussi `exigence_non_remplie`), et, sous
    la phrase, la page écrit « Pièces d'essai de ce dossier : {liste}. » (« Test pieces in this dossier: {liste}. »),
    {liste} donnant la raison courte (table du point 15) de chaque
    avertissement de pièce d'essai, chacune une fois, dans l'ordre du
    rapport ; sous chaque contrôle concerné, « Sans valeur de preuve » comme
    au point 15 ; les lignes « Et maintenant ? » sont celles de la seconde
    table ci-dessous. Quand le membre ne porte qu'`exigence_non_remplie`,
    est absent (rapport antérieur au complément) ou ne se lit pas, rien ne
    change : mot, phrase et lignes du code 3. Le titre ne dit jamais plus que
    le code : il n'est écrit que sous le code 3, et que si le rapport le
    dit ; aucune phrase ne dit qu'une exigence est remplie ; le grand verdict
    ne dit « Valide », plein ou borné, que sous le code 0.

| Cas, sous le code 3 | Phrase de la page française | Phrase de la page anglaise |
|---|---|---|
| pièce d'essai seule | Rien n'a échoué, mais au moins une pièce de ce dossier est une pièce d'essai, publiée avec sa clé : n'importe qui peut en produire une. Ce dossier ne vaut pas comme preuve hors des essais. | Nothing failed, but at least one piece of this dossier is a test piece, published with its key: anyone can produce one. This dossier is not worth as evidence outside tests. |
| exigence non remplie et pièce d'essai | Rien n'a échoué, mais au moins une pièce de ce dossier est une pièce d'essai, publiée avec sa clé : n'importe qui peut en produire une. De plus, un contrôle que vous avez exigé n'a pas réussi, ou repose sur une pièce d'essai : ce dossier prouve moins que ce que vous demandiez. Ce dossier ne vaut pas comme preuve hors des essais. | Nothing failed, but at least one piece of this dossier is a test piece, published with its key: anyone can produce one. Moreover, a control you required did not pass, or rests on a test piece: this dossier proves less than you asked for. This dossier is not worth as evidence outside tests. |

| Ligne de « Et maintenant ? », pièce d'essai | Ligne de la page française | Ligne de la page anglaise |
|---|---|---|
| première, dans les deux cas | Ce dossier a été produit avec des pièces d'essai : il sert à essayer, pas à prouver. Si vous attendiez un dossier réel, demandez-en un à l'organisation qui vous l'a remis. | This dossier was produced with test pieces: it serves to test, not to prove. If you expected a real dossier, ask the organisation that gave it to you for one. |
| deuxième, pièce d'essai seule | Ne tenez rien de ce dossier pour prouvé hors des essais. | Treat nothing in this dossier as proven outside tests. |
| deuxième, avec une exigence non remplie | Pour chaque contrôle exigé qui n'a pas réussi, sa ligne, dans la liste des contrôles, dit quoi demander et à qui ; puis recommencez. | For each required control that did not pass, its line, in the list of controls, says what to ask for and from whom; then start again. |
| troisième, dans les deux cas | Conservez le dossier tel que vous l'avez reçu. | Keep the dossier as you received it. |

Tenu par la page.

**EX-18.10** **Même rapport que le binaire.** Pour les mêmes entrées et les
mêmes options, le rapport lisible, le rapport JSON, la sortie d'erreur et le
code que la page obtient sont, octet pour octet, ceux du binaire de la même
version (EX-14.6, `linux/amd64`) exécuté avec les arguments d'EX-18.8 dans un
répertoire `/entrees` qui contient les mêmes fichiers sous les mêmes noms
(l'épreuve l'exécute dans un conteneur ou un espace de noms de montage). Il
n'y a pas d'heure de référence à transmettre : le vérificateur ne lit ni
l'horloge (EX-3.2) ni l'environnement (EX-8.3), et son rapport ne porte aucun
instant qui ne vienne des entrées. Le bloc `verifier` est celui du binaire
(`implementation` `binaire_go`, même `version`, `runtime` égal à la version de
Go) : le rapport ne dit pas qu'il vient d'un navigateur, la page le dit à
côté (EX-18.2, EX-18.5). Les codes 0, 1, 2 et 3, leur sens et la règle selon
laquelle le code 2 n'affirme rien s'appliquent à l'identique (8.3, EX-8.4) ;
l'énoncé est dans les deux langues comme EX-8.3 le dit du rapport JSON.
Tenu par le projet.

### 18.6 Origine, politique de sécurité, en-têtes

**EX-18.11** **Origine.** La page est servie en HTTPS sur une origine (schéma,
hôte, port) distincte de celle de toute console d'approbation
(`console_origin` de CT-3) et de toute application d'exploitant (CT-4 §7.14),
et cette origine ne sert rien d'autre : ni interface de programmation, ni
formulaire, ni authentification. Motif : sur une même origine, un script de
l'une agirait dans l'autre (stockage et requêtes de même origine). La page ne
pose aucun cookie, n'emploie aucun stockage du navigateur (cookies,
`localStorage`, `sessionStorage`, IndexedDB, Cache API) et n'enregistre aucun
service worker ; après le chargement de `index.html`, `page.css`, `page.js`,
`verificateur-wasm.js` et `travailleur.js`, elle ne fait aucune requête, ni
pendant ni après une vérification, hormis (révision 0.9) la nouvelle demande
de `travailleur.js`, à la même origine, qui suit un arrêt demandé par
l'utilisateur (EX-18.9) (une requête que le navigateur fait de
lui-même, pour l'icône de l'onglet par exemple, ne porte aucune donnée de
l'utilisateur). Complément du 2026-11-17, décision du porteur (présentation
des écrans) : la page a deux états d'affichage, sombre et clair. Elle s'ouvre
dans celui que le système demande (`prefers-color-scheme` ; sombre à défaut),
et un bouton passe de l'un à l'autre pour la page affichée ; ce choix n'est
pas mémorisé, la page n'employant aucun stockage. L'impression rend en
clair. Tenu par la page et l'hébergeur.

**EX-18.12** **En-têtes.** L'hébergeur sert ces en-têtes, et la page
fonctionne sous eux :

| Réponse | En-tête | Valeur |
|---|---|---|
| `index.html` | `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; worker-src 'self'; connect-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types noortrace-travailleur` |
| `index.html` | `Integrity-Policy` | `blocked-destinations=(script style)` |
| `index.html` | `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| `travailleur.js` | `Content-Security-Policy` | `default-src 'none'; script-src 'wasm-unsafe-eval'` |
| toutes | `Content-Type` | `text/html; charset=utf-8`, `text/css; charset=utf-8`, `text/javascript; charset=utf-8` ou `application/wasm`, selon le fichier |
| toutes | `X-Content-Type-Options` | `nosniff` |
| toutes | `Referrer-Policy` | `no-referrer` |
| toutes | `Cross-Origin-Opener-Policy` | `same-origin` |
| toutes | `Cross-Origin-Resource-Policy` | `same-origin` |
| toutes | `Strict-Transport-Security` | `max-age=31536000` |
| `noortrace-verifier.wasm` | `Content-Disposition` | `attachment` |

Aucune réponse ne porte `Set-Cookie` ni `Access-Control-Allow-Origin`.
`'unsafe-eval'` et `'unsafe-inline'` n'apparaissent dans aucune politique.
`'wasm-unsafe-eval'`, mot-clé de CSP de niveau 3 qui autorise la compilation
de WebAssembly sans autoriser `eval`, n'apparaît que dans la politique du
travailleur, seul à compiler l'artefact : un travailleur dédié créé depuis une
adresse de même origine suit la politique de la réponse qui porte son script,
et non celle du document (annexe B.8) ; un navigateur qui appliquerait au
travailleur la politique du document refuserait la compilation, et la page
afficherait « vérification non faite » (EX-18.9). `connect-src 'none'` vaut
pour le document et, par `default-src 'none'`, pour le travailleur : ni
`fetch`, ni `XMLHttpRequest`, ni `WebSocket`, ni `EventSource`, ni
`sendBeacon` ne partent. Le constructeur `Worker` est un point d'injection des
types de confiance (Trusted Types) : la seule politique admise,
`noortrace-travailleur`, créée une fois par `page.js`, rend l'adresse
`travailleur.js` et refuse toute autre valeur ; la page n'insère jamais de
HTML. Un navigateur qui n'offre pas les types de confiance
(`globalThis.trustedTypes` absent) ignore les deux dernières directives :
`page.js` passe alors au constructeur `Worker` la chaîne constante
`travailleur.js`, écrite dans son texte, et ne construit jamais cette adresse
depuis une donnée ; l'épreuve d'EX-18.13 se fait dans chaque moteur avec ou
sans les types de confiance, selon ce qu'il offre. Que la destination `script` d'`Integrity-Policy` couvre ou non le
chargement du travailleur (destination `worker`) n'a pas été vérifié :
l'épreuve d'EX-18.13 établit que la page fonctionne sous ces en-têtes.
Révision 0.7 : dans Chromium 141, le travailleur se charge sous cet en-tête
sans attribut d'intégrité, et le navigateur écrit, pour la valeur
`(script style)`, « The Integrity-Policy destination 'style' is not
supported. » ; la valeur est gardée, `page.css` étant de toute façon
couvert par son attribut `integrity` (EX-18.6), et la destination `style`
prenant effet dans un navigateur qui la prend en charge. Gecko et WebKit
n'ont pas été essayés. Tenu
par l'hébergeur et le projet.

### 18.7 Épreuves

**EX-18.13** Avant de publier une version de la page, le projet éprouve,
dans un navigateur de chacun des trois moteurs Blink, Gecko et WebKit, en sa
dernière version publiée, avec les en-têtes d'EX-18.12 : (1) l'identité d'EX-18.10 sur chacun des
dossiers de `spec/vecteurs/ct-1/dossiers` et de `spec/vecteurs/ct-6/dossiers`,
avec et sans `spec/vecteurs/ct-6/ancres/ancres-test.json` et
`spec/vecteurs/ct-6/ots/entetes/chaine.json`, en français et en anglais, avec
et sans `--exiger 4,5,8`, chaque dossier donné une fois comme répertoire et
une fois sous chacune des formes d'archive d'EX-18.7, chaque archive
fabriquée, depuis le répertoire parent `<parent>` du dossier `<d>`, par
chacune des recettes suivantes : `zip -X -r d.zip <d>`
et `zip -X -0 -r d.zip <d>` ; `tar --format=ustar -cf d.tar <d>`,
`tar --format=pax -cf d.tar <d>` et `tar --format=gnu -cf d.tar <d>` ;
`tar --format=ustar -C <parent>/<d> -cf d.tar .`, dont les entrées
commencent par `./` ; `tar --format=pax -cf - <d> | gzip -n > d.tar.gz` ;
(2) chaque refus
d'archive d'EX-18.7, dont (révision 0.9) une archive de moins d'un kilooctet
dont un chemin a cent mille composants, refusée en moins d'une seconde ; (3) aucune requête après le chargement (EX-18.11) et
aucune violation de politique signalée par le navigateur (révision 0.7 : un
message qui dit qu'une destination d'`Integrity-Policy` n'est pas prise en
charge n'est pas une violation ; dans Gecko, qui n'offre pas les types de
confiance, l'avertissement qu'il ignore les directives
`require-trusted-types-for` et `trusted-types` (EX-18.12) n'en est pas une,
ni le signalement de la demande de `/favicon.ico` que le navigateur fait de
lui-même, hors de la page, et que `default-src 'none'` bloque avant tout
envoi ; l'épreuve les consigne à part et n'en admet aucun autre) ; (4) le refus d'un
artefact dont un octet est changé (EX-18.5) ; (5) un stockage du navigateur
vide et aucun service worker après une vérification ; (6) la présence des
en-têtes d'EX-18.12. Révision 0.7 : dans WebKit, l'en-tête `Content-Type`
relevé par le moteur ne porte pas son paramètre `charset`, et l'artefact se
compile sous une politique du travailleur sans `'wasm-unsafe-eval'`, de sorte
que le refus de compilation qu'EX-18.12 décrit n'y est pas observable (faits
en B.9). Les résultats sont publiés avec la version ; le plan de
tests y rattache ses cas. Tenu par le projet.

## Annexe A — Vecteurs CT-6

### A.1 Principes

**EX-A.1** Les vecteurs sont sous `spec/vecteurs/ct-6/`, produits par
`scripts/vecteurs/generer-ct6.mjs` (`npm run vecteurs:ct6`) et rejoués à
l'identique : clés, horodatages, numéros de série et nonces fixes. Seul
`registre/capture/` est une entrée capturée une fois sur le réseau de
développement (A.5) ; le générateur la lit et ne la réécrit jamais. Le
générateur efface et réécrit tout le reste de `spec/vecteurs/ct-6/`, sauf
`registre/capture/`, les clés `rfc3161/cles/*.cle.pem` (A.3) et
`confrontation/` (A.8). Il n'efface que les entrées qu'il écrit : une racine
de sortie (`--sortie`) qui porte une autre entrée est refusée, sans rien
effacer.

**EX-A.2** Données de base : le journal `journal-sinistres` des vecteurs de
CT-1, ses trois manifestes
(`spec/vecteurs/ct-1/manifestes/periode-{1,2,3}.json`, `periodHash` respectifs
`0xae22426f25529379efab196ba8b5f73c4729b27d8fca4409a26d803848860914`,
`0xe867be7f64b77e49a9c3066d33aa39cffc5b5a588edec54f99cb2d07ff33bf19`,
`0x5852e3c7f403875b9b634f5e5d7074ea197fc34ecf80e092b9686d8c2dc80594`), et le
dossier `spec/vecteurs/ct-1/dossiers/valide-seq-7/` (période 1). Les vecteurs
de CT-1 ne changent pas.

**EX-A.3** Chaque dossier de `dossiers/` porte un `attendu.json` (étranger au
dossier, ignoré par le vérificateur, CT-1 §11.1) :

| Clé | Contenu |
|---|---|
| `valid` | booléen |
| `target` | identifiant visé (`T-2`, `O-5`, `R-7`, `N-3`…) ou `null` |
| `failed_checks` | liste exacte des vérifications en échec, dans l'ordre D, E, C, M, P, A, K (CT-1 §11.4), puis T, O, R, N par numéro |
| `control_statuses` | `{ "1": …, …, "8": … }`, valeurs `reussi`, `echoue`, `non_execute` |
| `not_executed` | liste `{id, reason}` des vérifications non exécutées, `reason` étant une raison de la table 6.2 (`prerequis_en_echec` pour une dépendance d'une vérification en échec) |
| `warnings` | liste exacte des avertissements (`AV-…`), dans l'ordre de EX-6.15 |
| `anchors` | chemin du fichier d'ancres, relatif au répertoire du dossier, ou `null` (vérification sans ancres) |
| `bitcoin_headers` | chemin du fichier d'en-têtes, relatif, ou `null` |
| `exit_code` | code de retour attendu (section 8) |
| `statement` | `{fr, en}` : l'énoncé attendu dans les deux langues, construit selon la section 6.5 (EX-6.8, EX-6.9) ; `null` pour le code 2 |
| `bound` | `{fr, en}` : la borne attendue (EX-6.12), ou `null` |
| `exit_code_exiger_4` | (révision 0.4) facultatif : code de retour attendu quand le dossier est vérifié avec les mêmes entrées et `--exiger 4` en plus ; absent, le cas n'est pas publié |
| `description` | texte |

Révision 0.4 : un cas qui doit rendre le code 2 porte `valid` = `null`,
`target` = `null`, `failed_checks` = `[]`, `control_statuses` = `null`,
`not_executed` = `[]`, `warnings` = `[]`, `exit_code` = 2, `statement` =
`null`, `bound` = `null` et `error_kind`, le type d'erreur d'EX-8.4 et
d'EX-4.12 (`usage`, `dossier_illisible`, `ancres_inutilisables`,
`entree_illisible`, `taille_depassee`, `erreur_interne`). Les attendus de
CT-1 (CT-1 §11.5) emploient `exit_code` et `error_kind` sous les mêmes noms ;
aucun autre nom (`code`, `code_retour`) n'est employé.

### A.2 Disposition

```text
spec/vecteurs/ct-6/
  INDEX.md                      généré : chaque cas, son attendu, la procédure de capture
  ancres/                       fichiers d'ancres de test (A.6)
  rfc3161/
    cles/                       entrée : clés RSA et certificats de test (A.3)
    jetons/                     jetons DER et leur description (A.3)
    crl/                        CRL de test (A.3)
    attendu.json
  ots/
    entetes/                    chaînes d'en-têtes synthétiques (A.4 ; révision 0.2 : chaine-points.json)
    preuves/                    fichiers .ots (A.4)
    attendu.json
  registre/
    capture/                    entrée : réponses JSON-RPC brutes (A.5)
    periode-1/                  registre.json, certificat-commit.json, validateurs.json dérivés de la capture
    periode-2/                  idem pour la période 2 (sert à R-9)
    periode-1-point/            révision 0.2 : periode-1 plus l'entrée ancre_point_de_controle et son certificat (EX-A.15)
    attendu.json                hachages BFT, racines des reçus, événements décodés
  dossiers/                     dossiers complets (A.7 ; révision 0.2 : dossiers avec points-de-controle.json, EX-A.16)
  confrontation/                programmes et sorties des implémentations tierces (A.8)
```

### A.3 `rfc3161/`

**EX-A.4** `cles/` (entrée, publique, pour les tests seulement) :
`ac-test.cle.pem` et `ac-test.pem` (AC racine RSA 3072, sujet `C=CH,
O=NOORTRACE vecteurs, CN=AC de test CT-6`, `basicConstraints` critique
`CA:TRUE`, `keyUsage` critique `keyCertSign, cRLSign`, validité
2026-01-01T00:00:00Z à 2036-01-01T00:00:00Z) ; `tsa-test.cle.pem` et
`tsa-test.pem` (unité RSA 3072, `CN=TSA de test CT-6`, émise par l'AC,
`keyUsage` critique `digitalSignature`, `extKeyUsage` critique `timeStamping`,
validité 2026-06-01T00:00:00Z à 2027-06-01T00:00:00Z) ; `tsa-expiree.pem`
(même clé, validité 2026-01-01T00:00:00Z à 2026-06-30T23:59:59Z) ;
`tsa-eku-non-critique.pem` (même clé, `extKeyUsage` non critique) ;
`tsa-critique-faux.pem` (même clé, extension `subjectKeyIdentifier` dont
`critical` est encodé à `FALSE`, valeur `DEFAULT` que EX-9.21 refuse) ;
`tsa-cn-utf8-invalide.pem` (même clé, `CN` en `UTF8String` des octets `ff fe`,
UTF-8 invalide, EX-9.4) ; `tsa-sans-cn.pem` (même clé, sujet `C=CH,
O=NOORTRACE vecteurs, unité sans CN`, sans `commonName`). Les clés sont
produites une fois et conservées, pour que les vecteurs ne dépendent d'aucune
génération de clé RSA. Seuls les fichiers `*.cle.pem` sont des entrées ; les
certificats sont réécrits par le générateur.

**EX-A.5** `jetons/` : un jeton par période, `periode-{1,2,3}.der`, sur le
`periodHash` de la période, `genTime` = `period_end` + 5 s (`20261105100005Z`,
`20261105110005Z`, `20261105120005Z`), `serialNumber` = 1, 2, 3, `accuracy` =
1 s, `policy` = `1.3.6.1.4.1.99999.1.1` (OID d'essai de R1 F6.08), `nonce` = 8
premiers octets de
SHA-256(UTF-8(`noortrace/vecteurs/v0/ct-6/nonce-tsa/periode-N`)), `tsa` =
sujet de l'unité, `certificates` = [`tsa-test.pem`], `signingCertificateV2` en
SHA-256, signature `sha256WithRSAEncryption` ; puis les variantes, chacune sur
le `periodHash` de la période 1 :

| Fichier | Altération | Vérification visée |
|---|---|---|
| `t1-octet-en-trop.der` | un octet `00` après le `ContentInfo` | T-1 |
| `t3-message-digest.der` | `genTime` avancé d'une seconde dans `TSTInfo`, `signedAttrs` re-signés, `message-digest` inchangé | T-3 |
| `t4-ess-autre-certificat.der` | `certHash` de `ESSCertIDv2` = SHA-256 de `ac-test.pem`, re-signé | T-4 |
| `t5-sha1.der` | `digestAlgorithm` et signature en SHA-1 | T-5 |
| `t6-signature.der` | dernier octet de la signature inversé | T-6 |
| `t7-tsa-expiree.der` | signé par la même clé, `certificates` = [`tsa-expiree.pem`] | T-7 |
| `t8-eku-non-critique.der` | `certificates` = [`tsa-eku-non-critique.pem`] | T-8 |
| `t9-extension-critique.der` | extension critique d'OID `1.3.6.1.4.1.99999.2` dans `TSTInfo`, re-signé | T-9 |
| `t1-default-explicite.der` | `certificates` = [`tsa-critique-faux.pem`], signé par la même clé | T-1 (EX-9.21) |
| `t1-cn-utf8-invalide.der` | `certificates` = [`tsa-cn-utf8-invalide.pem`], champ `tsa` absent | T-1 (EX-9.4) |
| `periode-1-unite-sans-cn.der` | `certificates` = [`tsa-sans-cn.pem`], `tsa` = son sujet | aucune : jeton valide, `tsu_subject_cn` nul (EX-9.19) |
| `t1-cle-longueur-non-minimale.der` | signé par la même clé, `certificates` = [`tsa-cle-longueur-non-minimale.pem`] : la `RSAPublicKey` du `SubjectPublicKeyInfo` porte une longueur longue non minimale (`30 83 00 01 8a`) (révision 0.5) | T-1 (EX-9.4, EX-9.7) |
| `t1-extension-mal-formee.der` | signé par la même clé, `certificates` = [`tsa-extension-mal-formee.pem`] : la valeur de `keyUsage` est un `INTEGER` (`02 02 07 80`) au lieu d'une `BIT STRING` (révision 0.5) | T-1 (EX-9.7) |

T-2 se teste avec `periode-2.der` dans un dossier de la période 1 ; T-10 avec
`periode-1.der` et l'ancre `ancres-tsa-revoquee.json` (certificat du chemin
révoqué) ou `ancres-unite-epinglee-revoquee.json` (certificat de l'autorité,
une unité épinglée, révoqué par une CRL du fichier d'ancres, EX-9.16) ; le
choix de l'autorité de T-7 avec `ancres-deux-autorites.json` ; T-11 réussie avec
`periode-1.der` et l'ancre `ancres-qualification-declaree.json` (avec
`ancres-test.json`, T-11 est `non_execute`, `ancre_absente`). `crl/` :
`crl-vide.pem` (émise par l'AC, `thisUpdate` 2026-11-06T00:00:00Z) et
`crl-tsa-revoquee.pem` (même instant, `tsa-test.pem` révoqué le
2026-11-05T12:00:00Z pour `keyCompromise`). `attendu.json` donne, par jeton,
`period_hash`, `gen_time`, `serial_number`, les statuts attendus de T-1 à T-11
avec `ancres/ancres-test.json`, et le résultat attendu de `openssl ts -verify
-digest <periodHash> -in <jeton> -token_in -CAfile ac-test.pem
-attime <genTime>`. Attendus établis par R1 : `Verification: OK` pour les
trois jetons valides et `message imprint mismatch` pour un jeton confronté
au `periodHash` d'une autre période (R1 F6.08) ; `certificate has expired`
pour T-7 (R1 F5.14) ; refus d'un `extKeyUsage` non critique pour T-8, selon
le code lu (R1 F5.12). Résultats relevés par la confrontation (A.8, OpenSSL
3.0.13) et inscrits dans `attendu.json` : `Verification: OK` pour `t1`
(l'octet qui suit le `ContentInfo` est ignoré ; `openssl asn1parse` relève
« Error in encoding »), `t5` (OpenSSL n'applique pas la table de EX-9.11),
`t9` (OpenSSL ne refuse pas une extension critique inconnue de `TSTInfo`),
`t1-default-explicite` et `periode-1-unite-sans-cn` ; `digest failure` pour
`t3` ; `ess cert id not found` pour `t4` ; `invalid padding` et `signature
failure` pour `t6` ; `invalid utf8string` pour `t1-cn-utf8-invalide`, qu'OpenSSL
ne lit pas. Révision 0.5 : `Verification: OK` pour `t1-cle-longueur-non-minimale`
(OpenSSL lit la longueur longue non minimale ; `openssl asn1parse -strparse` de
la clé l'imprime `hl=5` pour une valeur de 394 octets, qui tient sur quatre) et
`certificate verify error` pour `t1-extension-mal-formee` (OpenSSL lit le jeton
et imprime la valeur de `keyUsage` sans la décoder, puis
`ossl_x509v3_cache_extensions` marque le certificat invalide à la vérification).

**EX-A.13** (révision 0.2) `jetons/point-periode-1.der` : jeton sur le
`checkpointHash` du **point couvrant** de l'événement seq 7 de la période 1,
pris dans la série `spec/vecteurs/ct-1/points-de-controle/periode-1.json` de
CT-1 révision 0.3 (le point de plus petit `tree_size > 6`, choisi par
`choisirPointCouvrant` de `journal.mjs`, CT-1 §17), `genTime` =
`checkpoint_ts` du point tronqué à la seconde + 2 s, `serialNumber` = 1001,
`accuracy` = 1 s, même politique, `nonce` = 8 premiers octets de
SHA-256(UTF-8(`noortrace/vecteurs/v0/ct-6/nonce-tsa/point-de-controle/periode-1`)),
`certificates` = [`tsa-test.pem`], `signingCertificateV2` en SHA-256 ; variante
`k7-point-signature.der` (dernier octet de la signature inversé, K-7 par T-6).
Le rejeu d'un jeton de la clôture comme jeton du point (K-7 par T-2) emploie
`periode-1.der` tel quel. `attendu.json` donne pour ce jeton `checkpoint_hash`,
`gen_time`, `serial_number`, les statuts de T-1 à T-11 avec
`ancres/ancres-test.json`, et le résultat attendu de `openssl ts -verify
-digest <checkpoint_hash sans 0x> -token_in -in <jeton> -CAfile ac-test.pem
-untrusted tsa-test.pem -attime <genTime>` : `Verification: OK`.

### A.4 `ots/`

**EX-A.6** `entetes/chaine.json` : chaîne synthétique `regtest` de hauteur 990
à 1020, `nVersion` = `0x20000000`, `nBits` = `0x207fffff`, `nTime(990)` =
1793880000 (2026-11-05T12:00:00Z, après la fin des trois périodes) puis +600 s
par bloc, `prev(990)` = 32
octets nuls, `nNonce` = le plus petit entier qui satisfait la preuve de
travail à la cible regtest, `racine(i)` = résultat des opérations de la preuve
attestée en `i` pour 1001, 1002 et 1003 (périodes 1, 2, 3), et
`dSHA(UTF-8("noortrace/vecteurs/v0/ct-6/bitcoin/racine/<i>"))` pour les autres.
Point de contrôle des ancres de test : hauteur 1000, profondeur minimale 6.
Variantes : `chaine-sans-travail.json` (le `nNonce` de 1010 remplacé par une
valeur qui ne satisfait pas la cible, chaînage refait au-dessus) ;
`chaine-courte.json` (990 à 1003) ; `chaine-depuis-1001.json` (les en-têtes
1001 à 1020 de `chaine.json`, sans la hauteur 1000 du point de contrôle :
O-5 `non_execute`, `ancre_absente`, EX-10.9 règle 3).

**EX-A.7** `preuves/periode-{1,2,3}.ots` : empreinte = `periodHash` ;
opérations `f0` (16 octets =
SHA-256(UTF-8(`noortrace/vecteurs/v0/ct-6/ots/nonce/periode-N`)) tronqué à
16), `08`, puis un chemin `f0`/`f1`/`08` qui imite l'agrégation d'un
calendrier et la transaction Bitcoin, et une attestation Bitcoin à la hauteur
1000 + N ; seules `f0`, `f1`, `08` sont employées. Variantes, sur la période 1
: `o1-octet-en-trop.ots` (un octet après l'arbre, O-1),
`o3-resultat-trop-long.ots` (branche supplémentaire `f0` d'un argument de 4096
octets, O-3), `o4-mauvaise-hauteur.ots` (attestation à 1002, O-4),
`o7-en-attente.ots` (seulement une attestation en attente d'URI
`https://alice.btc.calendar.opentimestamps.org`, O-7), `deux-attestations.ots`
(attestations à 1001 et 1002, AV-O-1), `o1-attestation-en-double.ots`
(révision 0.5 : l'attestation à 1001 écrite deux fois sous le même nœud,
forme non canonique, O-1, raison `doublon` ; `python-opentimestamps` la relit
sans refus mais en écrasant le doublon, et sa resérialisation diffère du
fichier : `attendu.json` le note `acceptee_en_ecrasant`), `attente-uri-vide.ots` (à côté de la
branche attestée à 1001, une attestation en attente d'URI vide, que la
bibliothèque de référence admet : O-1 réussie, AV-O-2) et
`branche-hors-profil.ots` (à côté de la branche attestée à 1001, une branche
`03` (RIPEMD-160) finie par une attestation Bitcoin à 1003, non exécutée :
O-3 réussie, AV-O-2, EX-10.7). La variante O-2 est `periode-2.ots`
dans un dossier de la période 1 ; O-5 et O-6 se testent par les fichiers
d'en-têtes.

**EX-A.14** (révision 0.2) `preuves/point-periode-1.ots` : empreinte =
`checkpointHash` du point couvrant d'EX-A.13, nonce `f0` de 16 octets =
SHA-256(UTF-8(`noortrace/vecteurs/v0/ct-6/ots/nonce/point-de-controle/periode-1`))
tronqué, puis le même chemin `f0`/`f1`/`08` que les preuves des périodes, et
une attestation Bitcoin à la hauteur **1004** ;
`preuves/point-periode-1-en-attente.ots` : la même empreinte avec une seule
attestation en attente d'URI `https://alice.btc.calendar.opentimestamps.org`
(K-9 `non_execute`, O-7). `entetes/chaine-points.json` : la chaîne `chaine.json`
dont les en-têtes 990 à 1003 sont identiques octet pour octet, `racine(1004)`
égale au résultat des opérations de `point-periode-1.ots`, et les en-têtes
1004 à 1020 recalculés (`nNonce` minimal à la cible `regtest`, chaînage) ;
`chaine.json` ne change pas, et tout dossier qui porte la partie avec une
preuve `.ots` se vérifie avec `chaine-points.json` (`attendu.bitcoin_headers`).
Le rejeu de la preuve de la clôture comme preuve du point (K-9 par O-2)
emploie `periode-1.ots` tel quel.

### A.5 `registre/capture/` : capture unique

**EX-A.8** Procédure, exécutée une fois sur le réseau de développement (`bash
chain/scripts/dev-net.sh start`, contrats de `deployments/noorcore.json`), par
`scripts/vecteurs/capturer-ct6.mjs`, puis `dev-net.sh stop` :

1. amorcer l'organisation `assureur-demo` (`org_id` de CT-1 §13) avec un
   `CuratorSet` des comptes Hardhat 1 à 3 au seuil de 2 ;
2. inscrire `rec-test-01` sous la clé de chaîne `0xaa2a59656361352e96ef2eed355316ef8b29dab7`,
   `rec-test-02` sous `0x510d7d0f5afbd9129abb1a899aff5f9246dd9c49`, et une clé
   étrangère au dossier, `rec-test-03` (graine
   SHA-256(UTF-8(`noortrace/vecteurs/v0/cle-enregistreur/rec-test-03`)), clé
   publique `0x7fcebb9e8efd62d13a17c830ad33739c1de7fe9f1458701cb739ae15e9e62cd6`),
   sous `0xe2bdcef6264103ab6c88fa3c1b5a2ceacd995b22`, pour le journal
   `journal-sinistres` ; les clés privées de chaîne sont
   SHA-256(UTF-8(`noortrace/vecteurs/v0/cle-chaine/rec-test-0N`)) ;
3. ancrer la période 1 puis la période 2 (`anchor`, émetteur : la clé de chaîne
   de `rec-test-02`, qui signe les deux manifestes) ;
4. soumettre la période 1 puis la période 2 (`submitPeriod`, approbateurs 1 et
   2) ; les transactions sont relayées par le compte Hardhat 0 ;
5. pour chaque transaction, dès son reçu : `eth_getBlockByNumber(h, false)`,
   `eth_getTransactionReceipt` de chaque transaction du bloc,
   `noor_getCommitCertificate(h)` (EX-13.8), écrits tels que reçus dans
   `bloc-<h>.json`, `recu-<hash>.json`, `certificat-<h>.json` ; plus
   `validators.json` (copie de `chain/runtime/validators.json`) et
   `capture.json` (date, commit de noorchain-core et correctif appliqué,
   `chainId`, adresses des contrats, transactions avec leur rôle et leur bloc).

La capture est une entrée : on ne la recapture que si elle doit changer.
Recapturer exige une chaîne où ni ces empreintes ni ces `periodHash` ne sont
déjà enregistrés (`AttestationRegistry` refuse une empreinte déjà ancrée,
`PeriodRegistry` un `periodHash` déjà connu de l'organisation) : un réseau
neuf dans un répertoire d'exécution vide (`NOORTRACE_RUNTIME_DIR`, réseau
principal de développement arrêté, mêmes ports), avec déploiement des
contrats, `deployments/noorcore.json` sauvegardé avant et restauré après.

**EX-A.9** Les horodatages des blocs capturés sont ceux de la capture
(octobre 2026), antérieurs aux dates fictives des manifestes de CT-1 (novembre
2026). Aucune vérification ne compare l'heure déclarée d'un bloc à
`generated_at` (EX-11.18) : cette incohérence des vecteurs est sans effet et
documentée dans `INDEX.md`. Complément du 2026-12-28 : `registre/capture-post-quantique/` s'ajoute à cette capture sans la remplacer ni être lu d'aucun générateur ; il porte les pièces réelles d'un parcours TE-4 joué sur une chaîne noorchain 2.1 (consensus `noor/v2/bft` à deux signatures, EX-11.7 et EX-11.8 ; double signature des transactions exigée, CT-4 EX-8.15) : un dossier, son fichier d'ancres, les captures de l'outil, la genèse et `attendu.json` (code 3, `incomplet`, contrôle 8 réussi, R-1 à R-10 réussies, mêmes attendus pour les deux implémentations) ; sa procédure et ses limites sont dans son `CAPTURE.md`.

**EX-A.15** (révision 0.2) Complément de capture, exécuté une fois selon la
procédure d'EX-A.8 sur le même réseau de développement (contrats de
`deployments/noorcore.json`, `dev-net.sh start`, puis `stop`), sans recapturer
les sept blocs existants : l'ancre du point couvrant d'EX-A.13 par
`AttestationRegistry.anchor(keccak256(org_id ‖ journal_id ‖ checkpointHash),
docType 0x72c4…2178)`, émise par la clé de chaîne de la clé qui a signé le
point (`rec-test-01`, `0xaa2a59656361352e96ef2eed355316ef8b29dab7`, inscrite au
bloc 16648), puis, dès le reçu, `eth_getBlockByNumber(h, false)`,
`eth_getTransactionReceipt` de chaque transaction du bloc et
`noor_getCommitCertificate(h)` (EX-13.8), écrits dans `bloc-<h>.json`,
`recu-<hash>.json`, `certificat-<h>.json`, et une entrée dans la liste
`points_de_controle` de `capture.json` (rôle `ancre_point_de_controle`,
empreinte, bloc), distincte de `transactions`, que lit le générateur de
CT-4 et qui ne change donc pas ; le complément est décrit sous la clé
`complements`. L'empreinte
du point n'ayant jamais été ancrée, `AttestationRegistry` l'accepte sur le
réseau existant : aucun réseau neuf n'est nécessaire, mais la série de CT-1
doit être figée avant la capture (son `checkpointHash` est l'entrée). Le jeu de
validateurs est celui de `validators.json` ; si le réseau a changé de jeu
depuis la capture du 2026-10-22, `ancres-test.json` reçoit un second jeu par
hauteurs (12.2), ce qu'`INDEX.md` dit. `registre/periode-1-point/` reçoit
`registre.json` (les quatre entrées de `periode-1/` plus l'entrée
`ancre_point_de_controle`) et `certificat-commit.json` (cinq certificats)
dérivés de la capture ; `attendu.json` du registre reçoit le hachage BFT, la
racine des reçus et le journal `Anchored` décodé du nouveau bloc.

### A.6 `ancres/`

**EX-A.10**

| Fichier | Contenu |
|---|---|
| `ancres-test.json` | autorité `ac-test.pem` (politique d'essai admise, `qualified` = `null` : aucun statut qualifié déclaré), `crl-vide.pem` ; `bitcoin` `regtest`, point de contrôle 1000 et son hachage, profondeur 6 ; `registry` : `chain_id`, adresses et jeu de validateurs de `capture.json` et `validators.json` ; `recorders` : `rec-test-01` et `rec-test-02` avec leurs clés de chaîne |
| `ancres-qualification-declaree.json` | idem, `qualified` = `{framework: "eidas", valid_from: "2026-01-01T00:00:00.000Z", valid_to: null, source: "déclaration de test, sans valeur"}` |
| `ancres-tsa-revoquee.json` | idem, `crl-tsa-revoquee.pem` à la place de `crl-vide.pem` |
| `ancres-autre-chaine.json` | idem, `chain_id` = `noortrace-9999-test` |
| `ancres-autre-registre.json` | idem, `period_registry` = adresse d'`AttestationRegistry` |
| `ancres-cle-enregistreur-autre.json` | idem, `public_key` de `rec-test-01` remplacée par celle de `rec-test-02` |
| `ancres-cle-chaine-autre.json` | idem, `chain_key` de `rec-test-02` remplacée par celle de `rec-test-01` |
| `ancres-sans-enregistreurs.json` | idem, `recorders` vide : N-3 et N-4 ne figurent pas, les clés ne sont confirmées que par le registre (provenance `registre`) |
| `ancres-enregistreur-01-seul.json` | idem, `recorders` réduit à `rec-test-01` (provenance `mixte` avec les parties de `valide-provenance-mixte`) |
| `ancres-deux-jeux.json` | idem, `validator_sets` scindé en deux jeux de mêmes validateurs : hauteurs 1 à 16660 (bloc de l'ancre de la période 1), puis 16661 et suivantes |
| `ancres-unite-epinglee-revoquee.json` | idem, `tsa_authorities` réduit à l'unité `tsa-test.pem` épinglée (nom « Unité TSA épinglée de test CT-6 »), `crl-tsa-revoquee.pem` |
| `ancres-deux-autorites.json` | idem, `tsa_authorities` = l'unité `tsa-test.pem` épinglée (statut qualifié déclaré comme dans `ancres-qualification-declaree.json`), puis `ac-test.pem` ; `crl-vide.pem` |

### A.7 `dossiers/`

**EX-A.11** `valide-seq-7-complet/` est le dossier `valide-seq-7` de CT-1, ses
sept premières parties inchangées, complété de `jeton-rfc3161.der`
(`periode-1.der`), `preuve.ots` (`periode-1.ots`), `registre.json`,
`certificat-commit.json` et `validateurs.json` de `registre/periode-1/`
(entrées : inscriptions de `rec-test-01` et `rec-test-02`, ancre et clôture de
la période 1), `dossier.json` recalculé (les douze parties présentes,
`generated_at` inchangé), écrit comme CT-1 §11.1 l'indique
(`JSON.stringify(objet, null, 2)` suivi d'un saut de ligne). Chaque autre
dossier en est une copie dont une seule chose change, sauf les deux dossiers
de décision, construits à part (dernières lignes de la table). Complément du
2026-11-23 (EX-6.26) : chaque dossier de `dossiers/` porte une clé de CT-1
§13 ou un compte Hardhat ; `valid` dit qu'aucune vérification n'a échoué,
et `exit_code` vaut 3 pour tout dossier `valid`, 1 sinon ; les noms
`valide-*` ne changent pas, puisqu'ils disent `valid`, non le code. Le code 0
n'est éprouvé que par un dossier que l'essai construit au moment de son
exécution (`test/verificateur.test.js`), avec des clés d'enregistreur, des
comptes d'approbateur et une autorité d'horodatage tirés au hasard par les
bibliothèques des générateurs, jamais écrits dans le dépôt ; le même dossier
dont une seule pièce est remplacée par une pièce d'essai rend le code 3 :

| Dossier | Changement | `failed_checks` | Remarque |
|---|---|---|---|
| `valide-seq-7-complet/` | — | aucun | ancres `ancres-test.json`, en-têtes `chaine.json` ; les huit contrôles réussissent ; T-11 `non_execute` (`ancre_absente`), l'énoncé ne dit pas « qualifié » ; avertissements : `AV-O-3` (complément du 2026-11-19 : et ceux de pièce d'essai, 8.6) |
| `valide-seq-7-complet-sans-ancres/` | aucun ; vérifié sans ancres, avec `chaine.json` | aucun | contrôles 4, 5, 8 `non_execute` (`ancre_absente`) ; N-3 et N-4 absentes du rapport (EX-5.6) ; pas d'`AV-O-3` (complément du 2026-11-19 : `AV-N-1` et `AV-N-2`, clés et approbateurs d'essai) |
| `valide-seq-7-complet-sans-entetes/` | aucun ; vérifié avec `ancres-test.json`, sans fichier d'en-têtes | aucun | contrôle 5 `non_execute` (`partie_absente`, EX-4.5) |
| `valide-t11-qualification-declaree/` | ancres `ancres-qualification-declaree.json` | aucun | T-11 réussie ; l'énoncé dit « horodatage qualifié eIDAS selon le réviseur (déclaration de test, sans valeur) » |
| `invalide-t1-octet-en-trop/` | jeton `t1-octet-en-trop.der` | T-1 | |
| `invalide-t2-jeton-autre-manifeste/` | jeton `periode-2.der` | T-2 | |
| `invalide-t3-message-digest/` | jeton `t3-message-digest.der` | T-3 | |
| `invalide-t4-ess-autre-certificat/` | jeton `t4-ess-autre-certificat.der` | T-4 | |
| `invalide-t5-sha1/` | jeton `t5-sha1.der` | T-5 | |
| `invalide-t6-signature/` | jeton `t6-signature.der` | T-6 | |
| `invalide-t7-tsa-expiree/` | jeton `t7-tsa-expiree.der` | T-7 | |
| `invalide-t8-eku-non-critique/` | jeton `t8-eku-non-critique.der` | T-8 | |
| `invalide-t9-extension-critique/` | jeton `t9-extension-critique.der` | T-9 | |
| `invalide-t10-tsa-revoquee/` | ancres `ancres-tsa-revoquee.json` | T-10 | |
| `invalide-o1-octet-en-trop/` | preuve `o1-octet-en-trop.ots` | O-1 | |
| `invalide-o2-preuve-autre-manifeste/` | preuve `periode-2.ots` | O-2 | |
| `invalide-o3-resultat-trop-long/` | preuve `o3-resultat-trop-long.ots` | O-3 | |
| `invalide-o4-mauvaise-hauteur/` | preuve `o4-mauvaise-hauteur.ots` | O-4 | |
| `invalide-o5-chaine-sans-travail/` | en-têtes `chaine-sans-travail.json` | O-5 | |
| `non-execute-o6-profondeur/` | en-têtes `chaine-courte.json` | aucun | contrôle 5 `non_execute` (`ancre_absente`) ; dossier valide |
| `non-execute-o7-en-attente/` | preuve `o7-en-attente.ots` | aucun | contrôle 5 `non_execute` (`partie_absente`) ; dossier valide ; `AV-O-2` |
| `valide-deux-attestations/` | preuve `deux-attestations.ots` | aucun | `AV-O-1` |
| `invalide-r1-sans-ancre/` | entrée `ancre` retirée de `registre.json` | R-1 | |
| `invalide-r2-jeu-substitue/` | certificats re-signés (mêmes corps, même `blockHash`) par quatre validateurs `v1` à `v4` de clés privées SHA-256(UTF-8(`noortrace/vecteurs/v0/ct-6/validateur-substitue/vN`)), `validateurs.json` déclarant ce jeu | R-2 | R-3 réussie, R-5 et N-4 `non_execute` (`prerequis_en_echec`, EX-12.5) |
| `invalide-r3-validateurs-declares/` | clé de `v4` remplacée, dans `validateurs.json`, par celle du `v1` substitué | R-3 | |
| `invalide-r4-autre-chaine/` | ancres `ancres-autre-chaine.json` | R-4 | |
| `invalide-r5-quorum/` | une ligne de precommit retirée du certificat de la clôture, qui en avait le quorum exact | R-5 | si la capture donne plus que le quorum, retirer jusqu'à passer sous le quorum |
| `invalide-r6-entete-modifie/` | `timestamp` + 1 dans `block` de l'entrée `cloture` | R-6 | |
| `invalide-r7-recu-falsifie/` | `topics[2]` (`periodHash`) du journal de la clôture remplacé par `0x11…11` | R-7 | |
| `invalide-r8-autre-contrat/` | ancres `ancres-autre-registre.json` | R-8 | |
| `invalide-r9-cloture-autre-periode/` | entrées `cloture` et `ancre` et leurs certificats pris dans `registre/periode-2/` | R-9 | |
| `invalide-r10-inscription-cle-inconnue/` | entrée `inscription` de `rec-test-03` et certificat de son bloc ajoutés | R-10 | |
| `invalide-n3-cle-enregistreur/` | ancres `ancres-cle-enregistreur-autre.json` | N-3 | contrôle 6 `echoue` |
| `invalide-n4-cle-chaine/` | ancres `ancres-cle-chaine-autre.json` | N-4 | contrôle 8 `echoue` |
| `invalide-t1-default-explicite/` | jeton `t1-default-explicite.der` | T-1 | valeur `DEFAULT` encodée dans le certificat de l'unité (EX-9.21) |
| `invalide-t1-cn-utf8-invalide/` | jeton `t1-cn-utf8-invalide.der` | T-1 | `UTF8String` invalide dans le sujet de l'unité (EX-9.4) |
| `invalide-t10-unite-epinglee-revoquee/` | ancres `ancres-unite-epinglee-revoquee.json` | T-10 | certificat de l'autorité (l'unité épinglée) révoqué par la CRL du fichier d'ancres (EX-9.16) |
| `valide-t7-deux-autorites/` | ancres `ancres-deux-autorites.json` | aucun | T-7 retient la première autorité, l'unité épinglée, par l'identité (EX-9.13) ; T-11 réussie ; l'énoncé nomme « Unité TSA épinglée de test CT-6 » |
| `valide-unite-sans-cn/` | jeton `periode-1-unite-sans-cn.der` | aucun | `tsu_subject_cn` nul ; l'énoncé nomme l'unité par le SHA-256 de son certificat (EX-9.20) |
| `valide-attente-uri-vide/` | preuve `attente-uri-vide.ots` | aucun | `AV-O-2` |
| `valide-o3-branche-hors-profil/` | preuve `branche-hors-profil.ots` | aucun | O-3 réussie ; `AV-O-2` (EX-10.7) |
| `non-execute-o5-point-de-controle-hors-entetes/` | en-têtes `chaine-depuis-1001.json` | aucun | O-5 `non_execute` (`ancre_absente`, EX-10.9), contrôle 5 `non_execute` ; pas d'`AV-O-3` ; dossier valide |
| `invalide-p1-manifeste-membre-en-trop/` | membre `extra` ajouté à `manifeste.json`, `dossier.json` réindexé | P-1, P-5 | T-2, O-2, R-9 et R-10 `non_execute` (`prerequis_en_echec`), les autres T-, O- et R- exécutées (EX-5.4) ; contrôles 4, 5 et 8 `non_execute` |
| `valide-sans-inscription/` | parties du registre de `registre/variantes/valide-sans-inscription/` (inscriptions retirées) | aucun | R-10 `non_execute` (`partie_absente`) ; `AV-R-1` |
| `valide-ligne-non-canonique/` | parties du registre de `registre/variantes/valide-ligne-non-canonique/` (membre `Domain` dans une ligne de precommit, que le décodeur du nœud accepte) | aucun | `AV-R-2` |
| `valide-provenance-registre/` | ancres `ancres-sans-enregistreurs.json` | aucun | N-3 et N-4 absentes ; les deux clés confirmées par R-10, provenance `registre` (EX-6.8) |
| `valide-provenance-mixte/` | parties du registre de `registre/variantes/valide-provenance-mixte/` (inscription de `rec-test-01` retirée), ancres `ancres-enregistreur-01-seul.json` | aucun | révision 0.9 : `ancres-enregistreur-01-seul.json` ne porte pas `rec-test-02`, clé du manifeste : N-3 et le contrôle 6 sont non exécutés (`ancre_absente`, EX-12.4) ; `rec-test-01` déclarée par le dossier, `rec-test-02` inscrite au registre : provenance `mixte`, écrite clé par clé (EX-6.8) ; N-4 absente |
| `valide-deux-jeux-validateurs/` | ancres `ancres-deux-jeux.json` | aucun | proposition de l'énoncé en deux groupes de blocs (EX-11.22) |
| `valide-decision-refusee/` | construit à part par `scripts/vecteurs/ct6/decisions.mjs` : dossier de la décision (seq 6) d'une variante du journal de CT-1 où la décision du ticket `apr-2201` est un refus signé par les comptes Hardhat 1 et 2 ; cinq parties réservées absentes ; vérifié sans ancres | aucun | contrôles 4, 5 et 8 `non_execute` (`hors_perimetre_version`) ; F3 « porte le refus de la demande … » (EX-6.8 ; complément du 2026-11-16) |
| `valide-decision-expiree/` | idem, décision `expire` sans approbateur ni signature | aucun | idem ; F3 « porte une demande d'approbation expirée sans signature » ; `facts.approval.approvers` vide |

Sauf mention, l'ancre est `ancres-test.json` et les en-têtes `chaine.json` ;
tout dossier où O-5 est exécutée porte `AV-O-3` (réseau `regtest`), dans
l'ordre de EX-6.15. Complément du 2026-11-19 : tout dossier porte en outre,
sans que la table le répète, les avertissements de pièce d'essai d'EX-6.24
que ses entrées appellent : `AV-T-5` quand le contrôle 4 ou K-7 réussit
(toutes les autorités des fichiers d'ancres des vecteurs sont des certificats
d'essai), `AV-R-4` quand le contrôle 8 réussit (`noortrace-2124-dev`),
`AV-N-1` pour les clés de CT-1 §13 et la clé de chaîne de N-4, `AV-N-2` pour
les comptes Hardhat ; l'`attendu.json` de chaque dossier les liste, et le
générateur les pose par construction d'après ses entrées. Les vérifications qui dépendent d'une
vérification en échec sont listées dans `not_executed` avec la raison
`prerequis_en_echec`. Les dossiers de CT-1 (`spec/vecteurs/ct-1/dossiers/`,
quarante en version 0.1 de cette spécification, quatre-vingt-dix-sept depuis
la révision 0.5 de CT-1) gardent leur code de retour et leur liste de contrôles en échec sans ancres,
comme la CI les vérifie ; avec `ancres-test.json`, leur liste ne change pas
non plus, ce que les tests vérifient. Leurs cinq parties réservées sont
absentes. Leurs `cles.json` ne portent sous `rec-test-01` et `rec-test-02`
que les clés de CT-1 §13, qui sont celles d'`ancres-test.json`, sauf
`invalide-cles-key-id-double`, dont la seconde entrée `rec-test-01` porte une
autre clé. Dans ce dossier comme dans `invalide-cles-autre-journal`, E-8
échoue, et N-3 est non exécutée, raison `prerequis_en_echec` (EX-12.4) : elle
s'ajoute à `blocking_unexecuted`, non à `failed_checks`. Ailleurs, N-3 est
réussie, ou absente du rapport (`invalide-nombre-non-entier`,
`invalide-partie-nulle`).

**EX-A.16** (révision 0.2) Dossiers avec la partie `points-de-controle.json`.
Chacun est `valide-seq-7-complet` dont l'index passe à treize parties
(`generated_at` inchangé, SHA-256 recalculés, écriture de CT-1 §11.1) et dont
la treizième partie est construite depuis le point couvrant d'EX-A.13, la
preuve de cohérence `PROOF(tree_size, D[9])` recalculée depuis les feuilles de
la période 1 (CT-1 §10.7) et les ancres dites ; sauf mention, ancres
`ancres-test.json`, en-têtes `chaine-points.json`, parties du registre de
`registre/periode-1-point/` quand la référence au registre est non nulle,
celles de `periode-1/` sinon. Deux dossiers font exception au point couvrant :
`valide-point-de-controle-point-contresigne/` et
`valide-point-de-controle-point-de-cloture/` portent un point plus tardif de la
série, avec un jeton de la TSA de test sur son `checkpoint_hash` construit par
le générateur (absent de `rfc3161/jetons`). Les cinquante dossiers antérieurs ne
changent pas (EX-6.18).

| Dossier | Partie | `failed_checks` | Remarque |
|---|---|---|---|
| `valide-point-de-controle-complet/` | jeton `point-periode-1.der`, preuve `point-periode-1.ots`, référence au registre et entrée `ancre_point_de_controle` | aucun | K-1 à K-9 et R-11 réussies ; FK avec ses trois clauses ; `facts.checkpoint` complet (`inclusion` `prouvee`) ; AV-O-3 deux fois (O-5, K-9) |
| `valide-point-de-controle-jeton-seul/` | jeton seul, `registry` et `ots` nuls ; parties du registre de `periode-1/` | aucun | K-8, K-9 `non_execute` (`partie_absente`) ; FK avec la clause jeton seule ; F7 absent (contrôles réussis) |
| `valide-point-de-controle-point-contresigne/` | point de 09:35:00.000Z (`tree_size` 8), celui que CT-5 contresigne à l'échéance D_7 ; jeton de la TSA de test sur son `checkpoint_hash` (`genTime` 09:35:02Z, numéro de série 1002) ; `registry` et `ots` nuls ; parties du registre de `periode-1/` | aucun | point retenu par EX-13.18 et CT-5 EX-10.2 (AN-51) plutôt que le point de 09:32, de même `tree_size` et ancré au registre seul ; K-1 à K-7 réussies ; K-8, K-9 `non_execute` (`partie_absente`) ; FK avec la clause jeton seule (« horodaté au plus tard le 2026-11-05T09:35:03Z ») |
| `valide-point-de-controle-point-de-cloture/` | point de clôture (10:00:00.300Z, `tree_size` 9 = `count`) ; jeton de la TSA de test (`genTime` 10:00:02Z, numéro de série 1003) ; `registry` et `ots` nuls ; parties du registre de `periode-1/` | aucun | preuve de cohérence de 9 vers 9, chemin vide (CT-1 §10.7) ; K-6 `non_execute` (`piece_hors_dossier` : seq 9 hors du dossier) ; K-8, K-9 `non_execute` (`partie_absente`) ; FK avec la clause jeton seule |
| `valide-point-de-controle-sans-ancre/` | trois ancres nulles | aucun | K-7 à K-9 `non_execute` (`partie_absente`) ; pas de FK ; `facts.checkpoint` non nul à `timestamp`, `bitcoin`, `registry` nuls ; énoncé égal à celui de `valide-seq-7-complet` |
| `valide-point-de-controle-declare-absent/` | treize parties, la treizième absente avec la raison « aucun point de contrôle » | aucun | aucune K- au rapport ; `absent_parts` la porte ; énoncé, statuts et borne égaux à ceux de `valide-seq-7-complet` (EX-6.18) |
| `valide-point-de-controle-sans-ancres-reviseur/` | comme `complet` ; vérifié sans fichier d'ancres, avec `chaine-points.json` | aucun | K-7, K-8, K-9 `non_execute` (`ancre_absente`) ; contrôles 4, 5, 8 `non_execute` comme dans `valide-seq-7-complet-sans-ancres` ; pas de FK ; les K- ne changent aucun statut (EX-5.8) |
| `valide-point-de-controle-reference-declarative/` | comme `complet`, parties du registre de `periode-1/` (sans l'entrée du point) | aucun | K-8 réussie, `inclusion` `declarative`, AV-K-1 ; R-11 `non_execute` (`partie_absente`) ; FK sans clause registre |
| `valide-point-de-controle-ots-en-attente/` | preuve `point-periode-1-en-attente.ots`, jeton et registre comme `complet` | aucun | K-9 `non_execute` (`partie_absente`, O-7) ; AV-O-2 (K-9) ; FK sans clause Bitcoin |
| `invalide-k1-partie-inexploitable/` | `points-de-controle.json` réduit au littéral `null`, index recalculé | K-1 | K-2 à K-9 `non_execute` (`prerequis_en_echec`), dans `blocking_unexecuted` ; contrôle 3 `echoue` |
| `invalide-k1-double-defaut/` | partie de `complet` avec un membre `extra` hors du schéma et un chemin de cohérence tronqué (dernier nœud retiré), index recalculé | K-1 | K-2 à K-9 `non_execute` (`prerequis_en_echec`), dans `blocking_unexecuted` : le chemin tronqué n'est pas examiné et K-5 n'est pas en échec (EX-5.9) ; contrôle 3 `echoue` |
| `invalide-k7-jeton-autre-empreinte/` | jeton `periode-1.der` (celui de la clôture) embarqué comme jeton du point | K-7 | T-2 du point en échec ; contrôle 4 `echoue` ; les T- de la clôture restent réussies |
| `invalide-k7-jeton-signature/` | jeton `k7-point-signature.der` | K-7 | T-6 du point en échec ; contrôle 4 `echoue` |
| `invalide-k7-base64-non-canonique/` | `token` dont le dernier caractère utile porte des bits de bourrage non nuls (même longueur, même remplissage, décodage non canonique) | K-7 | K-1 réussie (motif du schéma respecté) ; K-7 `echoue`, jeton inexploitable (EX-4.14) |
| `invalide-k8-empreinte/` | `anchors.registry.fingerprint` remplacée par `0x11…11` | K-8 | contrôle 8 `echoue` ; R-11 réussie (l'entrée est authentique et son `topics[1]` égale le recalcul : seule la référence de la partie est fausse) |
| `invalide-k8-contrat/` | `anchors.registry.contract` = adresse de `PeriodRegistry` | K-8 | contrôle 8 `echoue` ; R-11 réussie (l'entrée, elle, est émise par `AttestationRegistry`) |
| `invalide-k9-preuve-autre-empreinte/` | preuve `periode-1.ots` (celle de la clôture) embarquée comme preuve du point | K-9 | O-2 du point en échec ; contrôle 5 `echoue` |
| `invalide-r11-ancre-de-periode/` | l'entrée `ancre` de la période 1 (bloc 16660) dupliquée sous le rôle `ancre_point_de_controle` ; `anchors.registry` de la partie porte l'empreinte et le `docType` du point mais désigne ce bloc et cette transaction | R-11 | règle 1 : `docType` de période ; règle 2 : `topics[1]` ≠ empreinte du point ; R-6, R-7 réussies (bloc authentique) ; K-8 réussie ; contrôle 8 `echoue` |

Les dossiers `invalide-k1…` à `invalide-k6…` de K-1 à K-6 sont ceux de CT-1
§11.5 (`spec/vecteurs/ct-1`), que le vérificateur de CT-6 rejoue avec les
mêmes `controles_en_echec` (V-7). Chaque dossier ci-dessus porte un
`attendu.json` d'EX-A.3, dont `statement` contient FK quand la table le dit.

### A.8 Confrontation par des implémentations tierces

**EX-A.12** `confrontation/` porte les programmes et leurs sorties, publiées
(`sorties/*.txt`), qui recalculent les vecteurs sans le code du dépôt ; chaque
sous-répertoire a son `LISEZMOI.md` (commande, versions, limites de l'outil) :

| Famille | Programme et sortie | Outil tiers | Ce qu'il confirme |
|---|---|---|---|
| `rfc3161/` | `confrontation/rfc3161/confronter_rfc3161.py`, `sorties/rfc3161.txt` | OpenSSL 3.0.13 : `ts -verify … -token_in -attime <genTime>`, `ts -reply -text`, `cms -verify` et `-cmsout -print`, `asn1parse`, `x509`, `crl`, `verify -partial_chain`, `verify -crl_check` | SHA-256 des clés, certificats, CRL et jetons ; champs de `TSTInfo` ; statut de T-1 à T-10 cas par cas (T-5 et T-11 hors outil) ; faits de EX-9.19 ; résultats d'`openssl ts -verify` inscrits dans `attendu.json` (A.3) |
| `ots/` | `confrontation/ots/confronter_ots.py`, `sorties/ots.txt` | `python-opentimestamps` 0.4.5 (paquet PyPI `opentimestamps`, LGPL-3.0 ou ultérieure, R2-F59) et `python-bitcoinlib` 0.12.2, installés par `pip` dans un environnement virtuel et employés hors ligne (`DetachedTimestampFile.deserialize`, `serialize`, `verify_against_blockheader`, `CheckProofOfWork`) | lecture des `.ots`, résultat des opérations égal aux octets 36 à 67 des en-têtes ; rejet de `o1` et `o3` (R2-F67) ; relecture en écrasant de `o1-attestation-en-double` (resérialisation différente du fichier : forme non canonique, révision 0.5) ; statut de O-1 à O-7, du contrôle 5, avertissements et faits, cas par cas |
| `registre/` | `confrontation/registre/main.go`, `sorties/registre.txt` | go-ethereum v1.17.0 (version que noorchain-core épingle) : `types.DeriveSha`, `abi` ; `node.BFTBlockHash` et `consensus.VerifyEnvelope` de noorcore, dont le module est employé en lecture seule, sur une copie locale de noorchain-core | hachages BFT, racines des reçus, journaux décodés, enveloppes des certificats ; statut de R-1 à R-10 et N-4 de chaque jeu de parties et de chaque variante |
| certificats | `sorties/registre-certificats.txt` | `scripts/verify/certificat-commit.mjs --chaine noortrace-2124-dev` | chaque certificat capturé, contre `validators.json` |

Une limite d'un outil (une vérification qu'il ne fait pas, ou une lecture
plus permissive que CT-6) n'est pas une discordance, ni un refus de l'outil
sur une forme que CT-6 ne contrôle pas en version 0 (EX-9.6 ; révision
0.9) : `openssl ts -verify` refuse au décodage le témoin
`jetons/integer-non-minimal.der` (`SignedData.version` codé `02 02 00 03` :
« c2i_ibuf:illegal padding »), que CT-6 admet ; la confrontation l'exclut
avec ce motif, et son `presumed_result` le dit. De même, `openssl crl` refuse
de lire la CRL `crl/crl-tsa-revoquee-serie-non-minimale.pem` (numéro de série
révoqué codé `02 02 00 02`), que CT-6 lit (EX-9.6) : la confrontation calcule
son SHA-256 sur le DER qu'`openssl asn1parse` décode du PEM et nomme ce refus
comme une limite (étape 8, régénération des vecteurs). Une limite est décrite dans
le `LISEZMOI.md` de la famille. `test/confrontation.test.js` exige que les
sorties publiées portent sur les vecteurs du dépôt (SHA-256 des fichiers,
cas, statuts du registre, aucune discordance) ; la CI rejoue les programmes
`rfc3161` et `ots`.

La concordance des sorties tierces avec `attendu.json` est la condition de
publication des vecteurs, comme pour CT-1 §13.

**EX-A.17** (révision 0.2) La confrontation s'étend aux vecteurs des points :
`confronter_rfc3161.py` vérifie `point-periode-1.der` par `openssl ts -verify
-digest <checkpoint_hash> -token_in -attime <genTime>` (« Verification: OK »)
et `k7-point-signature.der` (« signature failure ») ; `confronter_ots.py` lit
`point-periode-1.ots` et `point-periode-1-en-attente.ots` avec
`python-opentimestamps` et compare le résultat des opérations aux octets 36 à
67 de l'en-tête 1004 de `chaine-points.json` ; `main.go` (go-ethereum)
recalcule la racine des reçus du bloc de l'ancre du point et décode son journal
`Anchored` (`docType` du point) ; les jetons embarqués dans les nouveaux
dossiers sont extraits du base64 et confrontés de même. Les `TimeStampReq` et
les fichiers `.ots` que CT-5 produit sont confrontés par CT-5 (annexe A.6 de
CT-5), pas ici.

**EX-A.18** (révision 0.3) Les dossiers de la famille `ct-6` qui portent
la partie `attestation-perimetre.json` sont ceux de CT-7 annexe A.7 ;
ils sont produits par `scripts/vecteurs/generer-ct6.mjs` à partir des
dossiers existants (`valide-seq-7-complet`,
`valide-point-de-controle-complet`, `invalide-t6-signature`) et de la
partie construite par `scripts/lib/securite.mjs`, sans modifier aucun
fichier existant.

**EX-A.19** (révision 0.3) L'`attendu.json` d'un dossier qui porte la
partie donne en plus `perimeter_checks` (statut et raison de AT-1 à AT-7,
dans l'ordre), `perimeter_retained` (booléen ; `null` dans un `attendu.json`
de CT-1 dont la quatorzième partie est déclarée absente, CT-1 §11.5), et
les avertissements AV-AT- dans `warnings` ; son `statement` est l'énoncé
complet, FP compris.

**EX-A.20** (révision 0.3) Pour chaque dossier qui porte la partie, le test
vérifie aussi V-10 : il vérifie le même dossier privé de la partie (index
réécrit à douze ou treize parties) et compare le code de retour, le
verdict, `failed_checks`, `blocking_unexecuted`, les statuts des huit
contrôles et la borne.

**EX-A.21** (révision 0.3) Les soixante-huit dossiers antérieurs gardent
leur `attendu.json` ; leur rapport JSON porte `facts.perimeter` à `null`
(EX-6.21) ; la CI le vérifie.

### A.9 Vecteurs de la révision 0.4

**EX-A.22** (révision 0.4) `rfc3161/` reçoit, comme entrées conservées
(EX-A.4), trois clés nouvelles : `tsa-8200.cle.pem` (RSA de 8200 bits, `e` =
65537), `tsa-8192.cle.pem` (RSA de 8192 bits, `e` = 65537) et
`tsa-exposant.cle.pem` (RSA de 3072 bits, `e` = 2³¹ + 1 = 2147483649, impair),
et une clé d'AC intermédiaire `intermediaire-8200.cle.pem` (RSA de 8200 bits).
Le générateur en tire les certificats `tsa-8200.pem`, `tsa-8192.pem`,
`tsa-exposant.pem` (mêmes champs que `tsa-test.pem`, émis par l'AC),
`intermediaire-8200.pem` (AC intermédiaire émise par l'AC, `basicConstraints`
critique `CA:TRUE`, `keyUsage` critique `keyCertSign`) et
`tsa-par-intermediaire-8200.pem` (clé de `tsa-test`, émis par l'intermédiaire),
et `ancres/ancres-unite-intermediaire.json` (`ancres-test.json` dont l'autorité
porte `tsa-test.pem` dans `intermediates`). Jetons nouveaux, sur le
`periodHash` de la période 1, avec les champs d'EX-A.5 sauf l'altération dite :

| Fichier | Altération | Attendu avec `ancres-test.json` | Autres attendus |
|---|---|---|---|
| `t4-sid-introuvable.der` | `sid` = `issuerAndSerialNumber` de l'AC avec le numéro `0x7f`, que ne porte aucun candidat ; `certificates` = [`tsa-test.pem`] ; `signedAttrs` et signature inchangés (le `sid` n'est pas signé) | T-1 à T-3 `reussi` ; T-4 `echoue` ; T-5 à T-11 `non_execute`, `prerequis_en_echec` (T-9 : `tsa` est un `directoryName`) | sans fichier d'ancres : les mêmes (le jeton porte des certificats, EX-9.10) |
| `t4-sans-certificat.der` | jeton de `periode-1.der` réémis sans le champ `certificates` (que la signature ne couvre pas : `signedAttrs` et signature inchangés) | T-4 `echoue` (aucune autorité ne fournit `tsa-test.pem`) ; T-5 à T-11 `prerequis_en_echec` | sans fichier d'ancres : T-4 `non_execute`, `ancre_absente`, T-5 à T-11 `ancre_absente` ; avec `ancres-unite-intermediaire.json` : T-1 à T-10 `reussi`, T-11 `ancre_absente` |
| `t5-rsa-8200.der` | signé par `tsa-8200`, `certificates` = [`tsa-8200.pem`] | T-4 `reussi` ; T-5 `echoue` (« clé RSA de 8200 bits, au-delà de 8192 ») ; T-6, T-7, T-10, T-11 `prerequis_en_echec` ; T-8, T-9 `reussi` | — |
| `t5-exposant.der` | signé par `tsa-exposant`, `certificates` = [`tsa-exposant.pem`] | T-5 `echoue` (exposant hors de 3 à 2³¹ − 1) ; suite comme `t5-rsa-8200.der` | — |
| `t7-intermediaire-rsa-8200.der` | signé par `tsa-test`, `certificates` = [`tsa-par-intermediaire-8200.pem`, `intermediaire-8200.pem`] | T-1 à T-6, T-8, T-9 `reussi` ; T-7 `echoue` (le seul chemin passe par une clé refusée) ; T-10, T-11 `prerequis_en_echec` | — |
| `rsa-8192.der` | signé par `tsa-8192`, `certificates` = [`tsa-8192.pem`] | T-1 à T-10 `reussi`, `key_bits` 8192 ; T-11 `ancre_absente` | — |
| `t5-algorithme-inconnu.der` | `periode-1.der` dont l'OID de `signatureAlgorithm` devient `1.2.840.113549.1.1.127` et dont le dernier octet de la signature est inversé (ni l'un ni l'autre n'est signé) | T-1 à T-4 `reussi` ; T-5 `echoue` (EX-9.24, cas 1) ; T-6, T-7, T-10, T-11 `prerequis_en_echec` ; T-8, T-9 `reussi` | sans fichier d'ancres : les mêmes |
| `t5-cle-ed25519.der` | signé en Ed25519 (RFC 8419) par `tsa-ed25519` (clé conservée `tsa-ed25519.cle.pem`, certificat émis par l'AC, mêmes extensions que `tsa-test.pem`) ; le générateur écrit le `SignedData` lui-même | T-1 à T-4, T-8, T-9 `reussi` ; T-5, T-6, T-7, T-10, T-11 `non_execute`, `hors_perimetre_version` (rattachement à l'AC) | sans fichier d'ancres : T-5 à T-7, T-10, T-11 `ancre_absente` |
| `t5-cle-ed25519-non-rattachee.der` | comme `t5-cle-ed25519.der`, certificat de l'unité auto-signé | T-5 `echoue` (EX-9.24, cas 2) ; T-6, T-7, T-10, T-11 `prerequis_en_echec` | — |
| `serie-168-bits.der` | `periode-1.der` réémis avec un `serialNumber` de 21 octets (`0x01` suivi de vingt octets `0xab`), re-signé | T-1 à T-10 `reussi` ; T-11 `ancre_absente` ; `serial_number` rapporté sur 21 octets | — |

`attendu.json` porte ces statuts et le résultat d'`openssl ts -verify`, comme
pour les autres jetons (EX-A.5).

**EX-A.23** (révision 0.4) Dossiers nouveaux de `dossiers/`, chacun tiré de
`valide-seq-7-complet` (EX-A.11) par le seul remplacement dit, l'index
recalculé, avec `ancres-test.json` et `ots/entetes/chaine.json` sauf mention :

| Dossier | Remplacement | Attendu |
|---|---|---|
| `invalide-t4-sid-introuvable` | `jeton-rfc3161.der` = `t4-sid-introuvable.der` | code 1 ; `failed_checks` [`T-4`] ; contrôle 4 `echoue`, les autres `reussi` ; T-5 à T-11 `prerequis_en_echec` |
| `invalide-t4-sid-introuvable-sans-ancres` | idem, sans fichier d'ancres | code 1 ; `failed_checks` [`T-4`] ; contrôle 4 `echoue` ; contrôles 5 et 8 `non_execute`, `ancre_absente` |
| `invalide-t4-jeton-sans-certificat` | `jeton-rfc3161.der` = `t4-sans-certificat.der` | code 1 ; `failed_checks` [`T-4`] ; contrôle 4 `echoue` |
| `valide-t4-jeton-sans-certificat-sans-ancres` | idem, sans fichier d'ancres | code 3 (pièces d'essai, complément du 2026-11-23 ; code 0 avant) ; contrôle 4 `non_execute`, `ancre_absente`, T-4 à T-11 `ancre_absente` ; borne : contrôles 4, 5 et 8, `ancre_absente` |
| `valide-t4-unite-en-intermediaire` | idem, avec `ancres-unite-intermediaire.json` | code 3 (pièces d'essai, complément du 2026-11-23 ; code 0 avant) ; huit contrôles `reussi` |
| `invalide-t5-rsa-8200` | `jeton-rfc3161.der` = `t5-rsa-8200.der` | code 1 ; `failed_checks` [`T-5`] ; contrôle 4 `echoue` |
| `invalide-t5-exposant` | `jeton-rfc3161.der` = `t5-exposant.der` | code 1 ; `failed_checks` [`T-5`] |
| `invalide-t7-intermediaire-rsa-8200` | `jeton-rfc3161.der` = `t7-intermediaire-rsa-8200.der` | code 1 ; `failed_checks` [`T-7`] |
| `valide-rsa-8192` | `jeton-rfc3161.der` = `rsa-8192.der` | code 3 (pièces d'essai, complément du 2026-11-23 ; code 0 avant) ; huit contrôles `reussi` ; `facts.timestamp.key_bits` 8192 |
| `valide-precommit-type-tolere` | parties du registre de `registre/variantes/invalide-r2-jeu-substitue/` (certificats signés par le jeu substitué, de clés connues), dans lesquelles le corps de la première ligne de precommit de la clôture porte `"Type":1` et celui de la deuxième n'a pas de membre `Type`, ces deux lignes re-signées ; fichier d'ancres `ancres-jeu-substitue.json` (`ancres-test.json` dont `registry.validator_sets` déclare le jeu substitué) | code 3 (pièces d'essai, complément du 2026-11-23 ; code 0 avant) ; contrôle 8 `reussi` ; R-5 `reussi` ; avertissement AV-R-2 (EX-11.6, EX-11.14) |
| `invalide-t5-algorithme-inconnu` | `jeton-rfc3161.der` = `t5-algorithme-inconnu.der` | code 1 ; `failed_checks` [`T-5`] ; contrôle 4 `echoue` ; code 1 aussi avec `--exiger 4` |
| `valide-t5-cle-ed25519` | `jeton-rfc3161.der` = `t5-cle-ed25519.der` | code 3 (pièces d'essai, complément du 2026-11-23 ; code 0 avant) ; contrôle 4 `non_execute`, `hors_perimetre_version` ; borne « contrôle 4 non exécuté (hors_perimetre_version) » ; aucune proposition du contrôle 4 dans l'énoncé ; `facts.timestamp` nul ; code 3 avec `--exiger 4` |
| `invalide-t5-cle-ed25519-non-rattachee` | `jeton-rfc3161.der` = `t5-cle-ed25519-non-rattachee.der` | code 1 ; `failed_checks` [`T-5`] |
| `valide-serie-168-bits` | `jeton-rfc3161.der` = `serie-168-bits.der` | code 3 (pièces d'essai, complément du 2026-11-23 ; code 0 avant) ; huit contrôles `reussi` ; `facts.timestamp.serial_number` de 21 octets |
| `invalide-k8-empreinte-sans-registre` | dossier `invalide-k8-empreinte` (et non `valide-seq-7-complet`), parties `registre` et `certificat_commit` déclarées absentes avec une raison ; en-têtes `ots/entetes/chaine-points.json` | code 1 ; `failed_checks` [`K-8`] ; contrôle 8 `echoue` ; aucun AV-K-1 |
| `invalide-precommit-type-chaine` | comme `valide-precommit-type-tolere` (mêmes parties du registre et même `ancres-jeu-substitue.json`), mais le corps de la première ligne de precommit de la clôture porte `"Type":"2"` (chaîne), la deuxième restant sans `Type` | code 1 ; `failed_checks` [`R-5`] ; contrôle 8 `echoue` ; avertissements AV-O-3 et AV-R-2 (deuxième ligne, acceptée) |
| `valide-o3-hors-profil-seul` | `preuve.ots` = preuve, écrite dans ce dossier seulement, dont la seule branche passe par l'opération `03` (ripemd160, hors du profil de la version 0) avant une attestation Bitcoin à la hauteur 1001, sur le `periodHash` de la période 1 | code 3 (pièces d'essai, complément du 2026-11-23 ; code 0 avant) ; contrôle 5 `non_execute`, `hors_perimetre_version` (EX-10.7, EX-10.12) ; O-4 et O-6 `non_execute`, `hors_perimetre_version` ; `detail` de O-3 et `summary` du contrôle 5 d'EX-10.12 ; `facts.bitcoin` nul ; aucune proposition du contrôle 5 dans l'énoncé ; borne « contrôle 5 non exécuté (hors_perimetre_version) » ; avertissements AV-O-2 et AV-O-3 |
| `invalide-proposition-membre-mal-type` | parties du registre de `registre/variantes/invalide-r2-jeu-substitue/`, comme `valide-precommit-type-tolere`, dont le corps de la ligne de proposition du certificat de la clôture porte `"txsRaw":5` (un nombre à la place du tableau de chaînes base64), ligne re-signée par le validateur substitué ; precommits inchangés ; fichier d'ancres `ancres-jeu-substitue.json` | code 1 ; `failed_checks` [`R-5`] ; contrôle 8 `echoue` (EX-11.6, ligne « types des membres connus d'un corps ») ; avertissement AV-O-3 |

**EX-A.24** (révision 0.4) Dossiers d'un événement prouvé inexploitable
(EX-5.15), tirés de `valide-seq-7-complet`, avec `ancres-test.json` et
`ots/entetes/chaine.json` :

| Dossier | Remplacement | Attendu |
|---|---|---|
| `invalide-evenement-nul-complet` | `evenement.json` = le littéral `null`, index à SHA-256 exact | code 1 ; `failed_checks` [`E-1`] ; contrôle 1 `echoue`, contrôles 2 à 8 `non_execute`, `prerequis_en_echec` ; D-1, P-1, T-2, O-2, R-9 et R-10 parmi les vérifications `non_execute`, `prerequis_en_echec` ; N-4 absente ; `event`, `org_id`, `journal_id` nuls |
| `invalide-evenement-retire-complet` | `evenement.json` retiré du répertoire, l'index inchangé | code 1 ; `failed_checks` [`D-2`] ; contrôles 1 à 8 `non_execute`, `prerequis_en_echec` ; E-1, P-1, T-2, O-2, R-9 et R-10 `non_execute`, `prerequis_en_echec` ; N-4 absente |

Avec les dix-huit dossiers d'EX-A.23 et les deux d'EX-A.24, `dossiers/` compte
quatre-vingt-treize dossiers. Les soixante-treize dossiers antérieurs de `dossiers/`, les vecteurs de
`rfc3161/`, `ots/` et `registre/`, et les dossiers de CT-1 gardent leur
`attendu.json` : aucune règle de la révision 0.4 ne change leur résultat
(aucun ne porte un `sid` introuvable, une clé RSA hors des bornes, un `Type`
de vote toléré, un événement inexploitable avec les parties réservées, ni l'un
des cas d'EX-4.11, EX-4.12, EX-4.16 et EX-4.17). La liste `not_executed` de
chaque attendu est exhaustive : un vérificateur conforme rend exactement ces
statuts.

### A.10 Vecteurs de la révision 0.5

**EX-A.25** (révision 0.5) `rfc3161/` reçoit deux certificats de l'unité
construits sur la clé de `tsa-test` (mêmes champs que `tsa-test.pem`, émis par
l'AC, numéros 14 et 15), dont la lecture selon §9.3 échoue :
`tsa-cle-longueur-non-minimale.pem`, dont la `RSAPublicKey` du
`SubjectPublicKeyInfo` est encodée avec une longueur longue non minimale
(`30 83 00 01 8a` au lieu de `30 82 01 8a`, X.690 §10.1), et
`tsa-extension-mal-formee.pem`, dont la valeur de l'extension `keyUsage` est un
`INTEGER` (`02 02 07 80`) au lieu d'une `BIT STRING`. Jetons
`t1-cle-longueur-non-minimale.der` et `t1-extension-mal-formee.der` : le jeton
de `periode-1.der` signé par la même clé, `certificates` réduit au certificat
en cause. Attendu avec `ancres-test.json` : T-1 `echoue`, T-2 à T-11
`non_execute`, `prerequis_en_echec`, contrôle 4 `echoue`. Résultats
d'`openssl ts -verify` relevés par la confrontation (A.8) : `Verification: OK`
pour le premier, `certificate verify error` pour le second (A.3) ; dans les
deux cas OpenSSL lit le certificat, et c'est le programme de confrontation qui
relève la longueur non minimale (`openssl asn1parse -strparse` de la clé,
`hl=5` pour une valeur de 394 octets) et l'extension indécodable (`openssl
x509 -purpose` : `WARNING code=-1`). Ces deux jetons tiennent lieu de vecteurs
normatifs pour les dix-huit mutations de la campagne différentielle de
l'étape 5 (longueurs non minimales dans la clé, extensions connues mal
formées) que la référence lisait et que le composant de production refusait.

**EX-A.26** (révision 0.5) `ots/preuves/o1-attestation-en-double.ots` : la
preuve de la période 1 dont l'attestation Bitcoin à 1001 est écrite deux fois
sous le même nœud. Attendu : O-1 `echoue` (raison `doublon` dans le détail),
O-2 à O-7 `non_execute`, `prerequis_en_echec`, contrôle 5 `echoue`, aucune
attestation relevée. `python-opentimestamps` la relit sans refus mais sa
resérialisation diffère du fichier (`attendu.json` : `parsing` =
`acceptee_en_ecrasant`) ; `confronter_ots.py` tient cette forme pour
inexploitable, ce qui concorde avec l'attendu sans discordance (A.8). Les
93 dossiers de `dossiers/` ne changent pas.

## Annexe B — Sources des faits externes

Les renvois R1 à R4 du texte désignent des notes de recherche internes de
CT-6, non publiées : R1 (horodatage RFC 3161 et listes de confiance), R2
(OpenTimestamps et Bitcoin), R3 (registre et contrôle 8), R4 (construction et
sûreté). Cette annexe donne, pour chaque renvoi, l'objet du fait en quelques
mots et les sources primaires publiques que la note a consultées, à la date
indiquée ; ces sources font foi, pas la note. Un fait marqué « non vérifié »
dans le texte le reste. Un fait tiré du code de noorcore, dépôt privé, n'est
pas recoupable publiquement.

Conventions :

- un renvoi à un fait s'écrit comme dans le texte : « R1 F3.16 », « R2-F37 »,
  « R3 NV7 » (point non vérifié de la note) ; les listes et les plages du
  texte (« R2-F37 à R2-F39 ») sont développées, un fait par ligne ;
- un renvoi à la note entière (« digest R2 », « capture R3 »), à une
  conséquence de la note (« R3, conséquence 6 ») ou à un point non vérifié
  numéroté (« point non vérifié 5 du digest R2 ») s'écrit « Rn (section x.y) »,
  x.y étant la section de cette spécification où il figure ; la colonne
  « Objet » nomme la conséquence ou le point, et les sources sont celles de la
  note qui concernent ce passage ;
- les URL sont recopiées de la note, une par source, séparées par « ; » ; une
  adresse que la note n'écrit qu'en abrégé (« …/ ») n'est pas complétée, et
  la ligne le dit ;
- « présent dépôt » désigne un fichier de ce dépôt public, que la note cite par
  son chemin sans URL : source publique, recoupable dans ce dépôt ;
- « essai de la note » et « expérience de la note » désignent une manipulation
  faite par la note (OpenSSL, Go, réseau de développement de noorcore) dont
  les sorties ne sont pas publiées ;
- « aucune URL dans la note » : source publique (code de Go, de go-ethereum)
  que la note désigne par sa version sans en donner l'adresse ; quand la ligne
  ne cite aucune autre source publique, elle ajoute « aucune source primaire
  publique dans la note ; fait non recoupable ».

### B.1 R1 — Horodatage RFC 3161 et listes de confiance

| Renvoi | Objet | Source(s) primaire(s) | Consultée le |
|---|---|---|---|
| R1 F1.01 | structure de `TimeStampResp` et de `PKIStatusInfo` | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.02 | statut de la réponse et présence du jeton | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.04 | `TimeStampToken` = `ContentInfo` ; `id-ct-TSTInfo` | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.05 | signature unique de la TSA ; attribut `SigningCertificate` | https://www.rfc-editor.org/rfc/rfc3161.txt ; https://www.rfc-editor.org/rfc/rfc5816.txt | 2026-10-22 |
| R1 F1.06 | structure de `TSTInfo` | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.10 | `serialNumber`, entiers jusqu'à 160 bits | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.11 | `genTime` : UTC, fractions de seconde, forme DER | https://www.rfc-editor.org/rfc/rfc3161.txt ; https://www.itu.int/ITU-T/studygroups/com17/languages/X.690-0207.pdf | 2026-10-22 |
| R1 F1.12 | `accuracy` et borne de l'instant de création | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.14 | `nonce` égal à celui de la requête | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.15 | champ `tsa`, simple indice | https://www.rfc-editor.org/rfc/rfc3161.txt ; https://www.rfc-editor.org/rfc/rfc5816.txt | 2026-10-22 |
| R1 F1.16 | règles de vérification par le demandeur | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.17 | la TSA n'examine pas l'empreinte | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.18 | EKU `id-kp-timeStamping` unique et critique | https://www.rfc-editor.org/rfc/rfc3161.txt ; https://www.rfc-editor.org/rfc/rfc5280.txt | 2026-10-22 |
| R1 F1.19 | `certReq` et champ `certificates` | https://www.rfc-editor.org/rfc/rfc3161.txt ; https://www.rfc-editor.org/rfc/rfc5816.txt | 2026-10-22 |
| R1 F1.21 | révocation du certificat de la TSA et validité des jetons | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.23 | deux jetons sur une même donnée partagent l'empreinte | https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-10-22 |
| R1 F1.26 | RFC 5816 : `SigningCertificateV2` | https://www.rfc-editor.org/rfc/rfc5816.txt | 2026-10-22 |
| R1 F1.27 | RFC 5035 : `ESSCertIDv2`, `id-aa-signingCertificateV2` | https://www.rfc-editor.org/rfc/rfc5035.txt | 2026-10-22 |
| R1 F1.28 | errata 2364 de RFC 5035 (`certHash`) | https://www.rfc-editor.org/rfc/rfc5035.txt ; https://www.rfc-editor.org/api/v1/errata.json | 2026-10-22 |
| R1 F1.29 | RFC 2634 : `ESSCertID`, `id-aa-signingCertificate` | https://www.rfc-editor.org/rfc/rfc2634.txt | 2026-10-22 |
| R1 F2.01 | `ContentInfo` ; `id-signedData` | https://www.rfc-editor.org/rfc/rfc5652.txt | 2026-10-22 |
| R1 F2.02 | `SignedData` et sa version | https://www.rfc-editor.org/rfc/rfc5652.txt | 2026-10-22 |
| R1 F2.04 | champ `crls` ; réponse OCSP (`id-ri-ocsp-response`) | https://www.rfc-editor.org/rfc/rfc5652.txt ; https://www.rfc-editor.org/rfc/rfc5940.txt | 2026-10-22 |
| R1 F2.06 | `SignerInfo` ; deux formes de `sid` | https://www.rfc-editor.org/rfc/rfc5652.txt | 2026-10-22 |
| R1 F2.07 | `signedAttrs` : présence, DER, attributs requis | https://www.rfc-editor.org/rfc/rfc5652.txt | 2026-10-22 |
| R1 F2.08 | calcul de la signature sur `signedAttrs` | https://www.rfc-editor.org/rfc/rfc5652.txt | 2026-10-22 |
| R1 F2.09 | recalcul de l'empreinte ; attribut content-type | https://www.rfc-editor.org/rfc/rfc5652.txt ; https://www.rfc-editor.org/rfc/rfc8933.txt | 2026-10-22 |
| R1 F2.10 | attribut content-type (OID) | https://www.rfc-editor.org/rfc/rfc5652.txt | 2026-10-22 |
| R1 F2.11 | attribut message-digest (OID) | https://www.rfc-editor.org/rfc/rfc5652.txt | 2026-10-22 |
| R1 F2.12 | DER : tri des SET OF, valeurs DEFAULT non encodées | https://www.itu.int/ITU-T/studygroups/com17/languages/X.690-0207.pdf | 2026-10-22 |
| R1 F2.14 | `rsaEncryption` comme algorithme de signature CMS | https://www.rfc-editor.org/rfc/rfc3370.txt | 2026-10-22 |
| R1 F2.15 | identifiants SHA-2 : paramètres absents ou NULL | https://www.rfc-editor.org/rfc/rfc5754.txt ; RFC 4056 : URL abrégée dans la note | 2026-10-22 |
| R1 F2.17 | essai : signature sur `signedAttrs` avec l'étiquette 0x31 | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R1 F3.03 | EN 319 422 : exigences sur le jeton | https://www.etsi.org/deliver/etsi_en/319400_319499/319422/01.01.01_60/en_319422v010101p.pdf | 2026-10-22 |
| R1 F3.06 | TS 119 312 : algorithmes exigés des vérificateurs de jetons | https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf | 2026-10-22 |
| R1 F3.07 | TS 119 312 : fin des clés RSA de moins de 3 000 bits | https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf | 2026-10-22 |
| R1 F3.11 | `qcStatements`, `esi4-qtstStatement-1` | https://www.etsi.org/deliver/etsi_en/319400_319499/319422/01.01.01_60/en_319422v010101p.pdf ; https://www.rfc-editor.org/rfc/rfc3739.txt ; https://www.rfc-editor.org/rfc/rfc5280.txt | 2026-10-22 |
| R1 F3.16 | reconnaissance d'un jeton qualifié par une liste de confiance | https://www.etsi.org/deliver/etsi_en/319400_319499/319421/01.03.01_60/en_319421v010301p.pdf | 2026-10-22 |
| R1 F3.18 | vérification à long terme d'un jeton | https://www.etsi.org/deliver/etsi_en/319400_319499/319421/01.03.01_60/en_319421v010301p.pdf | 2026-10-22 |
| R1 F4.01 | liste des listes (LOTL) et listes nationales | https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf | 2026-10-22 |
| R1 F4.02 | type de service `TSA/QTST` | https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf | 2026-10-22 |
| R1 F4.03 | identité numérique de service (Sdi) comme ancre | https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf | 2026-10-22 |
| R1 F4.04 | statut `granted` et historique du service | https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf | 2026-10-22 |
| R1 F4.05 | TS 119 615 : emplacement et certificats de la LOTL | https://www.etsi.org/deliver/etsi_TS/119600_119699/119615/01.02.01_60/ts_119615v010201p.pdf | 2026-10-22 |
| R1 F4.06 | TS 119 615 §4.3.4 : correspondance entre service et certificat | https://www.etsi.org/deliver/etsi_TS/119600_119699/119615/01.02.01_60/ts_119615v010201p.pdf | 2026-10-22 |
| R1 F4.07 | TS 119 615 §4.6 : statut qualifié UE d'un jeton | https://www.etsi.org/deliver/etsi_TS/119600_119699/119615/01.02.01_60/ts_119615v010201p.pdf | 2026-10-22 |
| R1 F4.08 | LOTL observée : la Suisse n'y figure pas | https://ec.europa.eu/tools/lotl/eu-lotl.xml | 2026-10-22 |
| R1 F4.09 | liste de confiance suisse et organisme qui la tient | https://www.seco.admin.ch/en/csp-electronic-signature | 2026-10-22 |
| R1 F4.10 | règles du schéma suisse ; « recognised » | https://uri.tsl-switzerland.ch/TrstSvc/TrustedList/schemerules/CH/ | 2026-10-22 |
| R1 F4.11 | liste suisse observée ; certificat qui la signe | https://trustedlist.tsl-switzerland.ch/tsl-ch.xml ; https://trustedlist.tsl-switzerland.ch/tsl-signer-certificate/CH-TL-cert-DER.cer ; https://trustedlist.tsl-switzerland.ch/tsl-ch.sha2 | 2026-10-22 |
| R1 F5.01 | validité d'un certificat ; UTCTime et GeneralizedTime | https://www.rfc-editor.org/rfc/rfc5280.txt | 2026-10-22 |
| R1 F5.02 | validation de chemin à un instant passé | https://www.rfc-editor.org/rfc/rfc5280.txt | 2026-10-22 |
| R1 F5.03 | `basicConstraints` | https://www.rfc-editor.org/rfc/rfc5280.txt | 2026-10-22 |
| R1 F5.04 | EKU et bits de `keyUsage` | https://www.rfc-editor.org/rfc/rfc5280.txt | 2026-10-22 |
| R1 F5.11 | OpenSSL : `TS_RESP_verify_signature` | https://raw.githubusercontent.com/openssl/openssl/openssl-3.0.13/crypto/ts/ts_rsp_verify.c ; `apps/ts.c` d'OpenSSL 3.0.13 : URL abrégée dans la note | 2026-10-22 |
| R1 F5.12 | OpenSSL : but « timestampsign » | https://raw.githubusercontent.com/openssl/openssl/openssl-3.0.13/crypto/x509/v3_purp.c | 2026-10-22 |
| R1 F5.13 | `openssl ts -verify` sans CRL du jeton ni OCSP | https://raw.githubusercontent.com/openssl/openssl/openssl-3.0.13/crypto/ts/ts_rsp_verify.c ; `apps/ts.c` d'OpenSSL 3.0.13 : URL abrégée dans la note | 2026-10-22 |
| R1 F5.14 | essais d'`openssl ts -verify` : dates et révocation | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R1 F6.01 | documentation d'`openssl ts` : `-digest`, `-cert` | https://raw.githubusercontent.com/openssl/openssl/openssl-3.0.13/doc/man1/openssl-ts.pod.in | 2026-10-22 |
| R1 F6.02 | `openssl ts -reply` ; `-token_out` | https://raw.githubusercontent.com/openssl/openssl/openssl-3.0.13/doc/man1/openssl-ts.pod.in | 2026-10-22 |
| R1 F6.08 | recette d'essai d'`openssl ts` | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R1 F6.09 | contenu du jeton d'essai d'OpenSSL | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R1 F7.01 | Sectigo : service d'horodatage qualifié | https://sectigo.com/resource-library/time-stamping-server | 2026-10-22 |
| R1 F7.02 | Sectigo : déclaration de la TSA eIDAS, CRL publiées | https://www.sectigo.com/uploads/legal/eIDAS/Sectigo-eIDAS-TSA-Disclosure-Statement-1.0.6.pdf | 2026-10-22 |
| R1 F7.03 | jeton qualifié réel de Sectigo | https://timestamp.sectigo.com/qualified ; jeton obtenu et analysé par la note, non publié | 2026-10-22 |
| R1 F7.04 | jeton de Sectigo hors DER strict | https://timestamp.sectigo.com/qualified ; analyse du jeton par la note, non publiée | 2026-10-22 |
| R1 F7.05 | liste espagnole : Sdi de Sectigo (AC R35) | https://tsl.digital.gob.es/TSL.xml | 2026-10-22 |
| R1 F7.06 | vérification hors ligne du jeton de Sectigo, `-partial_chain` | https://timestamp.sectigo.com/qualified ; https://tsl.digital.gob.es/TSL.xml ; essai de la note, non publié | 2026-10-22 |
| R1 F7.07 | Swisscom : horodatage par l'API AIS ; OCSP seul | https://trustservices.swisscom.com/hubfs/Website%20Files/Documents/Developer%20Documentation/Reference_Guide-All-in-Signing-Service-en.pdf | 2026-10-22 |
| R1 F7.09 | liste suisse : services d'horodatage de Swisscom | https://trustedlist.tsl-switzerland.ch/tsl-ch.xml | 2026-10-22 |
| R1 F7.10 | liste autrichienne : Swisscom TSS CA 4.1 | https://ec.europa.eu/tools/lotl/eu-lotl.xml ; liste autrichienne pointée par la LOTL ; son URL n'est pas écrite dans la note | 2026-10-22 |
| R1 (section 7.2) | RFC 5280 §3.3 : une entrée ne quitte pas une CRL avant d'avoir figuré sur une CRL régulière émise après la fin de validité du certificat révoqué ; texte lu dans la copie du digest | https://www.rfc-editor.org/rfc/rfc5280.txt | 2026-10-22 |
| R1 (section 9.4) | RFC 5280 §4.2.1 : identifiants des extensions de certificat | https://www.rfc-editor.org/rfc/rfc5280.txt | 2026-10-22 |
| R1 (section 12.5) | point non vérifié 7 (N-07) : signature XAdES de la LOTL et de la liste suisse non vérifiée ; conséquence 9 : identification de la liste lue (territoire, numéro de séquence, date d'émission) | https://ec.europa.eu/tools/lotl/eu-lotl.xml ; https://trustedlist.tsl-switzerland.ch/tsl-ch.xml ; point non vérifié de la note pour la signature | 2026-10-22 |
| R1 (section A.3) | résultats attendus d'`openssl ts -verify` établis par la note | https://raw.githubusercontent.com/openssl/openssl/openssl-3.0.13/doc/man1/openssl-ts.pod.in (options de `openssl ts -verify`) ; https://raw.githubusercontent.com/openssl/openssl/openssl-3.0.13/crypto/x509/v3_purp.c (refus attendu pour T-8, selon le code lu) ; autres résultats attendus : essais de la note, non publiés ; fait non recoupable | 2026-10-22 |

### B.2 R2 — OpenTimestamps et Bitcoin

| Renvoi | Objet | Source(s) primaire(s) | Consultée le |
|---|---|---|---|
| R2-F01 | en-tête magique d'un fichier `.ots` (31 octets) | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/timestamp.py#L273 | 2026-10-22 |
| R2-F02 | ordre des champs après l'en-tête ; version majeure 1 | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/timestamp.py#L283-L341 | 2026-10-22 |
| R2-F03 | lecture : en-tête, version, opération, fin de fichier | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/timestamp.py#L327-L341 | 2026-10-22 |
| R2-F04 | encodage de la version : PyPI 0.4.5 et branche principale | https://github.com/opentimestamps/python-opentimestamps/blob/python-opentimestamps-v0.4.5/opentimestamps/core/timestamp.py#L319 ; https://github.com/opentimestamps/python-opentimestamps/commit/25fbaaff50ae2b35a6b5db4f19d4282f1a4be470 | 2026-10-22 |
| R2-F05 | version lue par les bibliothèques JavaScript, Java et Rust | https://github.com/opentimestamps/javascript-opentimestamps/blob/c07ba8be0dae4e8721a84f32820abf7b2547a6ce/src/detached-timestamp-file.js#L103-L107 ; https://github.com/opentimestamps/java-opentimestamps/blob/81863915ea218354e9c84cae0c522b85d1dc9f91/src/main/java/com/eternitywall/ots/DetachedTimestampFile.java#L101-L104 ; https://github.com/opentimestamps/rust-opentimestamps/blob/c87e3e18284fd1bb9456e50721aa4e2796aed057/src/ser.rs#L164-L171 | 2026-10-22 |
| R2-F06 | `varuint` en LEB128 | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/serialize.py#L143-L156 | 2026-10-22 |
| R2-F07 | `varuint` sans borne ni forme minimale | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/serialize.py#L192-L203 | 2026-10-22 |
| R2-F08 | `varbytes` et leurs bornes | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/serialize.py#L164-L166 | 2026-10-22 |
| R2-F10 | codes des opérations | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/op.py#L224-L349 | 2026-10-22 |
| R2-F12 | sémantique des opérations | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/op.py#L230-L231 ; https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/tests/core/test_op.py#L85-L108 | 2026-10-22 |
| R2-F13 | limites des opérations | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/op.py#L40 | 2026-10-22 |
| R2-F14 | `reverse` susceptible d'être retiré | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/op.py#L252-L253 | 2026-10-22 |
| R2-F15 | code d'opération inconnu : rejet du fichier | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/op.py#L164-L168 | 2026-10-22 |
| R2-F16 | arbre et branchements | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/timestamp.py#L101-L128 | 2026-10-22 |
| R2-F18 | profondeur maximale de l'arbre | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/timestamp.py#L131 ; https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/tests/core/test_timestamp.py#L117-L123 | 2026-10-22 |
| R2-F19 | encodage d'une attestation | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/notary.py#L22-L38 | 2026-10-22 |
| R2-F20 | `PendingAttestation` | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/notary.py#L163-L168 ; https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/tests/core/test_timestamp.py#L80 | 2026-10-22 |
| R2-F21 | `BitcoinBlockHeaderAttestation` | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/notary.py#L227-L230 | 2026-10-22 |
| R2-F22 | aucun identifiant de réseau dans l'attestation Bitcoin | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/notary.py#L254-L255 ; https://github.com/opentimestamps/opentimestamps-server/blob/0508e63fbd4d3a3fb716519f8fb1119fedde2c8a/README.md#L48-L50 | 2026-10-22 |
| R2-F23 | attestations Litecoin et Ethereum | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/notary.py#L309 ; https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/dubious/notary.py#L23-L29 | 2026-10-22 |
| R2-F24 | modules `opentimestamps.core` déclarés « consensus-critical » | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/README.md#L13-L18 | 2026-10-22 |
| R2-F25 | décomposition de `hello-world.txt.ots` | https://github.com/opentimestamps/opentimestamps-client/blob/cd71c7609421bed2a07b9642a3c02a58c9fd2cdf/examples/hello-world.txt.ots | 2026-10-22 |
| R2-F26 | vérification : résultat des opérations contre `hashMerkleRoot` | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/notary.py#L279-L290 | 2026-10-22 |
| R2-F27 | ordre des octets de `hashMerkleRoot` | https://github.com/petertodd/python-bitcoinlib/blob/91e334d831fd16c60c932ad7df42c88fd6567c02/bitcoin/core/__init__.py#L514-L521 | 2026-10-22 |
| R2-F28 | hexadécimal affiché inversé dans Bitcoin Core | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/uint256.h#L72-L78 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/uint256.cpp#L11-L18 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/rpc/blockchain.cpp#L206 | 2026-10-22 |
| R2-F29 | inversion par la bibliothèque JavaScript | https://github.com/opentimestamps/javascript-opentimestamps/blob/c07ba8be0dae4e8721a84f32820abf7b2547a6ce/src/open-timestamps.js#L311 ; https://github.com/opentimestamps/javascript-opentimestamps/blob/c07ba8be0dae4e8721a84f32820abf7b2547a6ce/src/notary.js#L264-L270 | 2026-10-22 |
| R2-F30 | contrôle sur l'en-tête réel du bloc 358391 | https://blockstream.info/api/block-height/358391 ; explorateur tiers, source secondaire de contrôle croisé selon la note ; recalcul de la note, non publié | 2026-10-22 |
| R2-F31 | `ots verify` : déroulement et confiance au nœud | https://github.com/opentimestamps/opentimestamps-client/blob/cd71c7609421bed2a07b9642a3c02a58c9fd2cdf/otsclient/cmds.py#L385-L491 | 2026-10-22 |
| R2-F33 | succès annoncé au jour près, en heure locale | https://github.com/opentimestamps/opentimestamps-client/blob/cd71c7609421bed2a07b9642a3c02a58c9fd2cdf/otsclient/cmds.py#L431-L434 | 2026-10-22 |
| R2-F36 | modèle prévu : en-tête par hauteur ; réorganisation | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/core/notary.py#L232-L252 | 2026-10-22 |
| R2-F37 | ce que prouve l'attestation ; précision estimée de `nTime` | https://petertodd.org/2016/opentimestamps-announcement | 2026-10-22 |
| R2-F38 | règle de consensus : médiane des 11 blocs précédents | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/validation.cpp#L4099-L4101 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/chain.h#L231-L245 | 2026-10-22 |
| R2-F39 | règle des 2 heures, relative à l'horloge du nœud | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/chain.h#L25-L29 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/validation.cpp#L4115-L4118 | 2026-10-22 |
| R2-F40 | heures de bloc non ordonnées ; BIP 113 | https://github.com/bitcoin/bips/blob/c0c5aea41e6a334d34db4ca87ae53bbfd7f268d1/bip-0113.mediawiki#L16-L37 | 2026-10-22 |
| R2-F43 | en-tête de 80 octets, ordre de sérialisation | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/primitives/block.h#L29-L42 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/serialize.h#L66-L70 | 2026-10-22 |
| R2-F44 | hachage du bloc : double SHA-256 | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/primitives/block.cpp#L14-L17 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/hash.h#L119-L128 | 2026-10-22 |
| R2-F45 | format compact de `nBits` | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/arith_uint256.h#L238-L256 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/arith_uint256.cpp#L176-L194 | 2026-10-22 |
| R2-F46 | preuve de travail sous la cible | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/pow.cpp#L146-L171 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/arith_uint256.cpp#L226-L232 | 2026-10-22 |
| R2-F47 | travail d'un bloc et travail cumulé | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/chain.cpp#L120-L133 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/validation.cpp#L4066-L4073 | 2026-10-22 |
| R2-F48 | chaînage et difficulté attendue | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/validation.cpp#L4094-L4097 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/headerssync.h#L21-L54 | 2026-10-22 |
| R2-F49 | réajustement de difficulté tous les 2016 blocs | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/pow.cpp#L14-L85 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/consensus/params.h#L130 ; https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/kernel/chainparams.cpp#L126-L131 | 2026-10-22 |
| R2-F51 | paramètres du réseau principal ; plus de points de contrôle | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/kernel/chainparams.cpp#L126 | 2026-10-22 |
| R2-F52 | travail minimal de chaîne : protection contre le déni de service | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/headerssync.h#L57-L84 | 2026-10-22 |
| R2-F53 | paramètres de regtest | https://github.com/bitcoin/bitcoin/blob/152a55397e451fed9c10041bddf01aa6839847d5/src/kernel/chainparams.cpp#L603-L633 | 2026-10-22 |
| R2-F57 | livre blanc §11 : probabilité de rattrapage | https://bitcoin.org/bitcoin.pdf | 2026-10-22 |
| R2-F58 | livre blanc §3 : serveur d'horodatage | https://bitcoin.org/bitcoin.pdf | 2026-10-22 |
| R2-F59 | paquet PyPI `opentimestamps` 0.4.5 et sa licence | https://pypi.org/pypi/opentimestamps/json ; https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/setup.py#L35 | 2026-10-22 |
| R2-F67 | cas limites observés avec la bibliothèque Python 0.4.5 | essai de la note, non publié ; fichiers essayés : https://github.com/opentimestamps/opentimestamps-client/tree/cd71c7609421bed2a07b9642a3c02a58c9fd2cdf/examples ; bibliothèque : https://pypi.org/pypi/opentimestamps/json ; résultats non recoupables publiquement | 2026-10-22 |
| R2-F69 | protocole REST des calendriers | https://github.com/opentimestamps/python-opentimestamps/blob/3af46432efc4a4c4e7bba439c1f49bce808eb3e5/opentimestamps/calendar.py#L55-L105 ; https://github.com/opentimestamps/opentimestamps-server/blob/0508e63fbd4d3a3fb716519f8fb1119fedde2c8a/otsserver/rpc.py#L43-L44 | 2026-10-22 |
| R2-F73 | délais par défaut du serveur de calendrier | https://github.com/opentimestamps/opentimestamps-server/blob/0508e63fbd4d3a3fb716519f8fb1119fedde2c8a/otsd#L78-L88 ; https://github.com/opentimestamps/opentimestamps-server/blob/0508e63fbd4d3a3fb716519f8fb1119fedde2c8a/otsserver/stamper.py#L384-L387 | 2026-10-22 |
| R2-F74 | délai annoncé à l'utilisateur | https://github.com/opentimestamps/opentimestamps-client/blob/cd71c7609421bed2a07b9642a3c02a58c9fd2cdf/README.md#L49-L50 ; https://petertodd.org/2016/opentimestamps-announcement | 2026-10-22 |
| R2-F75 | mise à niveau d'une preuve par le client | https://github.com/opentimestamps/opentimestamps-client/blob/cd71c7609421bed2a07b9642a3c02a58c9fd2cdf/otsclient/cmds.py#L244-L318 | 2026-10-22 |
| R2-F76 | réponse réelle du calendrier Alice | https://alice.btc.calendar.opentimestamps.org/timestamp/57cfa5c46716df9bd9e83595bce439c58108d8fcc1678f30d4c6731c3f1fa6c79ed712c66fb1ac8d4e4eb0e7 | 2026-10-22 |
| R2-F77 | confidentialité : nonce et arbre de Merkle avant soumission | https://github.com/opentimestamps/opentimestamps-client/blob/cd71c7609421bed2a07b9642a3c02a58c9fd2cdf/otsclient/cmds.py#L171-L182 | 2026-10-22 |
| R2 (section 10.4) | code de Bitcoin Core lu par la note (`src/arith_uint256.cpp`, `src/pow.cpp`) | https://github.com/bitcoin/bitcoin | 2026-10-22 |
| R2 (section 10.6) | point non vérifié 5 : aucune borne de précision de `nTime` dans le code lu | https://petertodd.org/2016/opentimestamps-announcement ; point non vérifié de la note | 2026-10-22 |
| R2 (section 12.5) | point non vérifié 6 : version publiée de Bitcoin Core sans points de contrôle | https://github.com/bitcoin/bitcoin ; point non vérifié de la note | 2026-10-22 |
| R2 (section 13.2) | conséquence 10 : nombre de calendriers exigé par défaut par le client | https://github.com/opentimestamps/opentimestamps-client | 2026-10-22 |

### B.3 R3 — Registre et contrôle 8

| Renvoi | Objet | Source(s) primaire(s) | Consultée le |
|---|---|---|---|
| R3 F1 | `BFTBlockHash` : préimage de 212 octets | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F2 | mode BFT : seule fonction de hachage du bloc | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F4 | expérience 1 : RLP de l'en-tête contre `BFTBlockHash` (bloc 8316) | expérience de la note sur le réseau de développement, non publiée ; `test/fixtures/certificat-commit/bloc-8316.json` (présent dépôt) ; go-ethereum v1.17.0, paquet `types` (code public ; aucune URL dans la note) ; code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F5 | champs servis hors préimage, constants et non engagés | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F7 | champs comparés par le validateur qui reçoit une proposition | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F8 | horodatage du bloc : horloge du proposant, bornée | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F11 | condensé signé par chaque validateur | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F12 | signature secp256k1 `R‖S‖V`, S bas | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F13 | contrôles de `VerifyEnvelope` | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F14 | hachage du jeu de validateurs (`valsetHash`) | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F15 | quorum `Quorum2f1` | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F16 | condition de décision du moteur de consensus | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F18 | corps signé de la proposition : engagements et transactions brutes | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement ; expérience de la note sur le réseau de développement, non publiée | 2026-10-22 |
| R3 F20 | `canonical.matchesCertificate`, égalité faite par le nœud | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F21 | procédure hors ligne du correctif RPC : égalité de chaînes | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F22 | vérificateur JavaScript de certificat : ce qu'il vérifie et ignore | `scripts/lib/certificat-commit.mjs` (présent dépôt) ; `scripts/verify/certificat-commit.mjs` (présent dépôt) ; exécution de la note sur un certificat capturé, non publiée | 2026-10-22 |
| R3 F23 | calcul de `receiptsRoot` par le nœud | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F24 | encodage de consensus d'un reçu ; clés du trie | go-ethereum v1.17.0, paquet `types` (code public ; aucune URL dans la note) ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R3 F25 | EIP-2718 : reçu typé ou legacy | https://eips.ethereum.org/EIPS/eip-2718 | 2026-10-22 |
| R3 F26 | expérience 3 : `receiptsRoot` recalculé sur quatre blocs | expérience de la note sur le réseau de développement, non publiée ; go-ethereum v1.17.0, paquet `types` (code public ; aucune URL dans la note) ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R3 F27 | expérience 3 : preuve Merkle-Patricia d'un reçu | expérience de la note sur le réseau de développement, non publiée ; go-ethereum v1.17.0, paquet `trie` (code public ; aucune URL dans la note) ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R3 F28 | reçu servi sans `logsBloom` | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F29 | `eth_getBlockReceipts` rend un tableau vide | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F30 | `debug_getRawReceipts` et `eth_getProof` non servis | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement ; observation de la note sur le réseau de développement, non publiée | 2026-10-22 |
| R3 F32 | contre-épreuve : reçu falsifié | expérience de la note sur le réseau de développement, non publiée ; go-ethereum v1.17.0, paquets `types` et `trie` (code public ; aucune URL dans la note) ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R3 F33 | événement `PeriodSubmitted` et son topic0 | `contracts/PeriodRegistry.sol` (présent dépôt) | 2026-10-22 |
| R3 F34 | événement `Anchored` et son topic0 | `contracts/AttestationRegistry.sol` (présent dépôt) | 2026-10-22 |
| R3 F35 | événement `RecorderRegistered` et son topic0 | `contracts/RecorderRegistry.sol` (présent dépôt) | 2026-10-22 |
| R3 F36 | conditions d'émission de `PeriodSubmitted` | `contracts/PeriodRegistry.sol` (présent dépôt) | 2026-10-22 |
| R3 F38 | expérience 3 : journaux décodés d'un parcours complet | expérience de la note sur le réseau de développement, non publiée ; `scripts/lib/noortrace.mjs` (présent dépôt) ; `contracts/` (présent dépôt) | 2026-10-22 |
| R3 F39 | inscription, ancre et clôture dans trois blocs certifiés | expérience de la note sur le réseau de développement, non publiée ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R3 F41 | état passé servi sans preuve | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F43 | rétention des certificats : 300 000 hauteurs | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F44 | fenêtre de tête avant l'écriture du certificat | `chain/README.md` (présent dépôt) ; code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F45 | suiveur : relais sans certificat | `chain/docker/README.md` (présent dépôt) ; code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 F46 | cadence mesurée du réseau de développement | mesure de la note sur le réseau de développement, non publiée ; aucune source primaire publique dans la note ; fait non recoupable ; `chain/README.md` (présent dépôt) pour la valeur annoncée | 2026-10-22 |
| R3 F47 | taille d'un certificat ; transactions brutes embarquées | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement ; mesure de la note, non publiée | 2026-10-22 |
| R3 NV1 | sûreté d'un certificat réduit aux precommits | point non vérifié de la note ; code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 NV2 | hypothèse de sûreté BFT (au plus f validateurs fautifs) | point non vérifié de la note ; code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 NV5 | provenance du jeu de validateurs | point non vérifié de la note ; code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 NV7 | reproductibilité du code des contrats déployés | point non vérifié de la note ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R3 (section 11.2.1) | capture du 2026-10-22 (blocs 15936 et 15940) | expérience de la note sur le réseau de développement, non publiée ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R3 (section 11.3.1) | conséquence 2 : champs du hachage pris dans l'en-tête servi, non dans le corps de la proposition, dont le validateur ne compare ni `gasLimit`, ni `baseFeeHex`, ni un `parentHash` nul | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 (section 11.3.2) | capture de la note (blocs 15932, 15936, 15940 et 16324) | expérience de la note sur le réseau de développement, non publiée ; go-ethereum v1.17.0, paquet `types` (code public ; aucune URL dans la note) ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R3 (section 11.4) | conséquence 6 : adresse émettrice d'un journal, engagée par l'encodage du reçu | go-ethereum v1.17.0, paquet `types` (code public ; aucune URL dans la note) ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R3 (section 11.8) | conséquence 6 : index de transaction engagé par la clé du trie, non le hachage de transaction ; conséquence 8 : absence d'un événement non prouvable, le `logsBloom` du bloc n'étant pas engagé | conséquence 6 : go-ethereum v1.17.0, paquet `types` (code public ; aucune URL dans la note) ; aucune source primaire publique dans la note ; fait non recoupable ; conséquence 8 : code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 (section 12.5) | conséquence 9 : élagage des certificats des blocs de déploiement | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |
| R3 (section 13.3) | conséquence 9 : élagage des certificats des blocs de déploiement | code de noorcore (dépôt privé), non publiable ; fait non recoupable publiquement | 2026-10-22 |

### B.4 R4 — Construction et sûreté

| Renvoi | Objet | Source(s) primaire(s) | Consultée le |
|---|---|---|---|
| R4 F1.04 | construction reproductible sans cgo, avec `-trimpath` | https://go.dev/blog/rebuild | 2026-10-22 |
| R4 F1.05 | `-trimpath` retire les chemins de fichiers | https://pkg.go.dev/cmd/go | 2026-10-22 |
| R4 F1.07 | archives : heure fixée, identifiants effacés | https://go.dev/blog/rebuild | 2026-10-22 |
| R4 F1.08 | reproductibilité, complément de SLSA | https://go.dev/blog/rebuild | 2026-10-22 |
| R4 F1.09 | `-buildvcs` et estampille VCS | https://pkg.go.dev/cmd/go | 2026-10-22 |
| R4 F1.11 | `go version -m` | https://pkg.go.dev/cmd/go | 2026-10-22 |
| R4 F1.12 | `-ldflags` ; `-buildid` | https://pkg.go.dev/cmd/go ; https://pkg.go.dev/cmd/link | 2026-10-22 |
| R4 F1.13 | `GOFLAGS` et `GOENV=off` | https://pkg.go.dev/cmd/go | 2026-10-22 |
| R4 F1.16 | essai : reproductibilité observée ; chemins absolus sans `-trimpath` | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable ; programme essayé : vérificateur indépendant de CT-1, `spec/vecteurs/ct-1/verificateur-independant/` (présent dépôt) | 2026-10-22 |
| R4 F1.17 | essai : estampille VCS et modification non commitée | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R4 F1.18 | `GOTOOLCHAIN` | https://go.dev/doc/toolchain | 2026-10-22 |
| R4 F1.22 | essai : vendoring et construction sans réseau | https://proxy.golang.org/github.com/decred/dcrd/dcrec/secp256k1/v4/@v/v4.4.1.zip ; module de l'essai ; essai de la note, non publié | 2026-10-22 |
| R4 F1.24 | spécification `SOURCE_DATE_EPOCH` | https://reproducible-builds.org/specs/source-date-epoch/ | 2026-10-22 |
| R4 F1.25 | essai : Go 1.24.7 ne lit pas `SOURCE_DATE_EPOCH` | essai de la note, non publié, sur le code source de Go 1.24.7 ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R4 F1.26 | image de conteneur épinglée par empreinte | https://docs.docker.com/build/building/best-practices/ ; https://docs.docker.com/reference/cli/docker/image/pull/ | 2026-10-22 |
| R4 F1.27 | actions de CI épinglées par SHA de commit | https://docs.github.com/en/actions/reference/security/secure-use | 2026-10-22 |
| R4 F1.28 | versions de Go publiées et maintenues | https://go.dev/dl/?mode=json ; https://go.dev/doc/devel/release | 2026-10-22 |
| R4 F2.02 | `Certificate.Verify` avec `Roots` nul | https://pkg.go.dev/crypto/x509 | 2026-10-22 |
| R4 F2.03 | appel du vérificateur de la plate-forme | code source de Go 1.24.7, paquet `crypto/x509` (distribution officielle ; aucune URL dans la note) ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R4 F2.04 | Windows : drapeaux passés à `CertGetCertificateChain` | code source de Go 1.24.7, paquet `crypto/x509` (distribution officielle ; aucune URL dans la note) ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R4 F2.05 | Windows : récupération réseau des émetteurs (AIA) | https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certgetcertificatechain | 2026-10-22 |
| R4 F2.06 | macOS : récupération réseau des certificats manquants | <https://developer.apple.com/documentation/security/sectrustsetnetworkfetchallowed(_:_:)> ; code source de Go 1.24.7, paquet `crypto/x509` (distribution officielle ; aucune URL dans la note) | 2026-10-22 |
| R4 F2.09 | essai : sonde x509 sans appel réseau ; racines système lues sous Linux | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R4 F2.11 | essai : absence de symboles de résolution réseau dans le binaire | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable | 2026-10-22 |
| R4 F2.12 | essai : vérificateur de CT-1 sans appel réseau | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable ; programme essayé : vérificateur indépendant de CT-1, `spec/vecteurs/ct-1/verificateur-independant/` (présent dépôt) | 2026-10-22 |
| R4 F2.13 | `unshare -n` et `-r` | https://man7.org/linux/man-pages/man1/unshare.1.html | 2026-10-22 |
| R4 F2.14 | espace de noms réseau | https://man7.org/linux/man-pages/man7/network_namespaces.7.html | 2026-10-22 |
| R4 F2.15 | `strace -f` et classe `%network` | https://man7.org/linux/man-pages/man1/strace.1.html | 2026-10-22 |
| R4 F3.02 | licence BSD à trois clauses de golang.org/x/crypto | https://proxy.golang.org/golang.org/x/crypto/@v/v0.58.0.zip | 2026-10-22 |
| R4 F3.03 | `x/crypto/sha3` et Keccak hérité | https://proxy.golang.org/golang.org/x/crypto/@v/v0.58.0.zip | 2026-10-22 |
| R4 F3.04 | module secp256k1/v4 v4.4.1 : version, licence ISC | https://proxy.golang.org/github.com/decred/dcrd/dcrec/secp256k1/v4/@latest ; https://proxy.golang.org/github.com/decred/dcrd/dcrec/secp256k1/v4/@v/v4.4.1.zip | 2026-10-22 |
| R4 F3.05 | format compact de signature de decred | https://proxy.golang.org/github.com/decred/dcrd/dcrec/secp256k1/v4/@v/v4.4.1.zip | 2026-10-22 |
| R4 F3.06 | contrôles de `RecoverCompact` | https://proxy.golang.org/github.com/decred/dcrd/dcrec/secp256k1/v4/@v/v4.4.1.zip | 2026-10-22 |
| R4 F3.07 | empreinte tronquée par `SetByteSlice` | https://proxy.golang.org/github.com/decred/dcrd/dcrec/secp256k1/v4/@v/v4.4.1.zip | 2026-10-22 |
| R4 F3.08 | essai : signature compacte, S haut accepté | https://proxy.golang.org/github.com/decred/dcrd/dcrec/secp256k1/v4/@v/v4.4.1.zip ; module de l'essai ; essai de la note, non publié | 2026-10-22 |
| R4 F3.10 | lignes `go.sum` attestées par la base de sommes | https://sum.golang.org/lookup/golang.org/x/crypto@v0.58.0 ; entrée de secp256k1/v4 : URL abrégée dans la note | 2026-10-22 |
| R4 F3.11 | politique de licences tierces de l'ASF : catégorie A | https://www.apache.org/legal/resolved.html | 2026-10-22 |
| R4 F3.12 | licence Apache 2.0 §4(d) : fichier NOTICE | https://www.apache.org/licenses/LICENSE-2.0.txt | 2026-10-22 |
| R4 F3.13 | avis de la base vulndb pour golang.org/x/crypto | https://vuln.go.dev/index/db.json ; https://vuln.go.dev/index/modules.json ; avis individuels GO-… : URL abrégée dans la note | 2026-10-22 |
| R4 F3.14 | avis de la bibliothèque standard (GO-2025-4011, GO-2026-5972, GO-2026-4947, GO-2026-6809, GO-2025-4009, GO-2022-0433) | https://vuln.go.dev/ | 2026-10-22 |
| R4 F3.15 | codes de sortie de govulncheck | https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck | 2026-10-22 |
| R4 F4.01 | `sha256sum -c` et `--strict` | https://www.gnu.org/software/coreutils/manual/html_node/md5sum-invocation.html ; aide de `sha256sum` (GNU coreutils 9.4) et essai de la note | 2026-10-22 |
| R4 F4.02 | minisign | https://jedisct1.github.io/minisign/ | 2026-10-22 |
| R4 F4.06 | attestations d'artefacts GitHub | https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations ; https://github.com/actions/attest-build-provenance ; https://github.com/actions/attest | 2026-10-22 |
| R4 F4.07 | `gh attestation verify` | https://cli.github.com/manual/gh_attestation_verify | 2026-10-22 |
| R4 F4.08 | vérification hors ligne d'une attestation GitHub | https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline | 2026-10-22 |
| R4 F4.09 | publications immuables GitHub | https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases ; https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/verifying-the-integrity-of-a-release | 2026-10-22 |
| R4 F5.01 | fuzzing natif de Go | https://go.dev/doc/security/fuzz/ | 2026-10-22 |
| R4 F5.02 | échecs de fuzzing et corpus rejoué | https://go.dev/doc/security/fuzz/ | 2026-10-22 |
| R4 F5.03 | essai : fuzzing d'un lecteur DER borné | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable ; graine : jeton de Sectigo (R1 F7.03) | 2026-10-22 |
| R4 F5.04 | `encoding/asn1` : ce qu'il refuse et ce qu'il ignore | https://pkg.go.dev/encoding/asn1 ; code source de Go 1.24.7, paquet `encoding/asn1` (aucune URL dans la note) | 2026-10-22 |
| R4 F5.05 | cryptobyte : lecture DER stricte | https://proxy.golang.org/golang.org/x/crypto/@v/v0.58.0.zip | 2026-10-22 |
| R4 F5.06 | essai : cryptobyte et `encoding/asn1` sur le jeton de Sectigo | essai de la note, non publié ; aucune source primaire publique dans la note ; fait non recoupable ; jeton essayé : R1 F7.03 | 2026-10-22 |
| R4 F5.10 | débordement de pile non récupérable | https://pkg.go.dev/runtime/debug ; https://go.dev/ref/spec | 2026-10-22 |
| R4 F5.11 | cibles de fuzzing de sigstore-go | https://github.com/sigstore/sigstore-go | 2026-10-22 |
| R4 F6.05 | `ots verify` : messages et code de retour | https://github.com/opentimestamps/opentimestamps-client/blob/cd71c7609421bed2a07b9642a3c02a58c9fd2cdf/otsclient/cmds.py ; https://docs.python.org/3/library/argparse.html | 2026-10-22 |
| R4 (section 14.1) | point non vérifié 1 : récupération AIA sous Windows et macOS, non observée | https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certgetcertificatechain ; <https://developer.apple.com/documentation/security/sectrustsetnetworkfetchallowed(_:_:)> ; https://pkg.go.dev/crypto/x509 ; point non vérifié de la note | 2026-10-22 |
| R4 (section 14.2) | point non vérifié 4 : `unshare -rn` sans privilège, non essayé | https://man7.org/linux/man-pages/man1/unshare.1.html ; point non vérifié de la note | 2026-10-22 |
| R4 (section 14.3) | essais de reproductibilité de la note | essais de la note, non publiés ; aucune source primaire publique dans la note ; fait non recoupable ; programme essayé : vérificateur indépendant de CT-1, `spec/vecteurs/ct-1/verificateur-independant/` (présent dépôt) | 2026-10-22 |


### B.5 Notes de CT-5 (révision 0.2)

La révision 0.2 cite deux notes de CT-5, relues le 2026-10-25, écrites
« CT-5 R1-Fn » (prestataires RFC 3161, serveurs internes, OpenTimestamps,
reprise) et « CT-5 R2-Fn » (points de contrôle, cohérence RFC 9162, témoins,
stockage inaltérable, dépôt) ; l'annexe B de CT-5 en donne la liste complète.
Les faits cités dans cette spécification :

| Renvoi | Objet | Source(s) primaire(s) | Consultée le |
|---|---|---|---|
| CT-5 R1-F1, R1-F2 | nonce : fraîcheur, présence et égalité obligatoires dans le jeton, contrôlées à l'acquisition (9.9, EX-13.14) | https://www.rfc-editor.org/rfc/rfc3161.txt (§2.4.1, §2.4.2) | 2026-10-25 |
| CT-5 R1-F43 | la partie utilisatrice établit le statut qualifié par une liste de confiance, non par la déclaration du prestataire (7.9) | https://www.digicert.com/content/dam/digicert/pdfs/legal/quovadis/archive/2023/qv-tsa-disclosure-statement-1.11-approved.pdf | 2026-10-25 |
| CT-5 R1-F55 | un serveur d'horodatage interne prouve seulement qu'une clé de l'exploitant a signé un condensé et une heure déclarée (déduit de RFC 3161 §2.1 et des outils lus ; 7.9, 12.5) | https://www.rfc-editor.org/rfc/rfc3161.txt (§2.1) ; https://docs.openssl.org/master/man1/openssl-ts/ ; https://raw.githubusercontent.com/sigstore/timestamp-authority/main/README.md | 2026-10-25 |
| CT-5 R1-F59, R1-F60 | une preuve OpenTimestamps en attente est un engagement et une URI de calendrier, promesse non vérifiable sans le calendrier (10.9) | https://petertodd.org/2016/opentimestamps-announcement ; https://raw.githubusercontent.com/opentimestamps/python-opentimestamps/master/opentimestamps/core/notary.py | 2026-10-25 |
| CT-5 R2-F7, R2-F13 | algorithme de vérification de la preuve de cohérence RFC 9162 §2.1.4.2 et cas de bord du vérificateur de référence (K-5, CT-1 §10.7) | https://www.rfc-editor.org/rfc/rfc9162.txt ; https://raw.githubusercontent.com/transparency-dev/merkle/main/proof/verify.go | 2026-10-25 |
| CT-5 R2-F21, R2-F26 | un signataire ne signe jamais un point incohérent avec un point antérieur ; cosignature : monotonie des tailles, sens « cohérent avec toutes les vues observées » (3.4, 7.9) | https://raw.githubusercontent.com/C2SP/C2SP/main/tlog-checkpoint.md ; https://raw.githubusercontent.com/C2SP/C2SP/main/tlog-cosignature.md | 2026-10-25 |
| CT-5 R2-F36 | la rétention d'un objet verrouillé est lisible par l'API du stockage, sans signature : déclarative pour un réviseur (7.9) | https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectRetention.html | 2026-10-25 |
| CT-5 R2-F45 | `docType` = keccak256 du libellé ; un libellé nouveau pour un sens nouveau (11.9) | `spec/CT-4-registre.md` §6.4 à §6.6 (présent dépôt) | 2026-10-25 |
| CT-5 R2 (section 7.9) | conséquence 22 : aucune borne « pas avant » ; un point qui engagerait une valeur fraîche extérieure la donnerait ; proposition sans source, non retenue | aucune source primaire ; proposition de conception de la note | 2026-10-25 |

### B.6 Notes de CT-7 (révision 0.3)

La révision 0.3 cite trois faits de la note de recherche R7 de CT-7
(relue le 2026-10-26), écrits « R7-Fn » dans la section 7.10 : R7-F51
(méthodes d'évaluation « examine, interview, and test », NIST SP 800-53A Rev. 5,
https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53Ar5.pdf),
R7-F52 (indépendance de l'évaluateur, même document) et R7-F53 (services
d'une signature numérique, NIST SP 800-57 Part 1 Rev. 5,
https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf).
CT-7 annexe B en donne les extraits exacts.

### B.7 Faits de la révision 0.4

Faits établis pour la révision 0.4, sur des sources publiques ou par des
essais reproductibles décrits ici ; aucun ne vient d'une note interne.

| Règle | Fait | Source ou essai | Constaté le |
|---|---|---|---|
| EX-9.10, EX-13.1 | `certReq` vrai : le certificat de l'unité désigné par l'`ESSCertID` DOIT figurer dans `certificates` ; `certReq` absent ou faux : le champ `certificates` NE DOIT PAS être présent | RFC 3161 §2.4.1, https://www.rfc-editor.org/rfc/rfc3161.txt | 2026-11-03 |
| EX-9.10 | un jeton de `valide-seq-7-complet` dont le numéro de série du `sid` est remplacé (`0x02` → `0x7f`, octet 1469 de `periode-1.der`, index recalculé) rendait, avec `ancres-test.json`, T-4 à T-11 `non_execute` (`ancre_absente`), contrôle 4 `non_execute` (`ancre_absente`), verdict `valide`, code 0, dans les deux implémentations ; code 3 avec `--exiger 4` ; complément du 2026-11-23 : le même essai rend le code 3 avec ou sans `--exiger` (pièces d'essai, EX-6.26) | essai sur les deux implémentations de la version 0.3 | 2026-11-03 |
| EX-9.23 | magasin de racines de Mozilla : 85 racines RSA, 26 de 2048 bits, 59 de 4096 bits, aucune au-delà ; 37 racines ECDSA | paquet `ca-certificates` 20260601~24.04.1 d'Ubuntu 24.04 (fichier groupé des certificats), tiré de `certdata.txt` de NSS ; tailles lues par `openssl x509 -text` | 2026-11-03 |
| EX-9.23 | unités et chaînes RSA de 4096 bits (« DigiCert SHA256 RSA4096 Timestamp Responder 2026 1 » sous « DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1 » ; « Sectigo Public Time Stamping Signer R37 » sous « Sectigo Public Time Stamping CA R41 » et « Root R46 ») ; unité ECDSA P-384 sous une racine RSA de 4096 bits (FreeTSA) | jetons obtenus par `openssl ts -query -sha256 -cert` envoyés à `http://timestamp.digicert.com`, `https://timestamp.sectigo.com` et `https://freetsa.org/tsr`, certificats lus par `openssl pkcs7 -print_certs` | 2026-11-03 |
| EX-9.23 | `crypto/tls` de Go limite à 8192 bits les clés RSA des certificats, pour éviter un coût de vérification démesuré ; seuls trois certificats de confiance publique dépassaient cette taille, tous de test | avis GO-2023-1987 (CVE-2023-29409), https://vuln.go.dev/ID/GO-2023-1987.json ; `src/crypto/tls/handshake_client.go` de go1.27.3 (`defaultMaxRSAKeySize = 8192`) | 2026-11-03 |
| EX-9.23 | coût d'une vérification RSA PKCS #1 v1.5 par `crypto/rsa` de go1.27.3 (module impair aléatoire de la taille dite, signature fausse, une unité de calcul Xeon à 2,1 GHz) : 2048 bits 0,033 ms (`e` = 65537) et 0,083 ms (`e` = 2³¹ − 1) ; 4096 bits 0,28 et 0,73 ms ; 8192 bits 1,05 et 2,64 ms ; 16 384 bits 3,87 et 10,5 ms ; 32 768 bits 14,6 et 40,0 ms ; 65 536 bits 61 et 167 ms ; `crypto/rsa` refuse `e` > 2³¹ − 1 et ne borne pas le module | programme d'essai de `rsa.VerifyPKCS1v15`, au moins 2 s par taille | 2026-11-03 |
| EX-9.23 | `node:crypto` (Node.js 22.22.0, OpenSSL 3.5.4) : 8192 bits 0,30 ms (`e` = 65537) ; module de plus de 16 384 bits refusé sans calcul (vérification fausse en 0,005 ms) ; exposant de 3071 bits sous un module de 3072 bits accepté, 7,1 ms par vérification ; exposant de plus de 64 bits refusé au-delà de 3072 bits de module | programme d'essai de `crypto.verify` | 2026-11-03 |
| EX-9.24 | `periode-1.der` dont l'OID de `signatureAlgorithm` est remplacé par `1.2.840.113549.1.1.127` (octet 1712) et la signature altérée, dans `valide-seq-7-complet` : avec `ancres-test.json`, T-5 à T-7, T-10, T-11 `non_execute` (`hors_perimetre_version`), contrôle 4 `non_execute`, verdict `valide`, code 0 (code 3 avec `--exiger 4`), dans les deux implémentations de la version 0.3 ; complément du 2026-11-23 : code 3 avec ou sans `--exiger` (pièces d'essai, EX-6.26) | essai sur les deux implémentations | 2026-11-03 |
| EX-9.15 | « Time-Stamping users MUST be ready to accommodate integers up to 160 bits » (`TSTInfo.serialNumber`) ; « Conforming CAs MUST NOT use serialNumber values longer than 20 octets » (certificats) | RFC 3161 §2.4.2, https://www.rfc-editor.org/rfc/rfc3161.txt ; RFC 5280 §4.1.2.2, https://www.rfc-editor.org/rfc/rfc5280.txt | 2026-11-03 |
| EX-9.15 | jeton authentique (clé de test `tsa-test`) de `serialNumber` 168 bits produit par `openssl ts -reply`, dans `valide-seq-7-complet` avec `ancres-test.json` : référence T-9 `echoue`, code 1 ; binaire Go T-9 `reussi`, code 0 (complément du 2026-11-23 : un tel dossier d'essai rendrait 3) | essai sur les deux implémentations | 2026-11-03 |
| EX-11.25 | `invalide-k8-empreinte` dont `registre` et `certificat_commit` sont déclarées absentes : K-8 `echoue` dans les deux implémentations ; AV-K-1 levé par le binaire Go, non par la référence | essai sur les deux implémentations | 2026-11-03 |
| EX-9.23 | exposant RSA : `3 ≤ e ≤ n − 1`, premier avec λ(n) | RFC 8017 §3.1, https://www.rfc-editor.org/rfc/rfc8017.txt | 2026-11-03 |
| EX-11.14 | le nœud accepte un precommit dont le corps porte `Type` 1 ou `null`, refuse `Type` `2.0`, `"2"` ou 256 | vecteurs de parité produits par le code Go de noorcore, `test/certificatCommit.test.js` (présent dépôt ; épinglés par `core/consensus/signing_vectors_test.go`) | 2026-11-03 |
| EX-14.1 | `golang.org/x/crypto` v0.58.0 : `sha3/legacy_hash.go` importe `golang.org/x/sys/cpu`, et le `go.mod` du module requiert `golang.org/x/sys` v0.49.0 ; `crypto/sha3` de go1.27.3 n'expose que SHA-3 et SHAKE | sources du module téléchargées par `go mod download golang.org/x/crypto@v0.58.0` (somme `h1:COkYLr4k7nDI4r6QtMML2AfzeIswWHAJthLS6K/M/54=`) ; `src/crypto/sha3/sha3.go` de go1.27.3 | 2026-11-03 |
| EX-14.3 | go1.27.3, mode vendor : `go 1.27.3` et `toolchain go1.27.3` refusés (« updates to go.mod needed, disabled by -mod=vendor ») ; `go 1.27` ou `go 1.27.0` avec `toolchain go1.27.3`, et `go 1.27.3` seul, acceptés ; la commande `go` retire une ligne `toolchain` égale à la ligne `go` | `go build ./cmd/noortrace-verifier` sur quatre copies du module ; `src/cmd/go/internal/modload/init.go` de go1.27.3 | 2026-11-03 |

### B.8 Faits de la révision 0.6

Faits établis pour la section 18, sur des sources publiques ou par un essai
décrit ici ; aucun ne vient d'une note interne.

| Règle | Fait | Source ou essai | Constaté le |
|---|---|---|---|
| EX-18.3 | les fichiers de soutien de WebAssembly de la distribution de Go sont sous `lib/wasm` depuis Go 1.24 (« The support files for WebAssembly have been moved to `lib/wasm` from `misc/wasm` ») | notes de version de Go 1.24, https://go.dev/doc/go1.24 | 2026-11-11 |
| EX-18.3, EX-18.6 | `wasm_exec.js` ne définit `globalThis.fs` et `globalThis.process` que s'ils sont absents, et exige `globalThis.crypto` (`getRandomValues`), `globalThis.performance` (`now`) et `TextEncoder` ; il n'emploie ni `eval` ni `Function` | lecture de `lib/wasm/wasm_exec.js` de go1.24.7 ; non relu dans go1.27.3 | 2026-11-11 |
| EX-18.8 | sous `GOOS=js GOARCH=wasm`, le paquet `entree` compile `entree.go` et `ouvrir_autre.go` ; sous `linux/amd64`, `entree.go` et `ouvrir_unix.go` ; aucun paquet du module n'importe `syscall/js` | `go list -f '{{.GoFiles}}' ./entree` sous les deux cibles ; recherche de `syscall/js` dans les sources du module, hors `vendor/` | 2026-11-11 |
| EX-18.8 | sous `js/wasm`, le paquet `syscall` lit `fs.constants` (`O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_EXCL`, et `O_DIRECTORY` s'il existe) à son initialisation, appelle les opérations de `fs` par leur nom (`open`, `fstat`, `readdir`, `read`, `write`, `close`, `stat`, `lstat`, et les opérations d'écriture), traduit une erreur par son membre `code` et s'arrête sur un code inconnu, garde le chemin d'un fichier ouvert par `path.resolve`, et emploie `process.cwd`, `chdir`, `getuid`, `getgid`, `geteuid`, `getegid`, `getgroups`, `pid`, `ppid` et `umask` ; `wasm_exec.js` ne définit `globalThis.path` que s'il est absent, et son `resolve` par défaut joint les segments sans résoudre | lecture de `src/syscall/fs_js.go` et `src/syscall/syscall_js.go` de go1.24.7 et de `lib/wasm/wasm_exec.js` de la même version ; non relu dans go1.27.3 | 2026-11-11 |
| EX-18.4 | construction reproductible de l'artefact et identité de ses sorties avec le binaire natif, sur 760 exécutions (EX-18.4) | essai décrit en EX-18.4 (go1.24.7, `go.mod` ramené à `go 1.24`, Node 22.22.0 et `wasm_exec_node.js`) | 2026-11-11 |
| EX-18.12 | un travailleur n'est en général pas régi par la politique du document qui le crée ; sa politique est celle de la réponse qui porte son script ; exception : un script d'origine opaque (`data:`, `blob:`) hérite de la politique du créateur | MDN, « Using Web Workers », section « Content security policy », https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API/Using_web_workers | 2026-11-11 |
| EX-18.12 | `Integrity-Policy` : `blocked-destinations` admet `script` et `style` ; la page ne dit rien des travailleurs ; disponibilité limitée selon les navigateurs | MDN, « Integrity-Policy », https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Integrity-Policy | 2026-11-11 |

### B.9 Faits de la révision 0.7

| Règle | Fait | Source | Date |
|---|---|---|---|
| EX-18.3 | sous `GOOS=js GOARCH=wasm`, parmi les dépendances de `cmd/noortrace-verifier`, les paquets de la bibliothèque standard qui importent `syscall/js` sont `syscall` et `time` ; aucun paquet du module ni de `vendor/` ne l'importe | `go list -deps -f '{{.ImportPath}} {{.Imports}}'` sous les deux cibles, avec go1.27.3 | 2026-11-11 |
| EX-14.6, EX-18.3 | `GOEXPERIMENT`, `GOFIPS140` et `GOWASM` sont lues dans l'environnement, que `GOENV=off` ne neutralise pas ; vides, `go env` les rend vides et `off` ; un programme d'essai qui importe `crypto/sha256` et `time`, construit pour `js/wasm` et pour `linux/amd64` avec et sans ces trois variables vides, donne les mêmes octets | `go help environment` et `go env` de go1.27.3 ; essai de construction | 2026-11-11 |
| EX-18.4 | archive `go1.27.3.linux-amd64.tar.gz`, SHA-256 `65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40`, 70 588 678 octets, égaux à l'entrée de `https://go.dev/dl/?mode=json&include=all` ; deux constructions de l'artefact : 11 762 554 octets identiques ; 6 460 exécutions de l'épreuve d'EX-18.10 sous Node 22, aucun écart | construction de l'étape 6 (`verificateur/scripts/construire-wasm.sh`, essais `test/verification-page-*.test.js`) | 2026-11-11 |
| EX-18.6, EX-18.12 | dans Chromium 141.0.7390.37, sous `Integrity-Policy: blocked-destinations=(script style)`, un script classique de même origine qui porte `integrity` sans `crossorigin` est bloqué, et chargé avec `crossorigin="anonymous"` ; le travailleur se charge sans attribut d'intégrité ; le navigateur écrit « The Integrity-Policy destination 'style' is not supported. » | essai `test/verification-page-chromium.test.js` (Playwright 1.56.1) | 2026-11-11 |
| EX-18.12, EX-18.13 | Firefox 142.0.1 de Playwright 1.56.1 (Gecko) n'offre pas `trustedTypes` et avertit qu'il ignore `require-trusted-types-for` et `trusted-types` ; il demande de lui-même `/favicon.ico`, que `default-src 'none'` bloque avant tout envoi, et le signale comme violation `img-src` ; WebKit 26.0 de Playwright 1.56.1 rend l'en-tête `Content-Type` sans son paramètre `charset` et compile l'artefact sous une politique du travailleur `default-src 'none'; script-src 'self'` ; chacun des trois moteurs rend, pour les dossiers éprouvés, le rapport du binaire octet pour octet | essai `test/verification-page-chromium.test.js` (Chromium, Firefox et WebKit de Playwright 1.56.1) | 2026-11-11 |
| EX-18.7 | `zip -X -r` d'Info-ZIP 3.0 écrit un nom non ASCII sans le bit 11 et sans champ Unicode | essai de la construction de l'étape 6 | 2026-11-11 |
| EX-18.9 | sous go1.27.3, `wasm_exec.js` écrit les messages d'arrêt de l'environnement d'exécution par `fs.writeSync`, et des minuteries restent programmées après la sortie du programme | essai d'identité de l'étape 6 | 2026-11-11 |
