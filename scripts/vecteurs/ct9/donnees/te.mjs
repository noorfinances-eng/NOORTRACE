// Source de données du catalogue CT-9 : entrées TE- (section 9), telles
// qu'elles sont imprimées dans spec/vecteurs/ct-9/catalogue.json.

export const TE = [
  {
    "id": "TE-1",
    "level": "TE",
    "title": "Cas de démonstration « assurance » : agent de souscription et de tarification, de la capture au dossier vérifié",
    "specs": [
      "CT-2",
      "CT-3",
      "CT-4",
      "CT-5",
      "CT-6",
      "CT-8"
    ],
    "covers": [
      "CT-2 EX-19.1",
      "CT-2 EX-19.2",
      "CT-2 EX-19.3",
      "CT-3 EX-14.2",
      "CT-6 EX-14.2",
      "CT-8 EX-13.1"
    ],
    "preconditions": [
      "Phase 2 jusqu'à l'étape 8 : enregistreur, service d'approbation, composant d'ancrage, console, registre de développement (`chain/scripts/dev-net.sh start`), paquets de CT-8 ; machine de test du système de référence de CT-9 (section des mesures).",
      "Données fictives seulement ; clés de test ; aucun prix ; `docker compose` disponible sur la machine de test (indisponible sur la machine de rédaction)."
    ],
    "steps": [
      "Lancer l'agent scénarisé (dossier de souscription fictif : lecture, recherche, écriture `payments.create` soumise à approbation, échange de modèle).",
      "Approuver depuis la console avec deux comptes de test ; laisser le point de contrôle et l'ancre de période se produire ; clore la période.",
      "Exporter le dossier de l'écriture approuvée et un paquet réviseur ; vérifier sur une autre machine, sans réseau, par le vérificateur JavaScript et par le binaire Go ; vérifier le paquet en une commande."
    ],
    "oracle": "Dossier dont aucune vérification n'échoue, contrôles 1 à 8 réussis, A-1 à A-4 exécutés, point couvrant ancré ; verdict `incomplet`, code 3, pour la seule raison `piece_essai` (approbateurs et clés d'essai : CT-6 EX-6.26, EX-8.12, décision du porteur du 2026-11-23 ; code 0 avant) ; verdict et énoncé identiques entre les deux vérificateurs ; paquet : PR-1 à PR-12 réussies, chaque dossier `incomplet` (code 3) ; la décision, son auteur et son instant sont dans le journal (CT-1 §5).",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/cas-demonstration-composition.test.js",
          "describe": "CT-9 TE-1 : cas de démonstration « assurance » (annexe III, point 5 c) : agent de souscription en assurance de personnes, de la capture au dossier vérifié, approbation depuis la console réelle avec deux comptes de test"
        },
        {
          "file": "test/cas-demonstration.test.js",
          "describe": "CT-9 TE-1, TE-2 : surcharge demo/cas/compose.cas.yaml et règles de contenu des cas, sans moteur de conteneurs"
        }
      ]
    },
    "threats": [
      "MN-1",
      "MN-18",
      "MN-22"
    ]
  },
  {
    "id": "TE-2",
    "level": "TE",
    "title": "Cas de démonstration « administration » : agent qui instruit des demandes de prestations publiques",
    "specs": [
      "CT-2",
      "CT-3",
      "CT-4",
      "CT-5",
      "CT-6",
      "CT-8"
    ],
    "covers": [
      "CT-2 EX-19.1",
      "CT-3 EX-14.2",
      "CT-6 EX-14.2",
      "CT-8 EX-13.1"
    ],
    "preconditions": [
      "Phase 2 jusqu'à l'étape 8 : enregistreur, service d'approbation, composant d'ancrage, console, registre de développement (`chain/scripts/dev-net.sh start`), paquets de CT-8 ; machine de test du système de référence de CT-9 (section des mesures).",
      "Données fictives seulement ; clés de test ; aucun prix ; `docker compose` disponible sur la machine de test (indisponible sur la machine de rédaction)."
    ],
    "steps": [
      "Même parcours que le cas « assurance » avec un outil d'écriture `decision.notify` soumis à approbation et un refus signé.",
      "Exporter le dossier du refus et celui d'un appel autorisé ; vérifier hors ligne."
    ],
    "oracle": "Comme le cas « assurance » ; le dossier du refus porte `approval.decision = refuse` et l'appel n'a pas été relayé (aucun événement `executee` pour l'appel refusé).",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/cas-demonstration-composition.test.js",
          "describe": "CT-9 TE-2 : cas de démonstration « administration » (annexe III, point 5 a) : agent qui instruit des demandes de prestations publiques, refus signé depuis la console réelle avec deux comptes de test, dossier du refus et dossier d'un appel autorisé"
        },
        {
          "file": "test/cas-demonstration.test.js",
          "describe": "CT-9 TE-1, TE-2 : surcharge demo/cas/compose.cas.yaml et règles de contenu des cas, sans moteur de conteneurs"
        }
      ]
    },
    "threats": [
      "MN-1",
      "MN-44"
    ]
  },
  {
    "id": "TE-3",
    "level": "TE",
    "title": "Démonstration de référence en une commande : `docker compose up`, moins de deux minutes, verdict imprimé (CT-2 §19)",
    "specs": [
      "CT-2"
    ],
    "covers": [
      "CT-2 EX-19.1",
      "CT-2 EX-19.2",
      "CT-2 EX-19.3",
      "CT-2 EX-19.4",
      "CT-2 EX-19.5"
    ],
    "preconditions": [
      "`demo/compose.yaml` et les six images de CT-2 §19.1 construites ; portable du système de référence sans accès à Internet autre que le téléchargement des images."
    ],
    "steps": [
      "`docker compose up` ; attendre la fin du service `verificateur` ; relever la sortie attendue de CT-2 §19.4 et la durée imprimée.",
      "Vérifier que `agent-demo` ne joint que l'enregistreur (réseaux Compose)."
    ],
    "oracle": "Sortie égale à CT-2 §19.4 ; durée < 120 s ; aucune connexion de l'agent hors du réseau `hotes` ; aucune clé réelle, aucun prix.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/demonstration-composition.test.js",
          "describe": "CT-9 TE-3 : démonstration de référence en une commande (CT-2 §19), composition lancée"
        },
        {
          "file": "test/demonstration.test.js",
          "describe": "CT-2 §19 : démonstration de référence, sans moteur de conteneurs (TE-3, partie statique)"
        }
      ]
    },
    "threats": [
      "MN-1",
      "MN-22"
    ]
  },
  {
    "id": "TE-4",
    "level": "TE",
    "title": "Parcours CT-4 §7 sur le réseau de développement noorcore : client inscrit, racine ancrée, période close, certificats capturés",
    "specs": [
      "CT-4",
      "CT-6"
    ],
    "covers": [
      "CT-4 EX-4.4",
      "CT-4 EX-4.5",
      "CT-4 EX-4.8",
      "CT-4 EX-4.9",
      "CT-4 EX-4.10",
      "CT-4 EX-4.11",
      "CT-4 EX-4.12",
      "CT-4 EX-4.13",
      "CT-4 EX-4.16",
      "CT-4 EX-4.18",
      "CT-4 EX-4.20",
      "CT-4 EX-4.21",
      "CT-4 EX-4.22",
      "CT-4 EX-4.23",
      "CT-4 EX-4.24",
      "CT-4 EX-4.25",
      "CT-4 EX-4.26",
      "CT-4 EX-4.27",
      "CT-4 EX-6.1",
      "CT-4 EX-6.2",
      "CT-4 EX-6.3",
      "CT-4 EX-6.4",
      "CT-4 EX-6.5",
      "CT-4 EX-6.6",
      "CT-4 EX-6.7",
      "CT-4 EX-6.8",
      "CT-4 EX-6.9",
      "CT-4 EX-6.10",
      "CT-4 EX-6.11",
      "CT-4 EX-6.12",
      "CT-4 EX-6.13",
      "CT-4 EX-6.14",
      "CT-4 EX-6.15",
      "CT-4 EX-6.16",
      "CT-4 EX-6.17",
      "CT-4 EX-6.18",
      "CT-4 EX-6.19",
      "CT-4 EX-6.20",
      "CT-4 EX-6.21",
      "CT-4 EX-6.22",
      "CT-4 EX-6.23",
      "CT-4 EX-10.1",
      "CT-4 EX-10.2",
      "CT-4 EX-10.3",
      "CT-4 EX-10.8",
      "CT-4 EX-10.9",
      "CT-4 EX-10.4",
      "CT-4 EX-10.5",
      "CT-4 EX-10.6",
      "CT-4 EX-10.7",
      "CT-4 EX-11.1",
      "CT-4 EX-3.1",
      "CT-4 EX-3.2",
      "CT-4 EX-5.2",
      "CT-4 EX-5.4",
      "CT-4 EX-5.5",
      "CT-4 EX-5.8",
      "CT-4 EX-5.9",
      "CT-4 EX-5.12",
      "CT-4 EX-A.8"
    ],
    "preconditions": [
      "Binaire `chain/runtime/bin/noorcore` portant `noor_getCommitCertificate` (construit avec le correctif, hors dépôt public) et binaire `noortrace-verifier` de l'étape 2 ; hors CI (aucune étape de la CI n'exécute noorcore, CT-5 EX-A.7) : sans eux, le cas est mis en attente et son titre nomme la condition (EX-3.11)."
    ],
    "steps": [
      "`npm run e2e:registre` (`scripts/e2e/parcours-registre.mjs`) : démarrer le réseau de développement s'il ne tourne pas, déployer les contrats, exécuter 7.4 à 7.9 avec l'outil de référence pour un client fictif au slug neuf ; capturer chaque certificat ; `verifier` ; `certificat-commit.mjs` sur chaque certificat ; exporter `registre.json`, `certificat-commit.json`, `validateurs.json` et le fichier d'ancres ; faire rendre le contrôle 8 par `scripts/verify/dossier.mjs` et par `noortrace-verifier` ; arrêter ce qui a été démarré ; verdict JSON."
    ],
    "oracle": "`exit_code` 0 de chaque étape, sauf les deux étapes des vérificateurs, à 3 pour la seule raison `piece_essai`, sans vérification en échec (le registre du réseau de développement est une pièce d'essai : CT-6 EX-6.26, décision du porteur du 2026-11-23 ; code 0 avant), les deux vérificateurs concordant (EX-9.2) ; étapes `capturee` ou `faite` ; R-1 à R-10 `reussi` ; code 0 de `certificat-commit.mjs` sur les six certificats (CT-4 EX-7.15). L'épreuve humaine à l'aveugle est un TR-.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/registre-dev.test.js",
          "describe": "TE-4 — parcours du registre sur le réseau de développement noorcore (CT-4 §7 ; contrôle 8 par les deux vérificateurs)",
          "it": "client fictif inscrit, racine ancrée, période close, six certificats capturés et valides ; contrôle 8 réussi par scripts/verify/dossier.mjs et par le binaire Go"
        }
      ],
      "command": "npm run e2e:registre"
    },
    "threats": [
      "MN-55",
      "MN-58"
    ]
  },
  {
    "id": "TE-5",
    "level": "TE",
    "title": "De l'événement au dossier vérifié sur les vecteurs : `journal-demo` de CT-2, export des parties du registre, vérificateur de CT-6",
    "specs": [
      "CT-2",
      "CT-4",
      "CT-6"
    ],
    "covers": [
      "CT-2 EX-12.1",
      "CT-4 EX-9.8",
      "CT-6 EX-6.14",
      "CT-6 EX-8.4"
    ],
    "preconditions": [
      "Vecteurs `ct-2/evenements/journal-demo/dossier-seq-7`, `ct-4/capture/`, `ct-6/dossiers/` au commit éprouvé."
    ],
    "steps": [
      "Vérifier `dossier-seq-7` par la bibliothèque et la ligne de commande ; exporter les parties de la période 1 depuis les captures de CT-4 ; vérifier le dossier complet de CT-6 avec les ancres de test."
    ],
    "oracle": "Code 0 ; parties exportées égales à `ct-6/registre/periode-1` ; verdict « valide » du dossier complet.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/enregistreur.test.js",
          "describe": "CT-2 : vecteurs spec/vecteurs/ct-2, rejoués",
          "it": "evenements/journal-demo/dossier-seq-7 : dossier CT-1 valide pour le noyau (verifierDossier) ; scripts/verify/dossier.mjs : aucune vérification en échec, pièces d'essai (clé rec-test-01, comptes Hardhat), verdict incomplet, code 3"
        },
        {
          "file": "test/registreCt4.test.js",
          "describe": "CT-4 — vecteurs spec/vecteurs/ct-4",
          "it": "capture : CP-2 à CP-6 rejoués ; export des parties égal à spec/vecteurs/ct-6/registre/periode-1 (EX-9.8 à EX-9.10)"
        },
        {
          "file": "test/verificateur.test.js",
          "describe": "CT-6 : dossiers complets de spec/vecteurs/ct-6 par la ligne de commande",
          "it": "chaque dossier rend le code, les vérifications en échec, les statuts, les non-exécutions, les avertissements, l'énoncé et la borne de son attendu.json (V-1 à V-5)"
        }
      ],
      "command": "npx hardhat --config hardhat.config.mjs test test/verificateur.test.js"
    },
    "threats": [
      "MN-23"
    ]
  },
  {
    "id": "TE-6",
    "level": "TE",
    "title": "Installation rapide IR-1 à IR-8 sur un hôte neuf, premier dossier vérifié",
    "specs": [
      "CT-8"
    ],
    "covers": [
      "CT-8 IR-1",
      "CT-8 IR-2",
      "CT-8 IR-3",
      "CT-8 IR-4",
      "CT-8 IR-5",
      "CT-8 IR-6",
      "CT-8 IR-7",
      "CT-8 IR-8",
      "CT-8 EX-7.1",
      "CT-8 EX-7.2",
      "CT-8 EX-7.3",
      "CT-8 EX-7.4",
      "CT-8 EX-3.6",
      "CT-2 EX-15.16",
      "CT-2 EX-15.17",
      "CT-2 EX-15.18"
    ],
    "preconditions": [
      "Archive de déploiement (construite à l'étape 7, non publiée) ; hôte avec moteur de conteneurs ; images `noortrace/*` construites (relevé des condensés `NOORTRACE_IMAGES_CONDENSES`), chargées sans registre ; calendriers OpenTimestamps factices sur la boucle locale pour l'ancrage de test ; serveur RFC 3161 interne (`noortrace/tsa-interne`, CT-8 0.7) ; sans Docker ni images, les essais d'IR-1 à IR-8 avec Docker sont en attente, condition nommée (EX-3.11)."
    ],
    "steps": [
      "Suivre IR-1 à IR-8 à la lettre, sans autre document ; chronométrer chaque pas (mesure TM-) ; vérifier le premier dossier."
    ],
    "oracle": "Chaque résultat attendu d'IR-n observé ; contrôle préalable `pret` ; dossier d'IR-8 valide (code 0) ; somme des durées publiée, atteinte ou non (900 s cible).",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/deploiement-installation.test.js",
          "describe": "CT-8 §7.3, EX-7.3 (ancrage de l'installation rapide) : l'installation rapide désigne un document d'ancrage que rapide.yaml monte, et produit des preuves OpenTimestamps",
          "it": "TE-6 (ancrage) : configuration → /etc/noortrace/ancrage.json ; rapide.yaml le monte, sert le serveur interne (horodatage, horodatage-init) sans secret RFC 3161 ; images.json l'admet ; ancrage-v0 conforme, admis par AN-1 en développement (principal = serveur interne), refusé en production ; calendriers de 7.3, sans registre ni jeton de point ; configurer-rapide le contrôle et y recopie l'AC"
        },
        {
          "file": "test/deploiement-installation.test.js",
          "describe": "CT-8 §7.3, EX-7.3 (ancrage de l'installation rapide) : l'installation rapide désigne un document d'ancrage que rapide.yaml monte, et produit des preuves OpenTimestamps",
          "it": "TE-6 (ancrage, IR-8) : démon réel avec le document de l'installation rapide (calendriers factices en TLS, serveur interne lancé par l'essai, chemins) : jeton de clôture du serveur interne et preuve OpenTimestamps du manifeste ; dossier exporté avec jeton-rfc3161.der et preuve.ots : contrôle 4 réussi contre l'AC du serveur, rien n'échoue, verdict incomplet, code 3 (clé d'essai)"
        },
        {
          "file": "test/deploiement-images.test.js",
          "describe": "images construites (TE-15, TM-24, TM-26, TM-28, base de TA-25)"
        },
        {
          "file": "test/enregistreur-ctl-etape7.test.js",
          "describe": "étape 7 — noortrace-ctl sonde --url (CT-8 §4.4, CO-12 ; PD-2) : sonde des fichiers Compose, sans interpréteur"
        },
        {
          "file": "test/enregistreur-ctl-etape7.test.js",
          "describe": "étape 7 — noortrace-ctl etat et close-period --now sur le démon réel (CT-8 EX-10.14, IR-8 ; CT-2 EX-19.4)"
        },
        {
          "file": "test/enregistreur-ctl-etape7.test.js",
          "describe": "étape 7 — close-period --now refusée en production (CT-2 EX-19.4, CT-8 IR-8)"
        },
        {
          "file": "test/enregistreur-ctl-etape7.test.js",
          "describe": "étape 7 — clôture anticipée dans le cœur, à horloge réglable (CT-2 EX-19.4, CT-1 P-3)"
        }
      ],
      "ci_steps": [
        "essais des images (TE-15, TM-24, TM-26, TM-28), aucun essai en attente"
      ],
      "command": "npx hardhat --config hardhat.config.mjs test test/deploiement-installation.test.js test/deploiement-images.test.js test/enregistreur-ctl-etape7.test.js",
      "complement": {
        "phase2_step": 8,
        "blocking": "Rattaché à la porte 2 (étape 8) : ligne « Installation par une personne extérieure en 15 min » de la section 14 ; IR-1 à IR-8 enchaînés sur un hôte neuf du système de référence et chronométrés (TM-21), par un relecteur à l'aveugle (porte 2) ; archive et images publiées (IR-1, IR-6). L'étape 7 joue IR-1 à IR-8 avec Docker dans l'environnement de construction (archive écrite par l'outil de la version, réseaux internes, serveur d'outils factice ; jeton de clôture du serveur RFC 3161 interne, prestataire principal hors production depuis CT-5 0.9 et CT-8 0.7 ; contrôle 4 réussi par les deux vérificateurs), en attente sans Docker ni images, et l'ancrage de test de 7.3 sur le démon."
      }
    },
    "threats": [
      "MN-14"
    ]
  },
  {
    "id": "TE-7",
    "level": "TE",
    "title": "Installation complète IC-1 à IC-18 sur une machine vierge, en moins d'une journée, avec le seul document",
    "specs": [
      "CT-8",
      "CT-7"
    ],
    "covers": [
      "CT-8 IC-1",
      "CT-8 IC-2",
      "CT-8 IC-3",
      "CT-8 IC-4",
      "CT-8 IC-5",
      "CT-8 IC-6",
      "CT-8 IC-7",
      "CT-8 IC-8",
      "CT-8 IC-9",
      "CT-8 IC-10",
      "CT-8 IC-11",
      "CT-8 IC-12",
      "CT-8 IC-13",
      "CT-8 IC-14",
      "CT-8 IC-15",
      "CT-8 IC-16",
      "CT-8 IC-17",
      "CT-8 IC-18",
      "CT-8 EX-8.2",
      "CT-8 EX-8.3",
      "CT-8 EX-8.4",
      "CT-8 EX-8.5",
      "CT-8 EX-8.6",
      "CT-8 EX-8.7",
      "CT-8 EX-3.1",
      "CT-8 EX-3.2",
      "CT-8 EX-3.3",
      "CT-8 EX-3.4",
      "CT-8 EX-3.5",
      "CT-8 EX-3.7",
      "CT-8 EX-3.8",
      "CT-8 EX-3.9",
      "CT-8 EX-3.10",
      "CT-8 EX-3.11",
      "CT-8 EX-3.12",
      "CT-8 EX-3.13",
      "CT-8 EX-3.14",
      "CT-8 EX-3.15",
      "CT-8 TP-1",
      "CT-8 TP-2",
      "CT-8 TP-3",
      "CT-8 TP-4",
      "CT-8 TP-5",
      "CT-8 TP-6",
      "CT-8 TP-7",
      "CT-8 TP-8",
      "CT-7 EX-5.1",
      "CT-7 EX-5.2",
      "CT-7 EX-5.3",
      "CT-7 EX-5.4",
      "CT-7 EX-5.5",
      "CT-7 EX-5.6",
      "CT-7 EX-5.9",
      "CT-7 EX-5.11",
      "CT-7 EX-5.12",
      "CT-7 EX-7.1",
      "CT-7 EX-7.2",
      "CT-7 EX-7.3",
      "CT-7 EX-7.4",
      "CT-7 EX-7.5",
      "CT-7 EX-7.6",
      "CT-7 EX-7.8",
      "CT-7 EX-7.9"
    ],
    "preconditions": [
      "Machine vierge du système de référence ; ingénieur d'exploitation, relecteur à l'aveugle (partie rattachée à l'étape 8 avec TR-12) ; archive de déploiement et images ; script de préparation de l'hôte (IC-2). À l'étape 7 : banc hors réseau public de l'environnement de construction (registre de développement 2124, KMS et S3 simulés, prestataires RFC 3161 internes, calendriers factices, identité OIDC et webhook locaux), installation déroulée par un harnais ; ses essais de bout en bout lisent le procès-verbal d'une exécution (`NOORTRACE_BANC_CLIENT`), sinon ils sont en attente, condition nommée (EX-3.11)."
    ],
    "steps": [
      "Suivre IC-1 à IC-18 ; conduire la cérémonie de CT-7 §5.4 (IC-7) ; produire l'attestation (IC-17) ; poser les tâches planifiées TP-1 à TP-8 ; clore le procès-verbal.",
      "Relever les durées, l'attente d'IC-16 et IC-17 à part, le nombre d'informations manquantes (EX-8.1, mesure TM-)."
    ],
    "oracle": "Contrôle préalable final `pret` ; premier dossier valide (IC-15) ; procès-verbal de cérémonie vérifié (CR-1 à CR-12) ; attestation vérifiée (AT-1 à AT-4), inscrite (AT-6) quand PA-8 sera adoptée ; chaque tâche planifiée présente ; durée totale publiée.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/banc-client-fictif.test.js",
          "describe": "Étape 7 : banc client fictif — installation complète IC-1 à IC-18 de bout en bout (CT-9 TE-7, TM-22, TM-29)",
          "it": "TE-7 (part de l'étape 7) : IC-1 à IC-18 déroulés dans l'ordre de CT-8, chacun réussi (écarts du banc nommés au procès-verbal) ; procès-verbal d'installation clos par IC-18 (sha256sum --strict -c IC-18-liste.sha256 rend 0) ; cérémonie vérifiée (npm run verify:ceremonie : 0) ; attestation signée vérifiée (conformite:attestation verifier : 0) ; contrôle préalable final consigné"
        },
        {
          "file": "test/banc-client-fictif.test.js",
          "describe": "Étape 7 : banc client fictif — installation complète IC-1 à IC-18 de bout en bout (CT-9 TE-7, TM-22, TM-29)",
          "it": "TE-7, IC-15 : un appel d'outil soumis à approbation, une décision signée par la console (deux approbateurs, portefeuille d'essai), la clôture réelle de l'heure, l'export du dossier ; noortrace-verifier (image et binaire) et npm run verify:dossier avec --exiger 7 : contrôles 4, 7 et 8 réussis, rien n'échoue ; approbateurs d'essai : incomplet, code 3, les deux raisons"
        },
        {
          "file": "test/deploiement-installation.test.js",
          "describe": "CT-8 IC-2 : préparation de l'hôte (deploiement/hote/preparer-hote.sh, système de référence Ubuntu 24.04)"
        },
        {
          "file": "test/deploiement-installation.test.js",
          "describe": "CT-8 EX-8.6 : tâches planifiées TP-1 à TP-8 et sauvegarde (gabarits systemd de deploiement/taches/)"
        },
        {
          "file": "test/deploiement-installation.test.js",
          "describe": "CT-8 IC-13 : validation du document ancrage-v0 par un outil du dépôt, à version exacte, sans réseau"
        },
        {
          "file": "test/enregistreur-cle-chaine-etape7-reseau.test.js",
          "describe": "étape 7, réseau de développement 2124 : démon en production, clé de chaîne de classe C du modèle de production (table d'IC-14), ancres et clôture sur noorcore, dossier vérifié (contrôles 4 et 8) ; TE-14 complément JS-5 : rotation de la seule clé de chaîne relayée au registre vers une clé de classe B",
          "it": "démon en production sur noorcore : clé de chaîne de classe C chargée (chain_key_loaded, AWS KMS), clé suivante de classe B ; ancres des points et de la période émises par la clé de classe C et incluses ; clôture submitPeriod relayée ; dossier exporté vérifié par les deux vérificateurs : contrôles 4 et 8 réussis, rien n'échoue ; registre de développement : incomplet, code 3"
        }
      ],
      "command": "npx hardhat --config hardhat.config.mjs test test/banc-client-fictif.test.js test/deploiement-installation.test.js test/enregistreur-cle-chaine-etape7-reseau.test.js",
      "complement": {
        "phase2_step": 8,
        "blocking": "Rattaché à la porte 2 (étape 8) : ligne « La vérification est reproduite sans aide » de la section 14, par la partie phase 2 de TR-12 ; machine vierge du système de référence et ingénieur d'exploitation, relecteur à l'aveugle ; contrôle préalable final `pret` (le banc de l'étape 7 rend `non_pret` : disque sous `local_bytes`, ni chrony ni systemd, ports d'IC-11) ; tâches planifiées posées par systemd et suivies ; attestation inscrite (AT-6) quand PA-8 sera adoptée. Le banc de l'étape 7 tient le premier dossier valide (contrôles 4, 7 et 8), la cérémonie vérifiée et la durée publiée (58 min, hors système de référence)."
      }
    },
    "threats": [
      "MN-14",
      "MN-33",
      "MN-88"
    ]
  },
  {
    "id": "TE-8",
    "level": "TE",
    "title": "Flux réseau FL-1 à FL-31 observés sur le déploiement de test et runbooks RB-1 à RB-8 rejoués",
    "specs": [
      "CT-8"
    ],
    "covers": [
      "CT-8 FL-1",
      "CT-8 FL-2",
      "CT-8 FL-3",
      "CT-8 FL-4",
      "CT-8 FL-5",
      "CT-8 FL-6",
      "CT-8 FL-7",
      "CT-8 FL-8",
      "CT-8 FL-9",
      "CT-8 FL-10",
      "CT-8 FL-11",
      "CT-8 FL-12",
      "CT-8 FL-13",
      "CT-8 FL-14",
      "CT-8 FL-15",
      "CT-8 FL-16",
      "CT-8 FL-17",
      "CT-8 FL-18",
      "CT-8 FL-19",
      "CT-8 FL-20",
      "CT-8 FL-21",
      "CT-8 FL-22",
      "CT-8 FL-23",
      "CT-8 FL-24",
      "CT-8 FL-25",
      "CT-8 FL-26",
      "CT-8 FL-27",
      "CT-8 FL-28",
      "CT-8 FL-29",
      "CT-8 FL-30",
      "CT-8 FL-31",
      "CT-8 RB-1",
      "CT-8 RB-2",
      "CT-8 RB-3",
      "CT-8 RB-4",
      "CT-8 RB-5",
      "CT-8 RB-6",
      "CT-8 RB-7",
      "CT-8 RB-8",
      "CT-8 EX-5.1",
      "CT-8 EX-5.2",
      "CT-8 EX-5.3",
      "CT-8 EX-5.4",
      "CT-8 EX-5.5",
      "CT-8 EX-5.6",
      "CT-8 EX-5.7",
      "CT-8 EX-10.1",
      "CT-8 EX-10.2",
      "CT-8 EX-10.3",
      "CT-8 EX-10.4",
      "CT-8 EX-10.5",
      "CT-8 EX-10.6",
      "CT-8 EX-10.7",
      "CT-8 EX-10.8",
      "CT-8 EX-10.9",
      "CT-8 EX-10.12",
      "CT-8 EX-10.15",
      "CT-8 EX-10.16",
      "CT-8 EX-10.17",
      "CT-8 EX-10.18",
      "CT-8 EX-10.19",
      "CT-8 EX-10.20",
      "CT-8 EX-10.21",
      "CT-8 EX-10.22",
      "CT-8 EX-10.23"
    ],
    "preconditions": [
      "Déploiement de production de test (TE- installation complète) ; relevé du pare-feu ; supervision livrée (CT-8 §10)."
    ],
    "steps": [
      "Relever chaque flux ouvert et chaque flux fermé pendant le scénario de démonstration ; provoquer chaque incident de RB-1 à RB-8 (écrivain arrêté, bail perdu, ancrage dégradé, prestataire injoignable, perte d'une copie WORM, saut d'horloge, RPC injoignable, suspicion de compromission) et dérouler le runbook."
    ],
    "oracle": "Seuls les flux FL- déclarés sont observés ; chaque runbook mène à l'état « rétabli » qu'il décrit sans supprimer, tronquer ni réécrire un fichier du journal ; l'après-incident nomme le test de CT-9 qui couvre la correction (CT-8 §10.11).",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/pannes-bout-en-bout.test.js",
          "describe": "CT-9 TE-8 et TM-36 : flux réseau observés et runbooks rejoués sur la démonstration de référence (CT-8 §5, §10.11)"
        }
      ],
      "complement": {
        "phase2_step": 8,
        "blocking": "Partie non écrite : flux observés sur la seule démonstration de référence (FL-7, FL-8, FL-19 et les flux admis hors table par EX-5.1), non sur un déploiement de production ; RB-1 rejoué jusqu'à la vérification de sortie, RB-4 et RB-6 rejoués par les scénarios TA-107 et TA-105, RB-2, RB-3, RB-5, RB-7 et RB-8 non rejoués comme runbooks complets."
      }
    },
    "threats": [
      "MN-29",
      "MN-75",
      "MN-96"
    ]
  },
  {
    "id": "TE-9",
    "level": "TE",
    "title": "Sauvegarde et reprise : chemins A, B et C, continuité de la chaîne, procès-verbaux",
    "specs": [
      "CT-8",
      "CT-2"
    ],
    "covers": [
      "CT-8 EX-11.1",
      "CT-8 EX-11.2",
      "CT-8 EX-11.3",
      "CT-8 EX-11.4",
      "CT-8 EX-11.5",
      "CT-8 EX-11.8",
      "CT-8 EX-11.9",
      "CT-8 EX-11.10",
      "CT-8 EX-11.11",
      "CT-8 EX-11.12",
      "CT-8 EX-11.13",
      "CT-8 EX-11.14",
      "CT-8 EX-11.15",
      "CT-8 EX-11.16",
      "CT-8 EX-11.17",
      "CT-8 EX-11.21",
      "CT-8 EX-11.22",
      "CT-8 EX-11.23",
      "CT-8 EX-11.24",
      "CT-2 EX-11.16",
      "CT-2 EX-12.16",
      "CT-2 EX-12.17",
      "CT-7 EX-8.12",
      "CT-7 EX-8.13",
      "CT-7 EX-8.16"
    ],
    "preconditions": [
      "Déploiement de test avec copies WORM ; archive de sauvegarde ; procès-verbaux de la chaîne d'outil."
    ],
    "steps": [
      "Sauvegarder ; détruire le volume ; restaurer par le chemin A, puis B, puis C sur trois copies du déploiement ; vérifier la continuité de la chaîne et les procès-verbaux par `proces-verbal.mjs verifier`."
    ],
    "oracle": "Après chaque chemin, le vérificateur accepte un dossier qui chevauche la reprise (chemins A et B) ; chemin C : `noortrace-ctl journal verifier-successeur` rend `lien_valide`, `last_seq` et `last_hash` du lien égaux à la fin de l'ancien journal établie par `verifier-journal.mjs`, et refuse un lien faussé (CT-2 EX-11.16) ; PV-1 à PV-10 réussies ; les durées sont publiées (mesure TM-37 : RPO et RTO par composant, cadence de sauvegarde ; rapport de mesure, jamais la consignation), aucune n'est inventée ; chemin C, pas 5 : inscription du nouveau journal relayée et capturée, ancienne clé de chaîne révoquée (réinscription refusée), premier événement du nouveau journal à `seq` 1 et `prev_hash` nul.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/deploiement-installation.test.js",
          "describe": "CT-8 §11.4 chemin A (TE-9, TM-37 hors système de référence) : sauvegarde, perte du volume, restauration et reprise du démon réel"
        },
        {
          "file": "test/deploiement-installation.test.js",
          "describe": "CT-8 §11.2, EX-11.2 à EX-11.4 et 13.4 : sauvegarde.mjs (archive déterministe et procès-verbal sauvegarde)"
        },
        {
          "file": "test/deploiement-installation.test.js",
          "describe": "CT-8 EX-11.22, EX-11.23 (TP-6) : archivage des fichiers tournés du journal d'exploitation"
        },
        {
          "file": "test/enregistreur-worm-restauration.test.js",
          "describe": "reconstruction du journal depuis les copies WORM (CT-2 EX-12.17, CT-8 §11.4 chemin B, EX-10.14)"
        },
        {
          "file": "test/enregistreur-journal-neuf.test.js",
          "describe": "CT-8 §11.4 chemin C (TE-9) : reprise dans un journal neuf, lien consigné au registre et au journal d'exploitation, contrôlé contre la fin réelle de l'ancien journal (CT-2 EX-11.16)"
        },
        {
          "file": "test/enregistreur-journal-neuf-registre.test.js",
          "describe": "CT-8 §11.4 chemin C, pas 5 (TE-9) sur le réseau de développement 2124 : inscription du nouveau journal relayée et capturée, ancienne clé de chaîne révoquée, nouveau démon démarré à seq 1 (CT-2 EX-11.16, CT-4 §8.4)"
        }
      ],
      "command": "npx hardhat --config hardhat.config.mjs test test/deploiement-installation.test.js test/enregistreur-worm-restauration.test.js test/enregistreur-journal-neuf.test.js test/enregistreur-journal-neuf-registre.test.js",
      "complement": {
        "phase2_step": 8,
        "blocking": "Partie non écrite, possible dès maintenant avec Docker et les images construites (EX-3.10) : chemins A et B sur une installation en conteneurs, avec le remplissage d'un volume nommé neuf ; les durées des chemins sur le système de référence sont la mesure TM-37. L'étape 7 éprouve le chemin A sur le démon réel (sauvegarde, perte du volume, restauration, reprise d'époque supérieure, dossiers valides), l'outil de sauvegarde et l'archivage du journal d'exploitation ; le chemin B l'est par la reconstruction depuis les copies WORM. L'étape 8 éprouve le chemin C sans réseau (pas 1 à 4 et démarrage du nouveau journal) : ancien journal clos puis clé perdue, nouveau journal à `seq` 1, demande d'inscription signée au seuil par l'outil de référence hors ligne, lien écrit par `noortrace-ctl journal successeur`, contrôlé par `noortrace-ctl journal verifier-successeur` contre la fin établie par `verifier-journal.mjs`, mutants refusés ; puis le pas 5 sur le réseau de développement 2124 (en attente, condition nommée, sans lui), contrats déployés pour l'essai : client inscrit avec l'ancien journal, demande du nouveau journal condensée sur le registre et signée au seuil, inscription relayée (`inscrire-cle`) et capturée, ancienne clé de chaîne révoquée au seuil (`revoquer-cle`) et jamais réinscrite, nouveau démon démarré à `seq` 1."
      }
    },
    "threats": [
      "MN-19",
      "MN-26"
    ]
  },
  {
    "id": "TE-10",
    "level": "TE",
    "title": "Mode observation de bout en bout : capture sans blocage, rapport d'observation, passage au mode bloquant",
    "specs": [
      "CT-8",
      "CT-2",
      "CT-3"
    ],
    "covers": [
      "CT-8 EX-12.2",
      "CT-2 EX-14.13",
      "CT-2 EX-14.14",
      "CT-2 EX-14.15",
      "CT-2 EX-14.16",
      "CT-2 EX-14.17",
      "CT-3 EX-11.11",
      "CT-3 EX-11.12",
      "CT-3 EX-11.13",
      "CT-3 EX-11.14",
      "CT-3 EX-11.15"
    ],
    "preconditions": [
      "Installation rapide (mode observation) ; agent de démonstration."
    ],
    "steps": [
      "Jouer le scénario ; couper le service d'approbation puis le stockage pendant des appels ; produire le rapport d'observation ; passer au mode bloquant (CT-8 §12.6)."
    ],
    "oracle": "Aucun appel relayable bloqué ni retardé par une décision ; appels perdus comptés (EX-12.3, EX-12.14) ; rapport égal à ce que `rapport-observation.mjs` tire du journal ; passage refusé tant qu'une retenue n'a pas de décision.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/cas-observation.test.js",
          "describe": "CT-9 TE-10 : mode observation de bout en bout sur l'installation rapide (CT-8 §7, §12) : capture sans blocage, service d'approbation puis stockage coupés pendant des appels, rapport d'observation, passage au mode bloquant"
        }
      ]
    },
    "threats": []
  },
  {
    "id": "TE-11",
    "level": "TE",
    "title": "Haute disponibilité à écrivain unique : bascule du bail, pertes admises, jeton de clôture (CT-2 §13)",
    "specs": [
      "CT-2"
    ],
    "covers": [
      "CT-2 EX-13.1",
      "CT-2 EX-13.2",
      "CT-2 EX-13.3",
      "CT-2 EX-13.4",
      "CT-2 EX-13.5",
      "CT-2 EX-13.6",
      "CT-2 EX-13.10",
      "CT-2 EX-13.7",
      "CT-2 EX-13.8",
      "CT-2 EX-13.9",
      "CT-2 EX-12.4",
      "CT-2 EX-12.5",
      "CT-2 EX-12.6",
      "CT-2 EX-12.7",
      "CT-2 EX-12.8",
      "CT-2 EX-12.9",
      "CT-2 EX-12.10",
      "CT-2 EX-12.11",
      "CT-2 EX-12.12",
      "CT-2 EX-12.13",
      "CT-2 EX-12.22",
      "CT-2 EX-12.14",
      "CT-2 EX-12.15",
      "CT-2 EX-12.18",
      "CT-2 EX-12.19",
      "CT-2 EX-12.20",
      "CT-2 EX-12.21",
      "CT-2 EX-12.23",
      "CT-2 EX-12.24",
      "CT-2 EX-12.25",
      "CT-2 EX-12.26",
      "CT-2 EX-12.27",
      "CT-2 EX-12.28"
    ],
    "preconditions": [
      "Deux démons réels `bin/noortrace --config` (étape 4) sur le même journal ; magasin de bail `file` puis `etcd` 3.5 de test (image épinglée par condensé, en conteneur Docker) ; serveur d'outils de test qui journalise ses exécutions ; binaire Go `noortrace-verifier` (go1.27.3) pour la vérification des dossiers."
    ],
    "steps": [
      "Couper l'instance titulaire de son bail pendant une écriture en vol (`file` : auxiliaire flock(1) tué ; `etcd` : instance figée au-delà de lease.ttl_ms) ; mesurer la bascule ; tenter une écriture par l'ancienne instance ; relire les segments et le journal d'intention ; clore la période et vérifier les dossiers d'un événement de chaque instance."
    ],
    "oracle": "Une seule chaîne continue ; écriture de l'ancienne instance refusée par l'époque (aucun fichier qu'elle ouvre sous son époque après la prise du bail par l'autre, EX-13.5 (1)) ; pertes dans les bornes de CT-2 §13.5 (l'écriture en vol n'a qu'un événement, de reprise ; EX-4.46) ; dossiers valides pour les deux vérificateurs.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/enregistreur-ha-bascule.test.js",
          "describe": "TE-11 — haute disponibilité à écrivain unique : bascule du bail (magasin file puis etcd), pertes admises, jeton de clôture ; dossiers vérifiés par les deux vérificateurs",
          "it": "A sert et B attend : chaque appel de A répondu ; B passif (santé standby, -31010 bail_non_detenu)"
        },
        {
          "file": "test/enregistreur-ha-bascule.test.js",
          "describe": "TE-11 — haute disponibilité à écrivain unique : bascule du bail (magasin file puis etcd), pertes admises, jeton de clôture ; dossiers vérifiés par les deux vérificateurs",
          "it": "bascule mesurée de la coupure de A à la santé ok de B, au plus lease.ttl_ms + lease.renew_ms + 10 s ; B prend le bail avec une époque plus grande et produit l'événement de reprise de l'intention en vol"
        },
        {
          "file": "test/enregistreur-ha-bascule.test.js",
          "describe": "TE-11 — haute disponibilité à écrivain unique : bascule du bail (magasin file puis etcd), pertes admises, jeton de clôture ; dossiers vérifiés par les deux vérificateurs",
          "it": "écriture de l'ancienne instance refusée par l'époque : -31010, ligne lease_lost ; l'écriture en vol n'est pas rendue comme acquise par A ; aucune fourche"
        },
        {
          "file": "test/enregistreur-ha-bascule.test.js",
          "describe": "TE-11 — haute disponibilité à écrivain unique : bascule du bail (magasin file puis etcd), pertes admises, jeton de clôture ; dossiers vérifiés par les deux vérificateurs",
          "it": "relecture des segments et du journal d'intention : une seule chaîne continue (seq et prev_hash), aucun événement d'époque inférieure après la première époque de B, segments d'époques croissantes ; l'intention de l'écriture en vol est levée par son événement de reprise"
        },
        {
          "file": "test/enregistreur-ha-bascule.test.js",
          "describe": "TE-11 — haute disponibilité à écrivain unique : bascule du bail (magasin file puis etcd), pertes admises, jeton de clôture ; dossiers vérifiés par les deux vérificateurs",
          "it": "pertes dans les bornes de CT-2 §13.5 : chaque appel répondu par A ou par B a son événement ; l'écriture en vol, exécutée une fois côté serveur, a son événement de reprise"
        },
        {
          "file": "test/enregistreur-ha-bascule.test.js",
          "describe": "TE-11 — haute disponibilité à écrivain unique : bascule du bail (magasin file puis etcd), pertes admises, jeton de clôture ; dossiers vérifiés par les deux vérificateurs",
          "it": "ancienne instance : aucun fichier d'attente ouvert sous une époque inférieure à celle de B après sa prise du bail (EX-13.5 (1)) ; une fois la période close, l'écriture en vol n'a qu'un événement, celui de reprise (EX-4.46 : l'événement en attente est scellé à la place de l'événement de reprise, jamais en plus ; 13.5)"
        },
        {
          "file": "test/enregistreur-ha-bascule.test.js",
          "describe": "TE-11 — haute disponibilité à écrivain unique : bascule du bail (magasin file puis etcd), pertes admises, jeton de clôture ; dossiers vérifiés par les deux vérificateurs",
          "it": "période close à l'heure suivante : journal accepté par le noyau ; dossiers d'un événement écrit par A et d'un événement écrit par B valides pour le noyau, et pour le binaire Go (go1.27.3) sans vérification en échec, verdict incomplet, code 3 (clé d'enregistreur d'essai)"
        }
      ]
    },
    "threats": [
      "MN-19",
      "MN-26"
    ]
  },
  {
    "id": "TE-12",
    "level": "TE",
    "title": "Ancrage complet d'une racine : point de contrôle, ancre au registre, jeton RFC 3161, preuve OpenTimestamps, dossier vérifié hors ligne",
    "specs": [
      "CT-5",
      "CT-6",
      "CT-1"
    ],
    "covers": [
      "CT-5 EX-9.1",
      "CT-5 EX-9.2",
      "CT-5 EX-9.3",
      "CT-5 EX-9.4",
      "CT-5 EX-9.5",
      "CT-5 EX-9.6",
      "CT-5 EX-9.7",
      "CT-5 EX-9.8",
      "CT-5 EX-9.9",
      "CT-5 EX-10.1",
      "CT-5 EX-10.2",
      "CT-5 EX-10.3",
      "CT-5 EX-10.4",
      "CT-5 EX-10.5",
      "CT-5 EX-10.6",
      "CT-5 AN-44",
      "CT-5 AN-45",
      "CT-5 AN-46",
      "CT-5 AN-47",
      "CT-5 AN-48",
      "CT-5 AN-49",
      "CT-5 AN-50",
      "CT-5 AN-51",
      "CT-5 AN-52",
      "CT-5 AN-53",
      "CT-5 AN-20",
      "CT-5 AN-21",
      "CT-5 EX-3.1",
      "CT-5 EX-3.2",
      "CT-5 EX-3.3",
      "CT-5 EX-3.4",
      "CT-5 EX-3.5",
      "CT-5 EX-4.8",
      "CT-5 EX-4.10",
      "CT-5 EX-4.12",
      "CT-5 EX-4.13",
      "CT-5 EX-8.1",
      "CT-5 EX-8.2",
      "CT-6 EX-13.1",
      "CT-6 EX-13.2",
      "CT-6 EX-13.3",
      "CT-6 EX-13.12",
      "CT-6 EX-13.6",
      "CT-6 EX-13.7",
      "CT-6 EX-13.13",
      "CT-6 EX-13.8",
      "CT-6 EX-13.9",
      "CT-6 EX-13.10",
      "CT-6 EX-13.11",
      "CT-6 EX-13.14",
      "CT-6 EX-13.15",
      "CT-6 EX-13.16",
      "CT-6 EX-13.17",
      "CT-6 EX-13.18",
      "CT-6 EX-13.19",
      "CT-6 EX-4.1",
      "CT-6 EX-4.2",
      "CT-6 EX-4.4",
      "CT-6 EX-4.8",
      "CT-6 EX-4.9",
      "CT-6 EX-4.10",
      "CT-6 EX-4.14",
      "CT-1 §10.9"
    ],
    "preconditions": [
      "Démon `noortrace` réel (processus enfant) de l'enregistreur (étape 4) avec le composant d'ancrage de l'étape 5 branché (`anchoring.ancrage`, document `ancrage-v0` validé, secrets résolus, clé de chaîne de classe D) ; vérificateur JavaScript de référence (`scripts/verify/dossier.mjs`, boîte noire) et binaire Go de CT-6 (go1.27.3), même fichier d'ancres.",
      "Variante hors réseau public : serveurs RFC 3161 internes de référence du paquet d'ancrage (points en HTTP local, principal en TLS mutuel avec un `qualified` d'exemple), calendriers OpenTimestamps factices en TLS (chaîne regtest), nœud noorcore factice en JSON-RPC, horloge hybride à cadence réduite admise par le schéma (`checkpoint_interval_s` 10).",
      "Variante sur le réseau de développement réel : quatre validateurs noorcore (`chain/scripts/dev-net.sh`), client inscrit par le parcours de référence (`npm run e2e:registre`) ; en attente quand le réseau n'est pas debout, et son cas des calendriers publics hors `NOORTRACE_RESEAU_PUBLIC=1`, condition nommée dans le titre (EX-3.11) ; `unshare -n` pour la vérification sans réseau."
    ],
    "steps": [
      "Laisser une période recevoir ses points (remis au composant, ancrés au registre), un point contresigné et soumis aux calendriers à l'échéance médiane, et ses trois ancres de clôture (ancre au registre incluse et capturée, jeton du principal, preuve OpenTimestamps) ; relayer la clôture `submitPeriod` après la demande signée des approbateurs.",
      "Exporter le dossier d'un événement avec `points-de-controle.json`, avant puis après la mise à niveau OpenTimestamps ; le vérifier par les deux vérificateurs, sans réseau (`unshare -n`) sur le réseau de développement.",
      "`noortrace-ctl ancrage` (état, métriques, retrait de qualification) et `noortrace-ctl reload` ; arrêt propre."
    ],
    "oracle": "Contrôles 4, 5 et 8 et K-7 à K-9 réussis après la mise à niveau (avant elle : contrôle 5 et K-9 non exécutés, preuve en attente) ; P-5 de CT-5 tenue (aucun réseau) ; énoncé du vérificateur conforme à CT-6 §7.9 (fragment FK), même verdict et même énoncé entre les deux vérificateurs ; le dossier antérieur est inchangé et un réexport est dû (CT-5 EX-10.5) ; file durable à états finaux à l'arrêt.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/enregistreur-ancrage-parcours.test.js",
          "describe": "enregistreur + ancrage, TE-12 hors réseau public : démon réel, trois ancres sur la racine, dossier vérifié hors ligne par les deux vérificateurs"
        },
        {
          "file": "test/enregistreur-ancrage-parcours.test.js",
          "describe": "enregistreur + ancrage, TE-12 sur le réseau de développement réel : démon réel, ancres des points et de la période incluses sur noorcore, clôture submitPeriod relayée, dossier vérifié sans réseau par les deux vérificateurs (CT-4 §7.4, §8.2, §8.6, §9.4 ; CT-5 P-5 ; CT-6 §7.9)"
        }
      ]
    },
    "threats": [
      "MN-17",
      "MN-24"
    ]
  },
  {
    "id": "TE-13",
    "level": "TE",
    "title": "Console : un approbateur s'inscrit, signe une décision depuis son portefeuille, le dossier exporté passe le vérificateur",
    "specs": [
      "CT-3",
      "CT-6"
    ],
    "covers": [
      "CT-3 EX-13.1",
      "CT-3 EX-13.2",
      "CT-3 EX-13.3",
      "CT-3 EX-13.4",
      "CT-3 EX-13.5",
      "CT-3 EX-13.6",
      "CT-3 EX-13.8",
      "CT-3 EX-13.11",
      "CT-3 EX-13.14",
      "CT-3 EX-13.20",
      "CT-3 EX-13.25",
      "CT-3 EX-13.26",
      "CT-3 EX-13.27",
      "CT-3 EX-14.2"
    ],
    "preconditions": [
      "Console et service de l'étape 6 ; portefeuille de test ; enregistreur de l'étape 4 ; variante sur le réseau de développement 2124 (contrôles 4 et 8 réussis), en attente quand il n'est pas debout, condition nommée (EX-3.11) ; variante sans registre (contrôle 4 réussi, contrôle 8 non exécuté), jouée en intégration continue."
    ],
    "steps": [
      "Inscrire un approbateur par preuve de possession ; soumettre un appel à approuver ; signer depuis la console ; exporter le dossier de l'appel approuvé (`--ticket`) et celui de la décision (`--seq`)."
    ],
    "oracle": "Inscription acceptée (AN-3) ; `approbations.json` porte la signature recouvrée à l'adresse inscrite ; dossier de l'appel approuvé : code 3 des deux vérificateurs avec `--exiger 7` (verdict `incomplet`, raisons `exigence_non_remplie` et `piece_essai` : les approbateurs du banc sont des comptes d'essai, CT-6 EX-6.25, EX-6.26, EX-8.12 ; aucune vérification en échec ; sans `--exiger`, code 3 pour la seule raison `piece_essai`), contrôle 7 réussi, A-1 à A-3 réussies et A-4 non exécutée avec une raison admise (`piece_hors_dossier` : la demande n'est pas l'événement voisin de l'appel, la décision étant scellée entre les deux) ; dossier de la décision : code 3 des deux vérificateurs avec `--exiger 7` (mêmes raisons), A-1 à A-4 réussies. Écrans (complément du 2026-11-18 de CT-3 EX-9.4, EX-12.21 et EX-13.7) : la phrase d'en-tête ne reprend que des valeurs vérifiées ; une valeur que la console ne peut pas vérifier figure dans la carte avec sa valeur et sa marque, dans le groupe à contrôler et là seulement ; la table des libellés courants du module est celle d'EX-9.4 ; les phrases fixées restent mot pour mot ; rien de ce qu'EX-9.4 exige avant une signature n'est replié ; la décision déjà donnée sur un ticket encore ouvert est rappelée, les deux décisions restant offertes dans un bloc replié ; la personne connectée et le système qui a fourni son compte se lisent sans rien ouvrir ; le sens de « vérifié » est dit sous les valeurs ; sur l'écran de signature, les deux codes, intitulés et codes alignés, et quatre consignes courantes qui comparent chaque ligne de l'application à un seul code ; aucune récusation entre le choix du portefeuille et la signature ; les boutons de décision et de signature restent dans le premier écran avec une police de remplacement ; le choix du portefeuille n'est offert qu'après la décision confirmée, et plus après une signature ; chaque état d'une demande montre la liste de blocs de sa table ; une panne de signature paraît en haut de l'écran, dit d'abord que la décision n'est pas enregistrée et retire l'écran de signature jusqu'à « Réessayer ».",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/exploitation-console-parcours.test.js",
          "describe": "TE-13 (étape 6, critère de livraison) : un approbateur signe une décision depuis la console, le dossier exporté passe les deux vérificateurs — réseau de développement 2124"
        },
        {
          "file": "test/exploitation-console-parcours.test.js",
          "describe": "TE-13 (étape 6, critère de livraison), variante sans registre (intégration continue) : jeu statique, contrôle 4 réussi, contrôle 8 non exécuté"
        },
        {
          "file": "test/exploitation-console-presentation-chromium.test.js",
          "describe": "présentation des écrans de la console : résumé vérifié et formes lisibles (fonctions pures)"
        },
        {
          "file": "test/exploitation-console-presentation-chromium.test.js",
          "describe": "présentation des écrans de la console, dans Chromium"
        },
        {
          "file": "test/exploitation-console-langage-chromium.test.js",
          "describe": "langage des écrans de la console : libellés courants, groupes de valeurs, phrases fixées (fonctions pures)"
        },
        {
          "file": "test/exploitation-console-langage-chromium.test.js",
          "describe": "langage des écrans de la console, dans Chromium"
        },
        {
          "file": "test/theme-commun.test.js",
          "describe": "thème commun des écrans : un même bloc, à l'octet, dans les trois feuilles de style"
        }
      ],
      "ci_steps": [
        "parcours TE-13 de la console d'exploitation, variante sans registre sans saut ; seule la variante du réseau de développement 2124 en attente, avec son message",
        "bibliothèque et pages de la console d'exploitation dans Chromium, aucun essai en attente"
      ]
    },
    "threats": [
      "MN-35",
      "MN-51"
    ]
  },
  {
    "id": "TE-14",
    "level": "TE",
    "title": "Journal de l'enregistreur sur lui-même : JS-1 à JS-12 observés sur le démon",
    "specs": [
      "CT-7",
      "CT-2"
    ],
    "covers": [
      "CT-7 JS-1",
      "CT-7 JS-2",
      "CT-7 JS-3",
      "CT-7 JS-4",
      "CT-7 JS-5",
      "CT-7 JS-6",
      "CT-7 JS-7",
      "CT-7 JS-8",
      "CT-7 JS-9",
      "CT-7 JS-10",
      "CT-7 JS-11",
      "CT-7 JS-12",
      "CT-7 EX-6.1",
      "CT-7 EX-6.2",
      "CT-7 EX-6.3",
      "CT-2 EX-17.1",
      "CT-2 EX-17.2",
      "CT-2 EX-17.3",
      "CT-2 EX-17.4"
    ],
    "preconditions": [
      "Démon `noortrace` réel (processus enfant) de l'étape 4 avec son journal d'exploitation et le composant d'ancrage de l'étape 5 branché (registre factice coupable pour JS-11) ; `noortrace-ctl`.",
      "Pour JS-9 et JS-10 : support WORM S3 à Object Lock de LocalStack en conteneur Docker (image épinglée par condensé), derrière un mandataire TLS, bucket verrouillé en COMPLIANCE ; sans Docker, ces cas sont en attente (EX-3.11).",
      "Pour le complément JS-5 de l'étape 7 : réseau de développement 2124 et parcours `npm run e2e:registre` (`NOORTRACE_PARCOURS_REGISTRE`), KMS simulé en conteneur pour la clé de classe B ; sans eux, l'essai réseau est en attente, condition nommée (EX-3.11), et la variante sur le nœud factice s'exécute."
    ],
    "steps": [
      "Provoquer chaque situation de la table de CT-7 §6.1 (démarrage, arrêt, bail, rotation de la clé de l'enregistreur, rotation de la clé de chaîne, politique, configuration, saut d'horloge, gel, perte WORM, ancrage dégradé, attestation) ; relire la chaîne et le journal d'exploitation.",
      "Forcer la rotation du journal d'exploitation par `supervision.ops_log.rotate_max_bytes`, puis simuler un disque plein pendant le relais."
    ],
    "oracle": "Chaque situation produit l'événement ou la ligne que la table nomme (« porté » ou « aucun » selon la colonne) ; aucun secret dans les lignes, la file durable ni `acquisitions.ndjson`. JS-5 : aucun événement ne porte la rotation de la clé de chaîne ; sur le réseau de développement, la révocation de l'ancienne clé de chaîne puis l'inscription de la même clé Ed25519 sous `next_chain_key`, relayées par le démon depuis les demandes signées au seuil, sont lues au registre, et l'ancre suivante est émise par la nouvelle clé ; sans `next_chain_key`, la demande est refusée (`cle_chaine_suivante_absente`). Rotation : au plus `keep_files` fichiers conservés ; disque plein : chaque ligne non écrite incrémente `noortrace_ops_log_dropped_total` d'une unité et le relais continue (CT-2 EX-9.7, EX-17.4).",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/enregistreur-journal-soi.test.js",
          "describe": "TE-14 : journal de l'enregistreur sur lui-même, JS-1 à JS-12 de CT-7 §6.1 observés sur le démon réel (CT-2 EX-17.1 à EX-17.4, EX-18.6 ; CT-7 EX-6.1 à EX-6.3)"
        },
        {
          "file": "test/enregistreur-journal-soi.test.js",
          "describe": "TE-14 : rotation du journal d'exploitation par supervision.ops_log.rotate_max_bytes et keep_files (EX-9.7, EX-17.4) sur un démon réel"
        },
        {
          "file": "test/enregistreur-journal-soi.test.js",
          "describe": "TE-14 (JS-9, JS-10) et complément TM-16 sur le support WORM réel (S3 à Object Lock en conteneur) : worm_legal_hold_observed, worm_copy_failed puis reprise, copie conforme d'ancres/"
        },
        {
          "file": "test/enregistreur-journal-soi.test.js",
          "describe": "TE-14 : journal de l'enregistreur sur lui-même, JS-1 à JS-12 de CT-7 §6.1 observés sur le démon réel (CT-2 EX-17.1 à EX-17.4, EX-18.6 ; CT-7 EX-6.1 à EX-6.3)",
          "it": "JS-5 rotation de la seule clé de chaîne : hors chaîne par conception (au registre) ; aucun événement ne la porte ; sans next_chain_key, la rotation d'urgence est refusée en le nommant (cle_chaine_suivante_absente ; révocation et inscription relayées au registre : complément de l'étape 7, test/enregistreur-cle-chaine-etape7-reseau.test.js)"
        },
        {
          "file": "test/enregistreur-cle-chaine-etape7.test.js",
          "describe": "étape 7 : rotation de la clé de chaîne relayée au registre, nœud noorcore factice (CT-2 EX-11.16, EX-11.19 point 4 ; CT-4 §8.4 ; CT-7 JS-5)"
        },
        {
          "file": "test/enregistreur-cle-chaine-etape7-reseau.test.js",
          "describe": "étape 7, réseau de développement 2124 : démon en production, clé de chaîne de classe C du modèle de production (table d'IC-14), ancres et clôture sur noorcore, dossier vérifié (contrôles 4 et 8) ; TE-14 complément JS-5 : rotation de la seule clé de chaîne relayée au registre vers une clé de classe B"
        }
      ],
      "command": "npx hardhat --config hardhat.config.mjs test test/enregistreur-journal-soi.test.js test/enregistreur-cle-chaine-etape7.test.js test/enregistreur-cle-chaine-etape7-reseau.test.js"
    },
    "threats": [
      "MN-18",
      "MN-96"
    ]
  },
  {
    "id": "TE-15",
    "level": "TE",
    "title": "Construction des images de référence : reproductibilité, `docker inspect`, volume nommé, compagnon d'immuabilité",
    "specs": [
      "CT-8"
    ],
    "covers": [
      "CT-8 EX-4.4",
      "CT-8 EX-3.13",
      "CT-8 EX-3.14",
      "CT-8 EX-3.15",
      "CT-8 EX-3.9"
    ],
    "preconditions": [
      "Fichiers de construction des images (`conteneurs/<nom>/Dockerfile`) ; hôte de test avec moteur de conteneurs ; deux constructions sans cache à des instants différents (`scripts/deploiement/construire-images.mjs --double`, relevé `NOORTRACE_IMAGES_CONDENSES`) ; sans Docker, les essais des images construites sont en attente, condition nommée (EX-3.11)."
    ],
    "steps": [
      "Construire chaque image deux fois ; comparer les condensés ; `docker compose up` ; relever `docker inspect` (compte, racine en lecture seule, sondes) ; copier le répertoire de l'image dans un volume nommé neuf ; vérifier le compagnon (`CAP_FOWNER`, ouverture en lecture)."
    ],
    "oracle": "Condensés égaux ; chaque propriété de la description `images.json` observée ; propriétaire et mode recopiés ; attribut immuable posé.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/deploiement-images.test.js",
          "describe": "images construites (TE-15, TM-24, TM-26, TM-28, base de TA-25)",
          "it": "TE-15, EX-4.4, EX-3.6 : docker inspect de chaque image : point d'entrée = programme, sans Cmd, compte de images.json, répertoire de travail /, plate-forme linux/amd64, créée à SOURCE_DATE_EPOCH (date du commit)"
        },
        {
          "file": "test/deploiement-images.test.js",
          "describe": "images construites (TE-15, TM-24, TM-26, TM-28, base de TA-25)",
          "it": "TE-15, CO-12, EX-4.4 : système de fichiers de chaque image (docker export) : aucun interpréteur de commandes ni /usr/bin/env ; programmes requis présents (flock pour le bail file, chattr et lsattr pour le compagnon) ; /etc/passwd et /etc/group du dépôt ; répertoires d'EX-3.5 aux comptes et modes ; lancement de /bin/sh impossible"
        },
        {
          "file": "test/deploiement-images.test.js",
          "describe": "images construites (TE-15, TM-24, TM-26, TM-28, base de TA-25)",
          "it": "TE-15, recopie dans un volume neuf : la racine d'un volume nommé neuf reprend le propriétaire, le groupe et le mode (bits setgid et collant compris) du répertoire de l'image qui le monte la première, montage en lecture seule compris ; après recopie par l'image du service d'approbation, le démon (10001, groupe 10010) crée sa prise dans /run/noortrace"
        },
        {
          "file": "test/deploiement-images.test.js",
          "describe": "images construites (TE-15, TM-24, TM-26, TM-28, base de TA-25)",
          "it": "EX-3.7, EX-3.8 : pont-fichiers lancé avec la commande exacte de production.yaml (compte 10101, sans réseau, racine en lecture seule, capacités retirées) : sonde en forme exec 0 ; initialize, write_file et list_directory par Streamable HTTP depuis l'espace réseau du pont ; le pont et le serveur tournent sous 10101 sans interpréteur ; le fichier écrit appartient à 10101"
        },
        {
          "file": "test/deploiement-images.test.js",
          "describe": "images construites (TE-15, TM-24, TM-26, TM-28, base de TA-25)",
          "it": "TM-28, EX-3.13 : deux constructions sans cache, depuis deux copies des sources à deux instants, donnent pour chaque image le même condensé, égal à celui de l'image du magasin local ; ligne construction_reproductible = 0"
        },
        {
          "file": "test/deploiement-images.test.js",
          "describe": "images construites (TE-15, TM-24, TM-26, TM-28, base de TA-25)"
        },
        {
          "file": "test/deploiement-images.test.js",
          "describe": "fichiers de construction, sans moteur de conteneurs"
        }
      ],
      "ci_steps": [
        "images noortrace/*, deux constructions sans cache aux mêmes condensés (CT-8 EX-3.13), sans publication",
        "essais des images (TE-15, TM-24, TM-26, TM-28), aucun essai en attente"
      ],
      "command": "npx hardhat --config hardhat.config.mjs test test/deploiement-images.test.js"
    },
    "threats": [
      "MN-22",
      "MN-25"
    ]
  },
  {
    "id": "TE-16",
    "level": "TE",
    "title": "Matrice des pannes de CT-2 §14 rejouée sur le démon : classification des outils, ce qui est rendu à l'hôte, ce qui est journalisé, mode dégradé",
    "specs": [
      "CT-2"
    ],
    "covers": [
      "CT-2 EX-14.1",
      "CT-2 EX-14.2",
      "CT-2 EX-14.3",
      "CT-2 EX-14.4",
      "CT-2 EX-14.5",
      "CT-2 EX-14.6",
      "CT-2 EX-14.7",
      "CT-2 EX-14.8",
      "CT-2 EX-14.9",
      "CT-2 EX-14.10",
      "CT-2 EX-14.11",
      "CT-2 EX-14.12",
      "CT-2 EX-14.18"
    ],
    "preconditions": [
      "Enregistreur `paquets/enregistreur` (étape 4) : démon réel `bin/noortrace --config` et son cœur monté en cours de processus avec des dépendances coupables (stockage, signataire, bail, horloge, service d'approbation simulé, serveur d'outils et fournisseur simulés) ; composant d'ancrage de l'étape 5 branché et support WORM S3 à Object Lock en conteneur pour les lignes « Ancrage », « Registre » et « Support WORM ».",
      "Ligne « clé indisponible » rejouée sur le démon réel en configuration de production avec un signataire de classe B (Vault Transit réel en conteneur, suspendu puis repris) : démon lancé par le superutilisateur et Docker exigés, sinon les cas sont en attente, condition nommée (EX-3.11) ; le travail « parcours-superutilisateur » de `ci.yml` les joue sans attente."
    ],
    "steps": [
      "Pour chaque ligne de la matrice de CT-2 §14.2, couper la dépendance pendant un appel de lecture puis d'écriture ; relever ce qui est rendu à l'hôte, ce qui est journalisé et les événements en attente ; rétablir la dépendance.",
      "Clôturer et exporter le dossier d'un événement scellé après chaque rétablissement ; le vérifier par les deux vérificateurs de CT-6."
    ],
    "oracle": "Comportement égal, ligne par ligne, à la matrice de §14.2 (colonnes E, L et M, rendu à l'hôte, raison, journal d'exploitation) ; événements en attente rejoués à l'identique ; aucun appel d'écriture relayé sans événement durable. Lignes éprouvées par les essais cités : « Stockage indisponible », « Clé indisponible » et « Panne après relais » (démon réel, signataire de classe B suspendu), « Serveur d'outils injoignable », « Délai du serveur d'outils » (dossiers acceptés par le binaire Go), « Fournisseur de modèle », les cinq lignes du service d'approbation et des décisions, « Rédaction au-delà de la borne de temps », « Ancrage » et « Ancrage des points », « Support WORM », « Registre », les deux lignes d'horloge, « Mémoire » (quotas, -31013 et 503), « Bail perdu », « Bail non détenu », les deux lignes de configuration. Les TA- des scénarios « l'enregistreur tombe » et « un prestataire est injoignable » retirent la réponse de chaque ligne.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/enregistreur-signataires-parcours.test.js",
          "describe": "CT-9 TE-16, ligne « clé indisponible » de la matrice de CT-2 §14.2 (et « panne après relais »), rejouée sur le démon réel : Vault suspendu pendant une lecture puis une écriture, puis rétabli"
        },
        {
          "file": "test/enregistreur-matrice-pannes.test.js",
          "describe": "CT-9 TE-16 : matrice des pannes de CT-2 §14.2 rejouée sur le démon réel, ligne par ligne, chaque ligne finie par un dossier vérifié par les deux vérificateurs (référence et binaire Go)"
        },
        {
          "file": "test/enregistreur-mcp-exigences.test.js",
          "describe": "approbation au pas 3 à 7 (EX-4.49, EX-4.50, EX-7.16, 14.2)",
          "it": "14.2, EX-14.6, EX-14.8 : mode dégradé « stockage » : lecture passante relayée, réponse normale, événement en attente ; écriture bloquée ; « clé » bloque tout"
        },
        {
          "file": "test/enregistreur-coeur-reprise.test.js",
          "describe": "enregistreur, cœur : non-régression de la relecture adversariale du cœur (stockage, reprise, bail)",
          "it": "EX-12.8 : fdatasync en erreur (EIO) pour un groupe de trois événements → refusés, segment tronqué à la dernière ligne synchronisée, la chaîne reprend sans eux"
        },
        {
          "file": "test/enregistreur-modele-exigences.test.js",
          "describe": "§14 (colonne M), EX-14.16, §13.5 : pannes et arrêt",
          "it": "stockage indisponible avec failure.modele passant : relayé, pièces gardées en mémoire, événement en attente ; bloquant sinon"
        },
        {
          "file": "test/enregistreur-modele-exigences.test.js",
          "describe": "§14 (colonne M), EX-14.16, §13.5 : pannes et arrêt",
          "it": "mode dégradé « clé » : 503 au format de la route, rien n'est relayé, call_blocked compté"
        },
        {
          "file": "test/enregistreur-mcp-exigences.test.js",
          "describe": "4.4 relais de tools/call (EX-4.19 à EX-4.24, EX-4.43 à EX-4.48)",
          "it": "EX-4.46 : panne du stockage après relais → -31017 avec intent_id, événement gardé en attente"
        },
        {
          "file": "test/enregistreur-mcp-exigences.test.js",
          "describe": "4.4 relais de tools/call (EX-4.19 à EX-4.24, EX-4.43 à EX-4.48)",
          "it": "EX-4.33, EX-4.48 : le serveur meurt pendant l'appel → -31014 et événement ; relance au prochain appel"
        },
        {
          "file": "test/enregistreur-mcp-exigences.test.js",
          "describe": "4.3 agrégation (EX-4.9 à EX-4.18)",
          "it": "EX-4.18 : serveur injoignable omis de la liste, santé `serveur:<alias>`, appel → -31014 sans événement"
        },
        {
          "file": "test/enregistreur-mcp-parcours.test.js",
          "describe": "enregistreur, frontal MCP : parcours de bout en bout (hôtes, connecteur, serveurs stdio, journal vérifié)",
          "it": "l'hôte reçoit la liste agrégée, les résultats relayés, le signal d'approbation, les erreurs de la table de 4.4"
        },
        {
          "file": "test/enregistreur-mcp-parcours.test.js",
          "describe": "enregistreur, frontal MCP : parcours de bout en bout (hôtes, connecteur, serveurs stdio, journal vérifié)",
          "it": "chaque appel a produit un événement scellé ; délégation, politique, approbation et effets conformes (7.2)"
        },
        {
          "file": "test/enregistreur-mcp-parcours.test.js",
          "describe": "enregistreur, frontal MCP : parcours de bout en bout (hôtes, connecteur, serveurs stdio, journal vérifié)",
          "it": "le dossier de chaque appel est accepté par le binaire Go noortrace-verifier (go1.27.3)"
        },
        {
          "file": "test/enregistreur-modele-exigences.test.js",
          "describe": "EX-5.24 : délais du fournisseur",
          "it": "connexion impossible : 504 au format de la route, événement is_error, pièce noortrace_timeout phase connexion"
        },
        {
          "file": "test/enregistreur-modele-exigences.test.js",
          "describe": "EX-5.24 : délais du fournisseur",
          "it": "premier octet au-delà du délai : 504 ; silence au-delà d'idle_timeout_ms pendant un flux : flux clos, forme incomplète"
        },
        {
          "file": "test/enregistreur-mcp-exigences.test.js",
          "describe": "approbation au pas 3 à 7 (EX-4.49, EX-4.50, EX-7.16, 14.2)",
          "it": "14.2 : service d'approbation indisponible : écriture et outil susceptible bloqués (-31010 approbation) ; autre lecture passante, decision autorise, rule null"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "pas 3 : evaluer, charger et matrice de 14.2 (service d'approbation)",
          "it": "14.2, service indisponible, colonne E : une écriture est bloquée (-31010, approbation), sans pièce d'événement ni intention"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "pas 3 : evaluer, charger et matrice de 14.2 (service d'approbation)",
          "it": "EX-7.4 : sans réponse dans policy.approval.timeout_ms (service muet), indisponibilité : -31010 en moins de 3 s"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "pas 3 : evaluer, charger et matrice de 14.2 (service d'approbation)",
          "it": "EX-7.16 : réponse hors des combinaisons (membre manquant, ticket incohérent, rule nulle, jeu absent ou inexploitable, approval non scellé) : -31010, approval_response_invalid"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "14.2 : lectures susceptibles, lectures bloquantes, avant le premier charger",
          "it": "failure.approval_service.lecture bloquant : une lecture non susceptible est bloquée pendant l'indisponibilité"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "pas 5 et 6, mode erreur (EX-4.49, EX-7.12, EX-7.17 à EX-7.22, EX-12.23, CT-3 EX-11.3)",
          "it": "RL-3 : un service compromis qui sert de nouveau l'approbation consommée : -31010 approbation, approval_relay_refused, aucune intention"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "pas 5 et 6, mode erreur (EX-4.49, EX-7.12, EX-7.17 à EX-7.22, EX-12.23, CT-3 EX-11.3)",
          "it": "EX-7.17 : la retenue d'un ticket déjà décidé n'est pas scellée : -31010, identifiant_en_collision"
        },
        {
          "file": "test/enregistreur-sdk-exigences.test.js",
          "describe": "EX-6.4, EX-6.7 : approbation par le SDK (table d'EX-6.7)",
          "it": "EX-6.7, EX-10.23 : pièce « arguments » au-delà de la borne de temps : -31010 redaction pour une écriture, avant l'intention"
        },
        {
          "file": "test/enregistreur-coeur-approbations.test.js",
          "describe": "enregistreur, cœur : interface du service d'approbation (§7.5)",
          "it": "remises refusées : SG-2 (ticket inconnu), SG-5 (signature), SG-6 (seuil), SG-7 (auto-approbation), SG-3 (déjà décidé)"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "mode dégradé et entrées hostiles (14.2, EX-7.5, EX-7.19, EX-9.4)",
          "it": "décision pour un ticket inconnu (SG-2) et remise rejouée (SG-3, avec la décision scellée) : refusées, rien n'est scellé"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "pas 5 et 6, mode erreur (EX-4.49, EX-7.12, EX-7.17 à EX-7.22, EX-12.23, CT-3 EX-11.3)",
          "it": "ré-émission en attente : aucun événement, approval_pending, signal en_attente (CT-3 EX-7.19)"
        },
        {
          "file": "test/enregistreur-mcp-exigences.test.js",
          "describe": "approbation au pas 3 à 7 (EX-4.49, EX-4.50, EX-7.16, 14.2)",
          "it": "EX-4.50 : mode retenir : la requête est retenue jusqu'à la décision approuvée (acquitter held), puis relayée ; délai de rétention → en_attente"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "mode dégradé et entrées hostiles (14.2, EX-7.5, EX-7.19, EX-9.4)",
          "it": "décision remise pendant un mode dégradé : acquitter temporaire, rien n'est inscrit ; ré-émission en_attente ; scellée à la représentation, après la sortie"
        },
        {
          "file": "test/enregistreur-politique-exigences.test.js",
          "describe": "mode dégradé et entrées hostiles (14.2, EX-7.5, EX-7.19, EX-9.4)",
          "it": "expiration atteinte pendant un mode dégradé : différée (approval_expired_deferred), scellée à la sortie ; ré-émission : signal expire"
        },
        {
          "file": "test/enregistreur-ancrage-exigences.test.js",
          "describe": "enregistreur + ancrage : période rejouée à l'horloge réglable (EX-4.12, AN-43, TA-62, EX-4.9), copie WORM d'ancres/ et de la file (EX-5.15, EX-8.14, TM-16), rotation d'urgence",
          "it": "le composant est attaché après l'écrivain (anchoring_attached, contexte depuis le stockage) ; EX-4.12 : avec un prestataire qui ne répond jamais, le tic qui produit et remet un point rend la main sans attendre le réseau"
        },
        {
          "file": "test/enregistreur-journal-soi.test.js",
          "describe": "TE-14 : journal de l'enregistreur sur lui-même, JS-1 à JS-12 de CT-7 §6.1 observés sur le démon réel (CT-2 EX-17.1 à EX-17.4, EX-18.6 ; CT-7 EX-6.1 à EX-6.3)"
        },
        {
          "file": "test/enregistreur-worm-exigences.test.js",
          "describe": "copies de l'écrivain (EX-12.16, EX-12.17, EX-12.29, EX-12.30, EX-12.32, EX-12.33)",
          "it": "panne du support (14.2 « Support WORM ») : copie en échec consignée, jamais bloquante ; le balayage de la supervision la réessaie (EX-12.16) et met à jour noortrace_worm_copy_pending"
        },
        {
          "file": "test/enregistreur-journal-soi.test.js",
          "describe": "TE-14 (JS-9, JS-10) et complément TM-16 sur le support WORM réel (S3 à Object Lock en conteneur) : worm_legal_hold_observed, worm_copy_failed puis reprise, copie conforme d'ancres/",
          "it": "JS-10 perte d'une copie WORM : support coupé (partition TCP entre le démon et le support) pendant la clôture → worm_copy_failed (injoignable) ; support rétabli → le balayage de la supervision copie ce qui manque, noortrace_worm_copy_pending retombe"
        },
        {
          "file": "test/enregistreur-coeur-config.test.js",
          "describe": "horloge (EX-7.9, EX-7.13, 14.2)"
        },
        {
          "file": "test/enregistreur-coeur-config.test.js",
          "describe": "horloge au tic (EX-7.13, EX-12.24)",
          "it": "saut en avant détecté par le tic lui-même (aucun scellement entre-temps) : mode dégradé « horloge », clock_forward_jump, rien n'est clos"
        },
        {
          "file": "test/enregistreur-modele-securite.test.js",
          "describe": "EX-4.47 : quotas de la connexion d'hôte sur la passerelle",
          "it": "requêtes en cours (max_concurrent) : la seconde, pendant un flux, est bloquée (503) ; l'échange suivant passe"
        },
        {
          "file": "test/enregistreur-mcp-exigences.test.js",
          "describe": "4.4 relais de tools/call (EX-4.19 à EX-4.24, EX-4.43 à EX-4.48)",
          "it": "entrées hostiles : requête au-delà de request_max_bytes → -31013 (requete), sans pièce ; `_meta` piégé relayé tel quel mais jamais journalisé"
        },
        {
          "file": "test/enregistreur-ha-exigences.test.js",
          "describe": "cœur et magasin réseau (EX-13.1, EX-13.5, EX-13.6, EX-13.9, EX-13.10, 13.4)",
          "it": "EX-13.6, 14.2 « Bail perdu » : le bail repris par une autre instance → renouvellement refusé, lease_lost, mode dégradé « bail » : écritures et lectures bloquées (raison bail), santé down"
        },
        {
          "file": "test/enregistreur-ha-exigences.test.js",
          "describe": "cœur et magasin réseau (EX-13.1, EX-13.5, EX-13.6, EX-13.9, EX-13.10, 13.4)",
          "it": "EX-13.10 (2) : bail perdu pendant une écriture — repris après le contrôle d'avant fdatasync : la revérification après fdatasync échoue, lease_lost_after_write avec le seq, l'événement n'est pas rendu comme acquis"
        },
        {
          "file": "test/enregistreur-ha-exigences.test.js",
          "describe": "cœur et magasin réseau (EX-13.1, EX-13.5, EX-13.6, EX-13.9, EX-13.10, 13.4)",
          "it": "13.4 pas 1, EX-17.1, 14.2 « Bail non détenu » : instance passive — lease_standby, santé standby, /readyz 503, -31010 bail_non_detenu sans parler au service d'approbation ; elle prend le bail quand l'active le rend, avec une époque plus grande"
        },
        {
          "file": "test/enregistreur-coeur-config.test.js",
          "describe": "démon bin/noortrace",
          "it": "refuse une configuration invalide : code 2, rapport sur stderr, rien n'est ouvert"
        },
        {
          "file": "test/enregistreur-ancrage-parcours.test.js",
          "describe": "enregistreur + ancrage, TE-12 hors réseau public : démon réel, trois ancres sur la racine, dossier vérifié hors ligne par les deux vérificateurs",
          "it": "noortrace-ctl ancrage etat | metriques | retirer-qualification <id> (SIGURG et demande écrite, réponse au journal) ; noortrace-ctl reload recharge le document ancrage-v0 avec la politique (EX-4.9) ; un rechargement d'un document invalide est refusé sans changer l'ancien"
        },
        {
          "file": "test/enregistreur-coeur-attente-bornes.test.js",
          "describe": "enregistreur, CT-2 §14.2 lignes « Mémoire » et « Disque presque plein » sur le chemin du relais (EX-14.9, EX-14.10)",
          "it": "CT-2 §14.2 ligne « Mémoire », EX-14.9 : ${b.nom} atteinte → la lecture suivante est refusée (-31010, reason attente), pending_limit_reached, mode dégradé attente ; EX-14.10 : stockage revenu, file scellée, sortie du mode attente"
        },
        {
          "file": "test/enregistreur-coeur-attente-bornes.test.js",
          "describe": "enregistreur, CT-2 §14.2 lignes « Mémoire » et « Disque presque plein » sur le chemin du relais (EX-14.9, EX-14.10)",
          "it": "CT-2 §14.2 ligne « Mémoire », EX-14.9 : ${b.nom} atteinte → l'échange suivant est bloqué (503 noortrace_degrade, non relayé), pending_limit_reached, mode dégradé attente ; EX-14.10 : stockage revenu, file scellée, sortie du mode attente"
        },
        {
          "file": "test/enregistreur-coeur-attente-bornes.test.js",
          "describe": "enregistreur, CT-2 §14.2 lignes « Mémoire » et « Disque presque plein » sur le chemin du relais (EX-14.9, EX-14.10)",
          "it": "CT-2 §14.2 ligne « Disque presque plein », colonne E : écriture -31010 reason stockage sans relais, ligne disk_low (octets libres) ; puis espace libre au-dessus de min_free_bytes (nouveau cœur, le rechargement étant refusé) : régime normal"
        },
        {
          "file": "test/enregistreur-coeur-attente-bornes.test.js",
          "describe": "enregistreur, CT-2 §14.2 lignes « Mémoire » et « Disque presque plein » sur le chemin du relais (EX-14.9, EX-14.10)",
          "it": "CT-2 §14.2 ligne « Disque presque plein », colonne M « comme le stockage indisponible » : échange de modèle bloqué (503 noortrace_degrade), ligne disk_low"
        }
      ],
      "complement": {
        "phase2_step": 8,
        "blocking": "Partie non écrite, possible dès maintenant sur le dépôt (EX-3.10) : dix lignes de la matrice de CT-2 §14.2 restent à rejouer sur le démon réel jusqu'à un dossier vérifié par les deux vérificateurs de CT-6 (EX-3.5) — « Fournisseur de modèle injoignable ou en erreur », « Service d'approbation en défaut », « Rédaction au-delà de la borne de temps », « Remise refusée », « Décision d'approbation en attente », « Décision remise pendant un mode dégradé », « Expiration atteinte pendant un mode dégradé », « Ancrage (CT-5) indisponible », « Ancrage des points (CT-5) indisponible » et « Registre (CT-4) indisponible » ; elles sont éprouvées une à une par les essais du paquet cités, le plus souvent sur le cœur en cours de processus et sans dossier vérifié. Les seize autres lignes sont rejouées ainsi : quatorze par test/enregistreur-matrice-pannes.test.js (stockage coupé par `chattr +i`, disque presque plein sur un tmpfs, horloge murale par libfaketime : superutilisateur et NOORTRACE_LIBFAKETIME exigés, sinon en attente, condition nommée), « Clé indisponible » par test/enregistreur-signataires-parcours.test.js (Vault en conteneur) et « Support WORM » par test/enregistreur-journal-soi.test.js (JS-10, S3 à Object Lock en conteneur). Étape 8 (tests de bout en bout). Les versions 0.2 à 0.4 rattachaient l'entrée à l'étape 4, faute de signataires des classes A à C (livrés à l'étape 4) et du composant d'ancrage (livré à l'étape 5)."
      }
    },
    "threats": [
      "MN-10",
      "MN-21",
      "MN-26",
      "MN-33"
    ]
  },
  {
    "id": "TE-17",
    "level": "TE",
    "title": "Supervision en charge : alertes prescrites levées sur incident, métriques `noortrace_*`, dossier produit sous charge vérifié",
    "specs": [
      "CT-2",
      "CT-5",
      "CT-8"
    ],
    "covers": [
      "CT-2 §17.4",
      "CT-2 EX-17.5",
      "CT-2 EX-17.6",
      "CT-2 EX-17.7",
      "CT-2 EX-17.8",
      "CT-5 §8.9"
    ],
    "preconditions": [
      "Déploiement de test avec supervision (CT-8 §10) : enregistreur, extracteur et collecteur Prometheus chargé des règles de CT-8 §10.4 à §10.7 ; les deux vérificateurs de CT-6. Les seuils et échéances du déploiement de test (`pending_max_ms`, `min_free_bytes`, `queue.anchor_pending_alert_s`, …) sont abaissés, dans les bornes de leur schéma, pour que chaque condition provocable tienne dans la fenêtre de charge ; le fichier de règles est alors régénéré par la commande de CT-8 EX-10.6 (`node scripts/deploiement/regles.mjs`, livrée avec la supervision) et les valeurs employées sont consignées dans le rapport d'exécution ; une condition dont l'échéance ne peut pas être abaissée assez est marquée non provoquée.",
      "Hôte de test à cadence fixe du harnais de TM-3 (EX-11.9) ; cadence (appels par seconde) et durée de la fenêtre de charge fixées à l'étape 7 et consignées dans le rapport d'exécution.",
      "Intervalle d'évaluation des règles : celui de `deploiement/observabilite/prometheus.yml` (CT-8 EX-10.4) au commit éprouvé, consigné dans le rapport d'exécution ; une règle est comptée déclenchée une fois par transition de l'état inactif à l'état déclenché de ses séries `ALERTS` sur la fenêtre d'observation de la provocation, après sa clause `for`, toutes étiquettes confondues : une règle dont l'expression garde des étiquettes (`instance`, `reason`, `path`…) a une série `ALERTS` par jeu d'étiquettes, et elle compte une transition quand l'ensemble de ses séries passe d'aucune série à l'état déclenché (`firing`) à au moins une ; les transitions simultanées de plusieurs séries d'une même règle comptent une ; une série déjà déclenchée au début de la fenêtre compte zéro ; chaque provocation est maintenue au moins `for` plus deux intervalles d'évaluation, puis levée. La fenêtre d'observation s'entend par provocation : de l'application de la provocation à la résolution, après sa levée, de ses règles attendues ; chaque règle attendue d'une provocation y compte exactement une transition ; une règle commune à plusieurs provocations (`noortrace_appels_bloques` : stockage, quota, rédaction) compte une transition par provocation ; une règle à fenêtre longue (`increase(…[1h])`, `[1d]`) encore déclenchée au début d'une provocation suivante ne peut pas y être attendue : les provocations qui la partagent se jouent après sa résolution, ou dans des fenêtres de charge distinctes consignées dans le rapport d'exécution ; compter une transition par règle sur toute la fenêtre de charge ferait échouer une implémentation correcte."
    ],
    "steps": [
      "Pendant la fenêtre de charge, provoquer chaque condition d'alerte de CT-2 §17.4, de CT-2 EX-17.8 et de CT-5 §8.9 provocable sur le déploiement de test ; une condition qui exige une ressource absente du déploiement (support WORM, source OpenTelemetry, seconde instance, rétention de quatorze jours, réglage de l'horloge système, que la section 16 exclut) est marquée non provoquée dans le rapport d'exécution, qui en consigne la liste ; relever chaque règle déclenchée et sa gravité ; lire `/healthz`, `/readyz` et `/metrics` du démon.",
      "Exporter le dossier d'un appel d'écriture relayé pendant la fenêtre de charge (CT-1 §11) et le vérifier par les deux vérificateurs de CT-6."
    ],
    "oracle": "Unité de comptage : la règle d'alerte de CT-8 §10.4 à §10.7 identifiée par son étiquette `exigence`. Pour chaque condition provoquée, la règle de cette condition (étiquette nommant la prescription : CT-2 §17.4, CT-2 EX-17.8, CT-5 §8.9 ; une règle par condition d'une ligne à « ou », CT-8 EX-10.1) passe à l'état déclenché exactement une fois pendant la fenêtre d'observation ; les autres règles de la même prescription ne sont attendues que si leur condition est provoquée et restent silencieuses sinon ; une condition est provoquée quand elle survient pendant la fenêtre par l'effet d'une provocation, directement ou par cascade (stockage indisponible, puis appels bloqués et événements en attente ; prestataire coupé, puis ancre en retard) ; les règles attendues d'une provocation sont celles de la condition provoquée et de ses conséquences, nommées dans le rapport d'exécution avant la provocation ; une règle qui se déclenche hors de cette liste est un échec ; sous la charge nominale, hors provocation, aucune règle n'est déclenchée ni en cours de clause, sauf une règle d'absence (`absent(…)` à clause `for`) dont la source n'est pas montée au déploiement de test (relevés hors du composant de CT-8 EX-10.9, procès-verbal de sauvegarde de CT-8 EX-11.5) : elle est attendue en cours de clause, jamais déclenchée, sa clause dépassant la fenêtre de charge, et le rapport d'exécution la nomme ; la règle de la cible de TM-1 (`noortrace_latence`) est relevée sans être jugée hors du système de référence (complément) ; la liste peut nommer toute règle de CT-8 §10.4 à §10.7, celles du registre (`noortrace_registre_*`, CT-4) comprises, que la condition entraîne, chaque conséquence y étant inscrite avant la provocation avec la chaîne causale qui la justifie ; une conséquence non justifiée est un défaut du rapport, relu par l'examinateur ; les deux exemples de cascade ci-dessus ne sont pas limitatifs ; deux règles levées par une même cause (« Mode dégradé » `horloge` et « Horloge ») comptent chacune une fois, cet exemple illustrant le comptage sans exiger la provocation de l'horloge ; les trois alertes du registre des gels : une seule alerte critique par cause (CT-2 EX-17.7), clause jouée seulement si un support WORM est monté ; sinon ses conditions figurent dans la liste des conditions non provoquées et la clause n'est pas jouée. La gravité relevée (étiquette `severity` de la règle déclenchée) doit égaler celle de la table de CT-8 §10.4 à §10.7, qui fait foi (CT-8 EX-10.1) ; une gravité différente est un échec (le fichier de règles ne suit pas sa table, ce que TV-76 éprouve aussi sans les composants) ; un écart entre la table de CT-8 et la prescription de CT-2 §17.4 ou de CT-5 §8.9 est consigné, non jugé par le test. Chaque métrique de la table CT-2 §17.2 et de CT-5 EX-8.15 est présente avec exactement ses étiquettes : « présente » signifie déclarée par son nom dans l'exposition `/metrics` du démon (ligne `# TYPE` ; un histogramme par ses séries `_bucket`, `_sum` et `_count`, avec l'étiquette `le`), lue sur le démon et non chez le collecteur, qui ajoute `instance` et `job` ; les séries d'étiquettes exigées sont celles que le montage de test crée ; une métrique d'une fonction absente du montage (support WORM, source OpenTelemetry, composant d'ancrage non branché : CT-2 §17.2, révision 0.11) est déclarée mais peut n'avoir aucune série (le compte de CT-8 §10.2 est à aligner sur la table de CT-2 : PD-27). Le dossier exporté sous charge : aucune vérification en échec, verdict `incomplet`, code 3 des deux vérificateurs pour les raisons `piece_essai` (clé d'enregistreur d'essai : CT-6 EX-6.26, décision du porteur du 2026-11-23 ; code 0 avant) et `confiance_non_ancree` (dossier vérifié sans ancres : complément du 2026-12-27 de CT-6 EX-6.26), énoncé identique.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/supervision-collecteur.test.js",
          "describe": "CT-9 TE-17 : conditions d'alerte de CT-2 §17.4 et d'EX-17.8, provoquées ou marquées non provoquées (liste du rapport d'exécution)",
          "it": "TE-17, liste des conditions : chaque alerte de CT-2 §17.4 (table générale et table d'EX-17.8) est provoquée par une provocation du montage ou marquée non provoquée avec son motif ; la gravité attendue de chaque règle d'une provocation est celle de la table de CT-8 §10.4 à §10.7 ; son étiquette exigence nomme la prescription"
        },
        {
          "file": "test/supervision-collecteur.test.js",
          "describe": "CT-9 TE-17 : supervision en charge — démon réel de l'enregistreur sous charge à cadence fixe, extracteur, sonde et collecteur Prometheus 3.5.0 chargé des règles de référence (CT-2 §17.4, EX-17.5 à EX-17.8 ; CT-5 §8.9)",
          "it": "TE-17, nominal : sous la charge à cadence fixe, les 99 règles régénérées depuis la configuration du montage sont chargées et saines à 15 s, les cibles enregistreur (role active) et hote collectées ; aucune règle déclenchée ni en cours de clause, hors noortrace_latence (cible de TM-1, relevée, non jugée) et quatre règles d'absence en cours de clause ; /healthz ok, /readyz 200, /metrics l'exposition"
        },
        {
          "file": "test/supervision-collecteur.test.js",
          "describe": "CT-9 TE-17 : supervision en charge — démon réel de l'enregistreur sous charge à cadence fixe, extracteur, sonde et collecteur Prometheus 3.5.0 chargé des règles de référence (CT-2 §17.4, EX-17.5 à EX-17.8 ; CT-5 §8.9)",
          "it": "TE-17, provocation « stockage indisponible » (espace libre sous min_free_bytes, RB-1) : mode dégradé stockage, appels d'écriture bloqués, événements en attente (non vide, ancienne) et ligne disk_low — chaque règle attendue passe exactement une fois à l'état déclenché, à la gravité de la table, se résout après la levée, et aucune autre règle ne se déclenche"
        },
        {
          "file": "test/supervision-collecteur.test.js",
          "describe": "CT-9 TE-17 : supervision en charge — démon réel de l'enregistreur sous charge à cadence fixe, extracteur, sonde et collecteur Prometheus 3.5.0 chargé des règles de référence (CT-2 §17.4, EX-17.5 à EX-17.8 ; CT-5 §8.9)",
          "it": "TE-17, provocation « quota d'un hôte » (octets reçus au-delà de received_bytes_per_minute) : noortrace_quota_hote (mineure) et noortrace_appels_bloques (majeure) passent chacune exactement une fois à l'état déclenché, se résolvent, et aucune autre règle ne se déclenche"
        },
        {
          "file": "test/supervision-collecteur.test.js",
          "describe": "CT-9 TE-17 : supervision en charge — démon réel de l'enregistreur sous charge à cadence fixe, extracteur, sonde et collecteur Prometheus 3.5.0 chargé des règles de référence (CT-2 §17.4, EX-17.5 à EX-17.8 ; CT-5 §8.9)",
          "it": "TE-17, provocation « serveur d'outils injoignable » (processus stdio arrêté à chaque relance) : noortrace_mode_degrade_serveur (mineure, raison serveur:<alias>) passe exactement une fois à l'état déclenché, avec ses conséquences nommées (quota de l'hôte par les appels en vol), se résout quand le serveur revient, et aucune autre règle ne se déclenche"
        },
        {
          "file": "test/supervision-collecteur.test.js",
          "describe": "CT-9 TE-17 : supervision en charge — démon réel de l'enregistreur sous charge à cadence fixe, extracteur, sonde et collecteur Prometheus 3.5.0 chargé des règles de référence (CT-2 §17.4, EX-17.5 à EX-17.8 ; CT-5 §8.9)",
          "it": "TE-17, métriques : chaque métrique de la table de CT-2 §17.2 et de CT-5 EX-8.15 est déclarée par son nom et son type (ligne # TYPE) dans /metrics du démon, lu sur le démon ; chaque série présente porte exactement un jeu d'étiquettes de la table ; un histogramme observé a ses séries _bucket (étiquette le), _sum et _count"
        },
        {
          "file": "test/supervision-collecteur.test.js",
          "describe": "CT-9 TE-17 : supervision en charge — démon réel de l'enregistreur sous charge à cadence fixe, extracteur, sonde et collecteur Prometheus 3.5.0 chargé des règles de référence (CT-2 §17.4, EX-17.5 à EX-17.8 ; CT-5 §8.9)",
          "it": "TE-17, dossier : un appel d'écriture relayé pendant la fenêtre de charge, exporté après la clôture de sa période (noortrace-ctl close-period --now, développement), est vérifié par les deux vérificateurs de CT-6 : aucune vérification en échec, clé d'enregistreur d'essai et dossier vérifié sans ancres : verdict incomplet, code 3, raisons piece_essai et confiance_non_ancree, énoncé identique"
        }
      ],
      "complement": {
        "phase2_step": 8,
        "blocking": "Rattaché à la porte 2 (étape 8) : la règle noortrace_latence porte la cible de TM-1 (ligne « La latence ajoutée mesurée respecte l'objectif de CT-2 » de la section 14) ; hors du système de référence son état dépend de la machine et TE-17 la relève sans la juger ; système de référence absent : aucune machine de référence n'est acquise (décision du plan du 13 novembre 2026) ; valeurs relevées dans l'environnement de construction publiées hors référence (counts_for_targets faux)"
      }
    },
    "threats": [
      "MN-29"
    ]
  },
  {
    "id": "TE-18",
    "level": "TE",
    "title": "Export du dossier par `noortrace-ctl dossier exporter` sur le démon : désignation, refus dans leur ordre, répertoire des exports et ses droits, écriture atomique, lignes du journal d'exploitation",
    "specs": [
      "CT-2",
      "CT-7"
    ],
    "covers": [
      "CT-2 EX-15.9",
      "CT-2 EX-15.10",
      "CT-2 EX-15.11",
      "CT-2 EX-15.12",
      "CT-2 EX-15.13",
      "CT-2 EX-15.14",
      "CT-2 EX-15.15",
      "CT-7 EX-3.16"
    ],
    "preconditions": [
      "Démon de l'enregistreur de l'étape 4 avec la commande d'export de CT-2 §15.7 (révision 0.8) et `noortrace-ctl` ; journal de test avec une période close et une période ouverte, un appel approuvé par ticket et sa continuation, des tickets refusé, expiré et non décidé ; répertoire des exports au compte du démon et au groupe des lecteurs, en `2750` ; les deux vérificateurs de CT-6."
    ],
    "steps": [
      "Exporter par `--seq`, par `--dernier` et par `--ticket` ; rejouer chaque refus d'EX-15.12 : période non close, destination existante, non vide, hors du volume, par un lien symbolique, lien posé pendant l'écriture ; en production, répertoire des exports d'un autre propriétaire, ouvert aux autres comptes, inscriptible par son groupe ou sans bit setgid, parent d'un autre groupe ou sans bit setgid.",
      "Interrompre un export, puis redémarrer le démon ; écrire au démon des demandes inconnue, illisible, hors de son domaine et périmée, puis des demandes `rotation-urgence` et `ancrage` ; valider des configurations dont `exports_dir` est `storage.root`, l'un de ses parents ou l'un de ses descendants.",
      "Vérifier chaque dossier exporté par les deux vérificateurs ; lire le journal d'exploitation, `supervision.ops_log.level` valant `error`."
    ],
    "oracle": "Chaque refus rend, dans l'ordre d'EX-15.12, son message et son code, sans dossier ni répertoire partiel à la destination ; `--ticket` retient le premier événement `executee` qui porte l'approbation, jamais la continuation, et refuse un ticket refusé, expiré, non décidé ou inconnu (EX-15.11) ; le dossier est en `0750` et ses fichiers en `0640`, du groupe des lecteurs (EX-15.13, CT-7 EX-3.16) ; le reste `.noortrace-partiel-<request_id>` d'un export interrompu est supprimé à l'acquisition du bail ; une ligne `dossier_exported` ou `dossier_export_refused` par demande, avec son `request_id`, quel que soit le niveau du journal (EX-15.14) ; une demande inconnue, illisible, hors de son domaine ou périmée n'a aucun effet et donne `ctl_request_refused`, les demandes `rotation-urgence` et `ancrage` exécutent leur seule action (EX-15.10) ; `exports_dir` emboîté avec `storage.root` est refusé à la validation ; chaque dossier exporté : aucune vérification en échec, verdict `incomplet`, code 3 des deux vérificateurs (approbateurs et clé d'essai : CT-6 EX-6.26, EX-8.12 ; avec `--exiger 7`, raisons `exigence_non_remplie` et `piece_essai`), énoncé identique.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/enregistreur-export-dossier.test.js",
          "describe": "TE-18 : noortrace-ctl dossier exporter sur le démon réel à horloge réglable (CT-2 EX-15.9 à EX-15.14, CT-7 EX-3.16)"
        },
        {
          "file": "test/enregistreur-export-dossier.test.js",
          "describe": "export en cours de processus (exporterDemande) : aucune période close ; en production, droits du répertoire des exports et groupe du parent (CT-2 EX-15.12 ordre 2, EX-15.13 point 2, CT-7 EX-3.16)"
        },
        {
          "file": "test/enregistreur-export-ancrage.test.js",
          "describe": "TE-18 avec le composant d'ancrage branché : dossier produit par l'exportateur de CT-5 dans le répertoire temporaire, entetes-bitcoin.json, dossier_reexport_due (CT-2 EX-15.13, EX-15.14 ; CT-5 EX-10.5)"
        },
        {
          "file": "test/enregistreur-demandes-demon.test.js",
          "describe": "demandes du démon (CT-2 EX-15.10 pas 5) : lecture et refus, sans rien exécuter"
        },
        {
          "file": "test/enregistreur-demandes-demon.test.js",
          "describe": "EX-15.15 (révision 0.9) : erreur imprévue pendant une demande (traiterDemande sur un cœur d'essai)"
        },
        {
          "file": "test/enregistreur-demandes-demon.test.js",
          "describe": "demandes du démon sur le démon réel à horloge réglable (journal d'exploitation de niveau error)"
        },
        {
          "file": "test/enregistreur-demandes-demon.test.js",
          "describe": "noortrace-ctl cle rotation-urgence et ancrage : demande par création exclusive (CT-2 EX-15.10 pas 3 et 4, table de §22)"
        }
      ]
    },
    "threats": [
      "MN-99"
    ]
  },
  {
    "id": "TE-19",
    "level": "TE",
    "title": "Service d'approbation de la révision 0.5 de CT-3 : document de configuration, état chiffré, annuaire persistant, liste des tickets",
    "specs": [
      "CT-3"
    ],
    "covers": [
      "CT-3 EX-7.30",
      "CT-3 EX-10.12",
      "CT-3 EX-10.14",
      "CT-3 EX-12.21",
      "CT-3 EX-12.22",
      "CT-3 EX-13.38"
    ],
    "preconditions": [
      "Service d'approbation de la révision 0.5 de CT-3, lancé par `noortrace-approbation --config` sur un document `configuration-approbation-v0`, avec une clé de stockage de 32 octets ; jeu d'approbateurs lu sur le réseau Hardhat en mémoire."
    ],
    "steps": [
      "Contrôler par `noortrace-approbation valider-configuration` l'exemple d'EX-10.12, puis une variante par code de sa table (`rpc_non_declare`, `rpc_tls`, `tls_exige`, `authentification_exigee`, `jeton_exige_production`, `jetons_egaux`, `escalade_non_croissante`, `webhook_http`) et un secret illisible.",
      "Démarrer ; ouvrir, décider et laisser ouverts des tickets ; inscrire et valider une adresse dans l'annuaire ; arrêter, puis reprendre ; recopier un enregistrement chiffré sous une autre nature ou un autre numéro et altérer l'instantané, puis reprendre.",
      "Appeler `tickets` sur le canal de la console, sans puis avec `related_to`."
    ],
    "oracle": "Chaque variante est refusée avec son code et son pointeur, sans la valeur d'un secret, et l'exemple est accepté ; sous `state_dir/etat/`, répertoires en `0700` et fichiers en `0600`, chaque enregistrement est le base64 de `nonce ‖ chiffré ‖ étiquette` que `node:crypto` déchiffre en AES-256-GCM avec les données associées d'EX-7.30 ; un enregistrement recopié sous une autre nature ou un autre numéro ne se déchiffre pas, et le service refuse de démarrer sur un instantané altéré ; l'annuaire et les défis non expirés sont relus à la reprise selon la préséance d'EX-13.38 ; chaque ticket de `tickets` porte `contest_ms` et `contest`, et `related` suit EX-12.21 (refus de `consulter` d'abord, au plus 20 tickets, ordre, aucun argument), conforme à `console-service-v0`.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/approbation-service-configuration.test.js",
          "describe": "service d'approbation : configuration de la révision 0.5 (EX-10.12)"
        },
        {
          "file": "test/approbation-service-persistance.test.js",
          "describe": "service d'approbation : état chiffré et annuaire persisté (EX-7.30, EX-13.37, EX-13.38)"
        },
        {
          "file": "test/approbation-service-console.test.js",
          "describe": "TE-19 : tickets enrichis (EX-12.21)"
        },
        {
          "file": "test/approbation-service-console.test.js",
          "describe": "révision 0.6 : vue avant le gel, intention de la requête (EX-12.14, EX-7.24)"
        }
      ]
    },
    "threats": []
  },
  {
    "id": "TE-20",
    "level": "TE",
    "title": "Serveur de console : document de configuration, adresses, santé et sonde, système d'identité local, sessions, garde d'hôte et relais",
    "specs": [
      "CT-3"
    ],
    "covers": [
      "CT-3 EX-10.13",
      "CT-3 EX-10.14",
      "CT-3 EX-13.43",
      "CT-3 EX-13.44",
      "CT-3 EX-13.47",
      "CT-3 EX-13.48",
      "CT-3 EX-13.49"
    ],
    "preconditions": [
      "Serveur de console de la révision 0.5 de CT-3, lancé par `noortrace-console --config` sur un document `configuration-console-v0`, en `developpement` avec le système d'identité local ; service d'approbation de TE-19, ou service simulé qui rend les réponses, les erreurs et les statuts du canal de la console (le relais vers le service réel est éprouvé par TI-14)."
    ],
    "steps": [
      "Contrôler par `noortrace-console valider-configuration` l'exemple d'EX-10.13 et une variante par code de sa table, dont le système local en `production`.",
      "Demander chaque chemin de la table d'EX-13.43 et un chemin hors table ; lancer `noortrace-console sonde` avec le service joignable, puis injoignable ; se connecter par le système local, avec un mauvais mot de passe puis trop tôt ; dépasser `reauth_max_age_s`, puis l'âge des sessions.",
      "Envoyer des requêtes d'un autre `Host`, sans `Origin` ou d'une autre origine, sans `Content-Type: application/json`, de plus de 65 536 octets, et relayer chaque méthode de la table d'EX-12.13 puis une méthode hors table."
    ],
    "oracle": "Chaque variante refusée avec son code ; les chemins servis et les 404, 405 et 413 suivent EX-13.43 ; `GET /v0/sante` est conforme à `$defs/reponse_sante` et l'appel au service gardé 5 s, la sonde rend 0 ou 1 selon EX-13.44 ; identités `utilisateur <domain> <name>`, `identifiants_refuses` et `essai_trop_tot` (EX-13.47) ; sessions en mémoire seulement, détruites à la reconnexion, `reauthentification_requise` au-delà de `reauth_max_age_s` (EX-13.48) ; `hote_refuse` (421), `origine_refusee` (403), `requete_invalide` (400) avant tout autre traitement, aucun en-tête `Access-Control-Allow-*`, réponse du service rendue telle quelle (EX-13.49) ; refus au démarrage rapportés selon CT-3 EX-10.14.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/exploitation-console-serveur-configuration.test.js",
          "describe": "serveur de console : configuration (EX-10.13, contrat 2.3)"
        },
        {
          "file": "test/exploitation-console-serveur-http.test.js",
          "describe": "serveur de console : HTTP, système local, sessions, relais, santé, sonde (TE-20)"
        },
        {
          "file": "test/exploitation-console-serveur-http.test.js",
          "describe": "retour limité aux écrans, en-têtes de 2.6 sur chaque réponse",
          "it": "chaque réponse reçue porte les en-têtes de 2.6, la CSP exacte (carte du manifeste), aucun Access-Control-Allow-*, aucun autre cookie"
        }
      ]
    },
    "threats": [
      "MN-47"
    ]
  },
  {
    "id": "TE-21",
    "level": "TE",
    "title": "Paquet client produit par l'outil du registre à la fin de l'inscription, puis contrôlé à la réception par le client",
    "specs": [
      "CT-4"
    ],
    "covers": [
      "CT-4 EX-7.18",
      "CT-4 EX-7.19",
      "CT-4 EX-7.20",
      "CT-4 EX-7.21",
      "CT-4 EX-7.22",
      "CT-4 EX-7.30"
    ],
    "preconditions": [
      "Outil de référence `scripts/registre/noortrace-registre.mjs` avec la commande `paquet-client` (CT-4 EX-7.30) ; dossier fini des vecteurs de CT-4 et captures construites hors ligne ; sur le réseau de développement, quand il est disponible, le client fictif de TE-22 ; sans réseau de développement, la partie qui le demande est en attente, condition nommée (EX-3.11)."
    ],
    "steps": [
      "Produire le paquet du client inscrit ; le contrôler comme le client (EX-7.22) ; rejouer le contrôle sur des copies altérées : fichier en trop, fichier manquant, ordre de la liste, SHA-256 ou longueur faux, `org_id` différent, capture incomplète, fichier qui contient une clé, une graine ou un jeton ; produire le paquet du client de TE-22 par l'outil et par l'application et les comparer."
    ],
    "oracle": "Le répertoire porte exactement les fichiers d'EX-7.18, écrits selon EX-7.18 ; `paquet-client.json` et le gabarit sont conformes à `paquet-client-v0` et chaque membre non nul du gabarit à la propriété de même nom de `configuration-approbation-v0` (EX-7.19, EX-7.20) ; le paquet sain passe le contrôle ; chaque copie altérée est refusée au point d'EX-7.21 ou d'EX-7.22 qui la vise ; aucun fichier ne contient de secret ; chaque refus porte le code d'EX-7.30 du point qu'il vise ; le paquet de l'application et celui de l'outil ne diffèrent que par les membres qu'EX-7.24 exclut, `source` compris ; `secrets_checked` nomme les options cherchées et leur nombre, égal des deux côtés.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/registre-paquet-client.test.js",
          "describe": "TE-21 — paquet client produit puis contrôlé par l'outil de référence (CT-4 §7.13, EX-7.18 à EX-7.22)"
        },
        {
          "file": "test/registre-paquet-client.test.js",
          "describe": "CT-4 §13, révision 0.7 : operations-registre-v0#/$defs/sortie admet la commande paquet-client et ses codes, sans complément"
        },
        {
          "file": "test/inscription-paquet.test.js",
          "describe": "inscription : paquet client produit par l'application (CT-4 §7.13, EX-7.18 à EX-7.22, TE-21)"
        },
        {
          "file": "test/inscription-reseau.test.js",
          "describe": "inscription : client fictif inscrit par l'application et l'agent sur le réseau de développement 2124 (EX-7.24, EX-7.15)",
          "it": "TE-21 chaîné : le paquet de l'application et celui de l'outil de référence pour le client de 2124 rendent la même sortie paquet-client, les mêmes fichiers hors du manifeste, et passent EX-7.22 ; l'archive se remet par l'interface"
        }
      ]
    },
    "threats": []
  },
  {
    "id": "TE-22",
    "level": "TE",
    "title": "Application d'exploitant : interface web et agent séparé conduisent l'inscription avec les sorties de l'outil de référence",
    "specs": [
      "CT-4"
    ],
    "covers": [
      "CT-4 EX-7.8",
      "CT-4 EX-7.9",
      "CT-4 EX-7.23",
      "CT-4 EX-7.24",
      "CT-4 EX-7.25",
      "CT-4 EX-7.26",
      "CT-4 EX-7.27",
      "CT-4 EX-7.28",
      "CT-4 EX-7.29"
    ],
    "preconditions": [
      "Application d'exploitant de CT-4 §7.14 : interface web et agent sous deux comptes du système, reliés par une prise de domaine Unix ; réseau de développement (TE-4)."
    ],
    "steps": [
      "Conduire par l'application les pas de 7.1 et la production du paquet pour un client fictif, puis les mêmes pas par l'outil de référence sur un second client ; relever chaque champ de chaque page et chaque méthode de l'agent ; demander une administration du jeu et un approvisionnement sans, puis avec la confirmation hors bande ; joindre l'agent depuis un autre compte et par une adresse IP.",
      "Complément du 2026-11-25 de CT-4 (décisions du porteur : outil d'inscription, EX-7.8, EX-7.9, EX-7.23, EX-7.26) : lire la phrase de la durée que couvre un versement sur chaque écran qui en montre un, dans les cinq cas (inscription, complément avant et après, montant hors formule, consommation prévue absente, réglage inconnu) et sans aucun prix ; produire la fiche de contrôle des adresses des approbateurs par sa route et sa page, la faire confirmer, demander les pas 2 à 5 sans puis avec cette confirmation, changer le dossier et les noms après une confirmation, confirmer une version d'avant ; relever les frais de l'instance écrits par l'agent et les corps envoyés aux routes existantes."
    ],
    "oracle": "Dossiers, envois, captures et paquet de mêmes formes et mêmes états que ceux de l'outil de référence (EX-7.24) ; aucun champ ni aucune méthode ne reçoit une clé, une graine, une mnémonique, un jeton ou un mot de passe (EX-7.25) ; aucune demande d'administration ni aucun approvisionnement sans confirmation consignée (EX-7.26) ; aucun condensé du registre signé par l'application (EX-7.27) ; l'agent n'écoute qu'une prise et refuse un pair d'un autre compte (EX-7.28) ; les refus de la table de 7.11 que les travaux offerts peuvent rendre, `administrer-jeu` compris (`cle_revoquee`, qu'aucun travail offert n'atteint, est sans objet) ; une étape `echec` déjà accomplie passe à `capturee` par `capturer --transaction --dossier` (EX-7.29). Écrans (complément du 2026-11-18 de CT-4 EX-7.25 et EX-7.26) : aucune aide de saisie n'envoie rien (le fichier de la pièce ne part pas, l'empreinte calculée est celle de `sha256sum`, l'instant converti est celui du champ envoyé, sous plusieurs fuseaux) ; aucun choix n'est demandé pour envoyer un document signé (le bouton nomme notre compte d'envoi, l'envoi par une référence est une action rangée), et la route reçoit ce qu'elle recevait ; chaque fiche d'enregistreur se colle telle quelle dans sa zone, la liste envoyée est celle de la saisie à la main, et une première zone vide est refusée avec sa raison ; la mention « confirmation hors bande absente » reste mot pour mot sous sa phrase courante ; aucun mot de technicien au premier niveau des écrans (liste publiée dans `test/fixtures/inscription/langage.mjs`) ; les crédits d'écriture sont expliqués une fois, juste après leur première mention, sans durée ; le calcul de l'empreinte d'une pièce hors du formulaire n'envoie aucune requête et ne remplit aucun champ ; l'instant exact, l'identité entière et l'identifiant de l'action d'une confirmation notée restent lisibles sans rien ouvrir, et la relecture donne l'instant exact avant le clic qui note. Complément du 2026-11-25 : les phrases de la durée sont, mot pour mot, celles d'EX-7.9, N venant de `provision_days` des frais que l'agent écrit dans ses données et b de la consommation prévue du dossier, aucun nombre de jours sans consommation prévue, aucun prix, aucune devise ni montant en monnaie nulle part ; la fiche de contrôle est un fichier texte canonique (le même dossier et les mêmes noms donnent les mêmes octets, sans le nom interne), son empreinte le SHA-256 de ce fichier, la page en donne les mêmes lignes ; sans confirmation `jeu_approbateurs` citant l'empreinte de la fiche du dossier tel qu'il est, les pas 2 à 5 sont refusés (`confirmation_absente`, « confirmation hors bande absente »), aucun travail créé, aucune sortie, rien d'envoyé ; une confirmation d'une autre version est consignée, dite « ne vaut plus » et ne débloque rien ; le déploiement du jeu consomme la confirmation de la version courante ; les noms des approbateurs et les versions de la fiche restent hors du dossier, des sorties, du paquet et de toute requête au nœud ; les corps envoyés aux routes existantes sont identiques octet pour octet (EX-7.8, EX-7.9, EX-7.23, EX-7.26).",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/inscription-application.test.js",
          "describe": "inscription : application d'exploitant, interface Next.js et agent réel (TE-22, EX-7.23 à EX-7.28)"
        },
        {
          "file": "test/inscription-application.test.js",
          "describe": "fiche de contrôle des adresses des approbateurs et durée d'un versement (décisions du porteur du 2026-11-25 ; CT-4 EX-7.8, EX-7.9, EX-7.23, EX-7.26)"
        },
        {
          "file": "test/inscription-agent.test.js",
          "describe": "inscription : agent d'inscription sur le réseau Hardhat 31337 (CT-4 §7.14, EX-7.23 à EX-7.28)"
        },
        {
          "file": "test/inscription-agent.test.js",
          "describe": "inscription : transport JSON-RPC de l'agent, réponse lue par morceaux et bornée (CT-4 EX-7.1)"
        },
        {
          "file": "test/registre-paquet-client.test.js",
          "describe": "CT-4 EX-7.29 (révision 0.7) : reprise d'une étape echec déjà accomplie et funding nul, par l'outil de référence sur le réseau Hardhat en mémoire"
        },
        {
          "file": "test/inscription-reseau.test.js",
          "describe": "inscription : client fictif inscrit par l'application et l'agent sur le réseau de développement 2124 (EX-7.24, EX-7.15)"
        },
        {
          "file": "test/inscription-presentation.test.js",
          "describe": "inscription : présentation de l'interface d'exploitant (complément du 2026-11-17)"
        },
        {
          "file": "test/inscription-presentation.test.js",
          "describe": "fiche de contrôle des adresses des approbateurs et frais de l'instance (décisions du 2026-11-25 ; src/commun/fiche-controle.mjs, src/commun/frais.mjs)"
        },
        {
          "file": "test/inscription-presentation-chromium.test.js",
          "describe": "inscription : écrans de l'interface d'exploitant dans Chromium (complément du 2026-11-17)"
        },
        {
          "file": "test/theme-commun.test.js",
          "describe": "thème commun des écrans : un même bloc, à l'octet, dans les trois feuilles de style"
        }
      ],
      "ci_steps": [
        "outil d'inscription, écrans de l'interface d'exploitant dans Chromium, aucun essai en attente"
      ]
    },
    "threats": []
  },
  {
    "id": "TE-23",
    "level": "TE",
    "title": "Page de vérification : le vérificateur compilé en WebAssembly rend dans le navigateur le rapport du binaire",
    "specs": [
      "CT-6"
    ],
    "covers": [
      "CT-6 EX-18.1",
      "CT-6 EX-18.2",
      "CT-6 EX-18.3",
      "CT-6 EX-18.4",
      "CT-6 EX-18.5",
      "CT-6 EX-18.6",
      "CT-6 EX-18.7",
      "CT-6 EX-18.8",
      "CT-6 EX-18.9",
      "CT-6 EX-18.10",
      "CT-6 EX-18.11",
      "CT-6 EX-18.12",
      "CT-6 EX-18.13"
    ],
    "preconditions": [
      "Artefact `noortrace-verifier.wasm` et fichiers de la page construits deux fois par la recette de CT-6 §18 ; hébergement de test qui sert les en-têtes d'EX-18.12 sur une origine propre ; un navigateur de chacun des moteurs Blink, Gecko et WebKit : en intégration continue, ceux de Playwright 1.56.1 ; sur un poste qui n'a que Chromium, Gecko et WebKit sont en attente ; la dernière version publiée de chacun est celle de l'épreuve qui précède la publication d'une version de la page (CT-6 EX-18.13) ; `unshare` (droit superutilisateur ou espaces de noms d'utilisateur) pour l'arbre `/entrees` d'EX-18.10 ; binaire `linux/amd64` de la même version."
    ],
    "steps": [
      "Comparer les SHA-256 des deux constructions et les fichiers de la page ; vérifier dans chaque navigateur chacun des dossiers de `spec/vecteurs/ct-1/dossiers` et de `spec/vecteurs/ct-6/dossiers`, avec et sans fichier d'ancres, d'en-têtes Bitcoin et options ; servir un artefact dont un octet est changé ; relever les requêtes réseau de la page."
    ],
    "oracle": "Deux constructions aux mêmes octets (EX-18.4) ; rapport lisible, rapport JSON, sortie d'erreur et code égaux, octet pour octet, à ceux du binaire sur les mêmes entrées (EX-18.10) ; un artefact altéré n'est pas compilé et aucun rapport n'est affiché (EX-18.5) ; aucune requête ne quitte l'origine et aucun fichier choisi n'est envoyé (EX-18.11, EX-18.12) ; les trois moteurs donnent le même résultat (EX-18.13). Écrans (complément du 2026-11-18 de CT-6 EX-18.2, EX-18.5, EX-18.7 et EX-18.9) : la phrase courante de chaque code de retour, celle de chaque avertissement et les lignes « ce que ce résultat ne dit pas » sont, mot pour mot et dans les deux langues, celles des tables d'EX-18.9 ; le code et son sens, l'énoncé et le texte de chaque avertissement restent affichés en entier ; la phrase d'un contrôle non fait suit la table d'EX-18.9 d'après la raison, le contrôle et les pièces ajoutées à l'étape 2 ; après un refus, « Vérifier » est inactif ; la page ne calcule aucun statut ; la phrase d'EX-18.2 reste affichée, hors de tout bloc replié ; un contrôle réussi qu'un avertissement de la table « sans valeur de preuve » vise se dit « Sans valeur de preuve », ne compte ni parmi les réussis ni comme prouvé, et « En résumé » ne le dit pas réussi ; un contrôle des signatures fait avec les clés ou les approbateurs du dossier le dit, d'après le seul rapport.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/verification-page-construction.test.js",
          "describe": "page de vérification : construction reproductible et fichiers produits (CT-6 EX-18.3, EX-18.4, EX-18.6)"
        },
        {
          "file": "test/verification-page-identite.test.js",
          "describe": "page de vérification : même rapport que le binaire (CT-6 EX-18.10)"
        },
        {
          "file": "test/verification-page-sources.test.js",
          "describe": "page de vérification : lecture des archives (CT-6 EX-18.7)"
        },
        {
          "file": "test/verification-page-sources.test.js",
          "describe": "page de vérification : arbre présenté au programme (CT-6 EX-18.8)"
        },
        {
          "file": "test/verification-page-sources.test.js",
          "describe": "page de vérification : libellés (CT-6 EX-18.2, EX-18.5, EX-18.7, EX-18.9)"
        },
        {
          "file": "test/verification-page-chromium.test.js",
          "describe": "page de vérification dans ${moteur} (CT-6 EX-18.13, TE-23, TA-101)"
        },
        {
          "file": "test/exploitation-console-parcours.test.js",
          "describe": "TE-13 (étape 6, critère de livraison), variante sans registre (intégration continue) : jeu statique, contrôle 4 réussi, contrôle 8 non exécuté"
        },
        {
          "file": "test/verification-page-presentation.test.js",
          "describe": "page de vérification, présentation : sources (CT-6 §18, complément du 2026-11-17)"
        },
        {
          "file": "test/verification-page-presentation.test.js",
          "describe": "page de vérification, présentation, dans ${moteur} (CT-6 §18, complément du 2026-11-17)"
        },
        {
          "file": "test/verification-page-presentation.test.js",
          "describe": "page de vérification, présentation, de bout en bout dans chromium (CT-6 §18, complément du 2026-11-17)"
        },
        {
          "file": "test/theme-commun.test.js",
          "describe": "thème commun des écrans : un même bloc, à l'octet, dans les trois feuilles de style"
        }
      ],
      "ci_steps": [
        "page de vérification dans Chromium, Firefox et WebKit (TE-23, TA-101), aucun essai en attente",
        "page de vérification, identité avec le binaire natif dans /entrees (CT-6 EX-18.10), aucun essai en attente",
        "page de vérification, présentation (verdict, contrôles, blocs repliés, thème) dans Chromium, Firefox et WebKit, aucun essai en attente"
      ]
    },
    "threats": [
      "MN-101"
    ]
  },
  {
    "id": "TE-24",
    "level": "TE",
    "title": "Clé de chaîne vue par le composant d'ancrage, son relais d'inscription et le démon : OP-9 pour l'ancre d'une période, OP-8 « autre organisation », bloc de déploiement transmis, refus pour débit",
    "specs": [],
    "covers": [
      "CT-4 OP-8",
      "CT-4 OP-9",
      "CT-4 EX-8.22",
      "CT-5 EX-9.4"
    ],
    "preconditions": [
      "Composant d'ancrage `paquets/ancrage` et démon de l'enregistreur du dépôt ; nœud factice du registre qui sert `recorderByPubKey`, `isActiveRecorder` et les journaux `RecorderRegistered`, avec des refus pour débit (`-32000`, `rate limited`) à la demande ; aucun réseau."
    ],
    "steps": [
      "Envoyer l'ancre d'une période et celle d'un point sous une clé de chaîne inscrite pour une autre clé Ed25519 que celle du manifeste.",
      "Relayer pendant une rotation l'inscription d'une clé de chaîne déjà inscrite sous une autre organisation, active ou révoquée ; démarrer le démon sur un manifeste d'instance qui donne le bloc de déploiement du contrat ; faire refuser des tranches de la lecture pour débit."
    ],
    "oracle": "Ancre de période et ancre de point refusées `cle_chaine_non_inscrite` sans envoi (OP-9) ; relais refusé `cle_chaine_autre_organisation`, sans envoi (OP-8, EX-8.22) ; le relais lit depuis le bloc de déploiement transmis par le démon ; une tranche refusée pour débit est redemandée aux mêmes paramètres après une pause croissante, et la vérification n'est jamais sautée (lecture impossible : `noeud_injoignable`) ; mutants tués.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/ancrage-registre-cle-manifeste.test.js",
          "describe": "CT-4 OP-9 : l'ancre d'une période vérifie, comme celle d'un point, que la clé du manifeste est inscrite sous la clé de chaîne qui envoie (complément du 2026-11-16)"
        },
        {
          "file": "test/ancrage-registre-inscription-organisation.test.js",
          "describe": "composant d'ancrage, relais d'inscription : clé de chaîne d'une autre organisation (CT-4 OP-8, EX-8.22, complément du 2026-11-16 ; CT-5 EX-9.4)"
        },
        {
          "file": "test/ancrage-registre-refus-debit.test.js",
          "describe": "CT-4 OP-8, lecture inscriptionAilleurs : refus pour débit du nœud (-32000 rate limited) refait après une pause, jamais une vérification sautée"
        },
        {
          "file": "test/enregistreur-ancrage-registre-deploiement.test.js",
          "describe": "démon enregistreur et composant d'ancrage : bloc de déploiement du RecorderRegistry transmis au relais d'inscription (CT-4 OP-8, complément du 2026-11-16)"
        }
      ],
      "command": "npx hardhat --config hardhat.config.mjs test test/ancrage-registre-cle-manifeste.test.js test/ancrage-registre-inscription-organisation.test.js test/ancrage-registre-refus-debit.test.js test/enregistreur-ancrage-registre-deploiement.test.js"
    },
    "threats": [
      "MN-55"
    ]
  },
  {
    "id": "TE-25",
    "level": "TE",
    "title": "Prises Unix d'au plus 103 octets et lignes de commande strictes des programmes livrés : démon, miroir et connecteur, service d'approbation, serveur de console, agent et interface d'inscription, composant d'ancrage, serveur RFC 3161 interne",
    "specs": [],
    "covers": [
      "CT-2 EX-6.10",
      "CT-2 EX-18.1",
      "CT-2 EX-5.6",
      "CT-3 EX-10.12",
      "CT-3 EX-10.13",
      "CT-3 EX-12.2",
      "CT-4 EX-7.28",
      "CT-5 EX-8.13",
      "CT-5 §7"
    ],
    "preconditions": [
      "Paquets `enregistreur`, `approbation`, `console`, `inscription` et `ancrage` du dépôt et leurs programmes de `bin/` ; répertoire temporaire au nom assez long pour porter des chemins de 103, 104 et plus de 107 octets ; aucun réseau."
    ],
    "steps": [
      "Valider des configurations dont un membre de prise fait 103, puis 104 octets (et 108 octets UTF-8 en 59 caractères) ; démarrer chaque programme et joindre chaque prise cliente sur ces chemins.",
      "Lancer chaque programme avec une option inconnue, en double, sans sa valeur, un argument en trop et les deux formes mêlées d'une commande ; relancer les formes admises."
    ],
    "oracle": "`chemin_prise_trop_long` au pointeur du membre au-delà de 103 octets UTF-8, à la validation, au démarrage (code du programme : 2 pour le démon et l'inscription, 1 pour le service et la console) et avant toute connexion ; aucune prise créée, ni au chemin ni dans le répertoire parent, et une prise de 103 octets écoutée à son chemin exact ; chaque ligne de commande fautive rend l'usage et le code 2 sans écouter ni écrire ; les formes admises et les codes des sondes sont inchangés.",
    "status": {
      "state": "executable",
      "tests": [
        {
          "file": "test/enregistreur-prises-unix.test.js",
          "describe": "enregistreur : longueur des chemins de prise Unix (CT-2 EX-18.1, EX-6.10, complément du 2026-11-16)"
        },
        {
          "file": "test/enregistreur-prises-unix.test.js",
          "describe": "enregistreur : lignes de commande strictes de noortrace-miroir, noortrace-connecteur et noortrace validate-config (complément du 2026-11-16)"
        },
        {
          "file": "test/approbation-prises-unix.test.js",
          "describe": "service d'approbation : longueur des chemins de prise Unix (CT-3 EX-12.2, EX-10.12 ; CT-2 EX-6.10 ; complément du 2026-11-16)"
        },
        {
          "file": "test/approbation-prises-unix.test.js",
          "describe": "noortrace-approbation : ligne de commande stricte (CT-3 EX-10.12 ; complément du 2026-11-16)"
        },
        {
          "file": "test/exploitation-console-prises-unix.test.js",
          "describe": "serveur de console : longueur du chemin de la prise du service (CT-3 EX-10.13, EX-12.2 ; CT-2 EX-6.10 ; complément du 2026-11-16)"
        },
        {
          "file": "test/exploitation-console-prises-unix.test.js",
          "describe": "noortrace-console : ligne de commande stricte (CT-3 EX-10.13 ; complément du 2026-11-16)"
        },
        {
          "file": "test/inscription-prises-unix.test.js",
          "describe": "inscription : longueur du chemin de la prise de l'agent (CT-4 EX-7.28 ; CT-2 EX-6.10 ; complément du 2026-11-16)"
        },
        {
          "file": "test/inscription-prises-unix.test.js",
          "describe": "inscription : lignes de commande strictes (complément du 2026-11-16)"
        },
        {
          "file": "test/ancrage-lignes-de-commande.test.js",
          "describe": "noortrace-ancrage : ligne de commande stricte (CT-5 EX-8.13 ; complément du 2026-11-16)"
        },
        {
          "file": "test/ancrage-lignes-de-commande.test.js",
          "describe": "noortrace-tsa-interne : ligne de commande stricte (CT-5 §7 ; complément du 2026-11-16)"
        }
      ],
      "command": "npx hardhat --config hardhat.config.mjs test test/enregistreur-prises-unix.test.js test/approbation-prises-unix.test.js test/exploitation-console-prises-unix.test.js test/inscription-prises-unix.test.js test/ancrage-lignes-de-commande.test.js"
    },
    "threats": [
      "MN-12"
    ]
  }
];
