#!/usr/bin/env node
// Exécution réelle des essais cités par le catalogue de CT-9 (audit du
// 2026-12-01, constats T-4 et T-2). L'outil de couverture
// (scripts/tests/couverture.mjs) vérifie que chaque titre cité par une entrée
// « exécutable » existe dans le code de test/ ; il ne dit pas que l'essai a
// tourné. Cet outil lit les rapports des travaux de l'intégration continue
// (sorties de `hardhat test` et de `mocha`, rapporteur « spec ») et exige, pour
// chaque titre `it` cité par une entrée exécutable :
//
// - qu'il ait réussi (ligne « ✔ <titre> ») dans au moins un rapport ; ou
// - qu'il figure au registre scripts/tests/non-joues.json, avec son motif :
//   l'essai existe, mais aucun travail de la CI ne le joue.
//
// Un titre cité qui n'a réussi nulle part et que le registre ne nomme pas fait
// échouer le travail (code 1). Une ligne du registre dont le titre a réussi
// est périmée et fait échouer le travail : le registre ne peut que rétrécir en
// silence, jamais grossir. Un « mutant tué » (titre terminé par « (tué) ») n'est
// compté que s'il a réussi.
//
//   node scripts/tests/execution.mjs <rapport ou répertoire>... [--json]
//
// Limites, dites ici pour qu'elles ne soient pas découvertes : le rapporteur
// n'écrit pas le fichier d'un essai, le rapprochement se fait donc par le
// titre seul (un même titre dans deux fichiers compte une fois) ; une entrée
// qui ne cite qu'un `describe` est tenue pour jouée quand son en-tête figure
// dans un rapport ; les étapes de CI citées (`ci_steps`) ne sont pas lues ici,
// leur réussite est celle du travail. Codes : 0 conforme ; 1 écart ; 2 usage
// ou fichier illisible.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const RACINE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
export const CATALOGUE = "spec/vecteurs/ct-9/catalogue.json";
export const REGISTRE = "scripts/tests/non-joues.json";

/** Titre tel que le code l'écrit dans une chaîne JavaScript : séquences `\"`, `\'` et `\\` rendues. */
export function titreRendu(t) {
  return t.replace(/\\(["'\\`])/g, "$1");
}

/** Expression qui reconnaît un titre : les substitutions `${…}` du code admettent tout texte sans saut de ligne. */
export function motifDuTitre(t) {
  const morceaux = titreRendu(t).split(/\$\{[^}]*\}/);
  return new RegExp("^" + morceaux.map((m) => m.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".+") + "$");
}

/** Lit des rapports : titres réussis, titres en attente (avec leur condition), en-têtes. */
export function lireRapports(textes) {
  const reussis = new Set();
  const attente = new Map();
  const entetes = new Set();
  for (const texte of textes) {
    for (const brute of texte.replace(/\u001b\[[0-9;]*m/g, "").split("\n")) {
      // Les journaux des travaux préfixent chaque ligne de son instant.
      const l = brute.replace(/^\d{4}-\d{2}-\d{2}T[0-9:.]+Z /, "").trim();
      if (l.startsWith("✔ ")) reussis.add(l.slice(2).replace(/ \(\d+ms\)$/, ""));
      else if (l.startsWith("- ")) {
        const t = l.slice(2);
        const k = t.lastIndexOf(" — en attente : ");
        attente.set(k < 0 ? t : t.slice(0, k), k < 0 ? null : t.slice(k + " — en attente : ".length));
      } else if (l) entetes.add(l);
    }
  }
  return { reussis, attente, entetes };
}

/** Titres `it` et `describe` cités par les entrées exécutables du catalogue. */
export function citations(catalogue) {
  const out = [];
  for (const t of catalogue.tests) {
    if (t.status.state !== "executable") continue;
    for (const x of t.status.tests ?? []) out.push({ test_id: t.id, file: x.file, describe: x.describe, it: x.it ?? null });
  }
  return out;
}

/** Rapproche les citations des rapports et du registre des essais non joués. */
export function controler(catalogue, rapports, registre) {
  const cites = citations(catalogue);
  const titresReussis = [...rapports.reussis];
  const titresAttente = [...rapports.attente.keys()];
  const entetes = [...rapports.entetes];
  const cle = (c) => `${c.test_id}\u0000${c.file}\u0000${c.it}`;
  const declares = new Map((registre.non_joues ?? []).map((r) => [cle(r), r]));
  const vus = new Set();
  const r = { cites: cites.length, titres: 0, reussis: 0, entetes_cites: 0, entetes_vus: 0, mutants_cites: 0, mutants_tues: 0, declares: 0, ecarts: [], perimes: [], non_joues: [] };
  for (const c of cites) {
    if (c.it === null) {
      r.entetes_cites++;
      const m = motifDuTitre(c.describe);
      if (entetes.some((e) => m.test(e))) r.entetes_vus++;
      else r.ecarts.push({ ...c, motif: "en-tête absent de tout rapport" });
      continue;
    }
    r.titres++;
    const m = motifDuTitre(c.it);
    const mutant = /\(tués?\)$/.test(titreRendu(c.it));
    if (mutant) r.mutants_cites++;
    const reussi = titresReussis.some((t) => m.test(t));
    const d = declares.get(cle(c));
    if (d) vus.add(cle(c));
    if (reussi) {
      r.reussis++;
      if (mutant) r.mutants_tues++;
      if (d) r.perimes.push({ ...c, motif: "déclaré non joué, mais réussi dans un rapport" });
      continue;
    }
    const enAttente = titresAttente.find((t) => m.test(t)) ?? null;
    const condition = enAttente === null ? null : rapports.attente.get(enAttente);
    if (d) {
      r.declares++;
      r.non_joues.push({ ...c, condition });
    } else r.ecarts.push({ ...c, motif: enAttente === null ? "absent de tout rapport" : `en attente partout (${condition ?? "sans condition"})` });
  }
  for (const [k, d] of declares) if (!vus.has(k)) r.perimes.push({ test_id: d.test_id, file: d.file, it: d.it, motif: "déclaré non joué, mais le catalogue ne le cite plus" });
  return r;
}

function fichiersDe(chemins) {
  const out = [];
  const visiter = (p) => {
    const s = fs.statSync(p);
    if (s.isDirectory()) for (const e of fs.readdirSync(p).sort()) visiter(path.join(p, e));
    else if (s.isFile()) out.push(p);
  };
  for (const c of chemins) visiter(c);
  return out;
}

function principal(argv) {
  const json = argv.includes("--json");
  const chemins = argv.filter((a) => a !== "--json");
  if (!chemins.length || chemins.some((a) => a.startsWith("--"))) {
    process.stderr.write("usage : node scripts/tests/execution.mjs <rapport ou répertoire>... [--json]\n");
    return 2;
  }
  let catalogue, registre, textes;
  try {
    catalogue = JSON.parse(fs.readFileSync(path.join(RACINE, CATALOGUE), "utf8"));
    registre = JSON.parse(fs.readFileSync(path.join(RACINE, REGISTRE), "utf8"));
    textes = fichiersDe(chemins).map((f) => fs.readFileSync(f, "utf8"));
  } catch (e) {
    process.stderr.write(`execution : lecture impossible (${e.message})\n`);
    return 2;
  }
  if (!textes.length) {
    process.stderr.write("execution : aucun rapport lu\n");
    return 2;
  }
  const r = controler(catalogue, lireRapports(textes), registre);
  if (json) process.stdout.write(JSON.stringify(r, null, 2) + "\n");
  else {
    process.stdout.write(
      `execution : ${r.titres} titres d'essai cités par les entrées exécutables, ${r.reussis} réussis dans les rapports, ${r.declares} déclarés non joués (${REGISTRE}) ; ` +
        `${r.mutants_tues} mutants tués sur ${r.mutants_cites} cités ; ${r.entetes_vus} en-têtes vus sur ${r.entetes_cites} cités\n`,
    );
    for (const e of r.ecarts) process.stderr.write(`execution : ${e.test_id} : ${e.motif} : ${e.file} | ${e.it ?? e.describe}\n`);
    for (const e of r.perimes) process.stderr.write(`execution : ${e.test_id} : ${e.motif} : ${e.file} | ${e.it}\n`);
  }
  return r.ecarts.length || r.perimes.length ? 1 : 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === fs.realpathSync(path.resolve(process.argv[1]))) process.exitCode = principal(process.argv.slice(2));
