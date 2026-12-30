// Exécution réelle des essais cités par le catalogue de CT-9
// (scripts/tests/execution.mjs ; audit du 2026-12-01, constats T-4 et T-2) :
// un titre cité par une entrée « exécutable » doit avoir réussi dans un rapport
// d'un travail de la CI, ou figurer au registre des essais non joués ; un
// « mutant tué » n'est compté que s'il a réussi ; une ligne du registre dont
// l'essai a réussi est périmée.

import { expect } from "chai";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { CATALOGUE, REGISTRE, citations, controler, lireRapports, motifDuTitre, titreRendu } from "../scripts/tests/execution.mjs";

const RACINE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUTIL = path.join(RACINE, "scripts", "tests", "execution.mjs");

const catalogue = (tests) => ({ tests });
const entree = (id, tests, state = "executable") => ({ id, status: { state, tests } });
const F = "test/exemple.test.js";

describe("scripts/tests/execution.mjs : les essais cités ont réellement réussi (audit du 2026-12-01, constats T-4 et T-2)", function () {
  it("un titre cité et réussi dans un rapport est compté ; les entrées « à écrire » ne sont pas lues", function () {
    const C = catalogue([entree("TU-1", [{ file: F, describe: "suite", it: "un essai" }]), entree("TU-2", [{ file: F, describe: "suite", it: "jamais écrit" }], "a_ecrire")]);
    expect(citations(C)).to.have.length(1);
    const r = controler(C, lireRapports(["  suite\n    ✔ un essai (120ms)\n\n  1 passing (1s)\n"]), { non_joues: [] });
    expect([r.titres, r.reussis, r.ecarts, r.perimes]).to.deep.equal([1, 1, [], []]);
  });

  it("un titre cité qui n'a réussi nulle part est un écart : en attente partout (condition nommée) ou absent de tout rapport", function () {
    const C = catalogue([entree("TU-1", [{ file: F, describe: "suite", it: "essai en attente" }, { file: F, describe: "suite", it: "essai disparu" }])]);
    const r = controler(C, lireRapports(["  suite\n    - essai en attente — en attente : Docker absent ou démon dockerd injoignable\n\n  0 passing (1s)\n  1 pending\n"]), { non_joues: [] });
    expect(r.reussis).to.equal(0);
    expect(r.ecarts.map((e) => e.motif)).to.deep.equal(["en attente partout (Docker absent ou démon dockerd injoignable)", "absent de tout rapport"]);
  });

  it("un « mutant tué » n'est compté que si son essai a réussi : le titre seul, terminé par « (tué) », ne suffit plus", function () {
    const tue = "TA-1 : mutant sans le contrôle : le transfert part (tué)";
    const C = catalogue([entree("TA-1", [{ file: F, describe: "suite", it: tue }])]);
    const sans = controler(C, lireRapports(["  suite\n    - " + tue + " — en attente : binaire noorcore absent\n"]), { non_joues: [] });
    expect([sans.mutants_cites, sans.mutants_tues, sans.ecarts.length]).to.deep.equal([1, 0, 1]);
    const avec = controler(C, lireRapports(["  suite\n    ✔ " + tue + "\n"]), { non_joues: [] });
    expect([avec.mutants_cites, avec.mutants_tues, avec.ecarts.length]).to.deep.equal([1, 1, 0]);
  });

  it("le registre des essais non joués couvre un écart, nommé ; une ligne dont l'essai a réussi, ou que le catalogue ne cite plus, est périmée", function () {
    const C = catalogue([entree("TU-1", [{ file: F, describe: "suite", it: "essai en attente" }])]);
    const ligne = { test_id: "TU-1", file: F, it: "essai en attente", motif: "en attente dans tous les travaux" };
    const attente = lireRapports(["    - essai en attente — en attente : swtpm absent\n"]);
    const couvert = controler(C, attente, { non_joues: [ligne] });
    expect([couvert.declares, couvert.ecarts, couvert.perimes]).to.deep.equal([1, [], []]);
    expect(couvert.non_joues[0].condition).to.equal("swtpm absent");
    const reussi = controler(C, lireRapports(["    ✔ essai en attente\n"]), { non_joues: [ligne] });
    expect(reussi.perimes.map((p) => p.motif)).to.deep.equal(["déclaré non joué, mais réussi dans un rapport"]);
    const orphelin = controler(catalogue([]), attente, { non_joues: [ligne] });
    expect(orphelin.perimes.map((p) => p.motif)).to.deep.equal(["déclaré non joué, mais le catalogue ne le cite plus"]);
  });

  it("titres du code : séquences d'échappement rendues, substitutions ${…} admises, durée et instant du journal retirés", function () {
    expect(titreRendu('appel _meta[\\"x\\"] refusé')).to.equal('appel _meta["x"] refusé');
    expect(motifDuTitre("borne ${b.nom} atteinte (EX-14.9)").test("borne octets atteinte (EX-14.9)")).to.equal(true);
    expect(motifDuTitre("borne ${b.nom} atteinte").test("borne  atteinte")).to.equal(false);
    expect(motifDuTitre("a.b").test("axb")).to.equal(false);
    const r = lireRapports(["2026-11-25T14:20:59.1234567Z     ✔ un essai (1532ms)\n2026-11-25T14:21:00.0000000Z   suite\n"]);
    expect([...r.reussis]).to.deep.equal(["un essai"]);
    expect(r.entetes.has("suite")).to.equal(true);
  });

  it("une entrée qui ne cite qu'un describe est tenue pour jouée quand son en-tête figure dans un rapport", function () {
    const C = catalogue([entree("TU-1", [{ file: F, describe: "suite citée" }])]);
    expect(controler(C, lireRapports(["  suite citée\n    ✔ x\n"]), { non_joues: [] }).ecarts).to.deep.equal([]);
    expect(controler(C, lireRapports(["  autre suite\n    ✔ x\n"]), { non_joues: [] }).ecarts.map((e) => e.motif)).to.deep.equal(["en-tête absent de tout rapport"]);
  });

  it("le registre du dépôt ne nomme que des titres cités par des entrées exécutables du catalogue, chacun avec son motif, sans doublon", function () {
    const C = JSON.parse(fs.readFileSync(path.join(RACINE, CATALOGUE), "utf8"));
    const R = JSON.parse(fs.readFileSync(path.join(RACINE, REGISTRE), "utf8"));
    const cites = new Set(citations(C).filter((c) => c.it !== null).map((c) => `${c.test_id}|${c.file}|${c.it}`));
    const cles = R.non_joues.map((l) => `${l.test_id}|${l.file}|${l.it}`);
    expect(new Set(cles).size).to.equal(cles.length);
    for (const l of R.non_joues) {
      expect(cites.has(`${l.test_id}|${l.file}|${l.it}`), `${l.test_id} : ${l.it}`).to.equal(true);
      expect(l.motif, l.test_id).to.be.a("string").and.not.equal("");
    }
  });

  it("ligne de commande : code 0 conforme, 1 sur un écart nommé sur la sortie d'erreur, 2 sans rapport", function () {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), "noortrace-execution-"));
    try {
      fs.writeFileSync(path.join(d, "vide.txt"), "  0 passing (1s)\n");
      const r = spawnSync(process.execPath, [OUTIL, d], { encoding: "utf8" });
      expect(r.status).to.equal(1);
      expect(r.stderr).to.match(/^execution : \S+ : (absent de tout rapport|en-tête absent de tout rapport) : test\//m);
      expect(spawnSync(process.execPath, [OUTIL], { encoding: "utf8" }).status).to.equal(2);
      expect(spawnSync(process.execPath, [OUTIL, path.join(d, "absent.txt")], { encoding: "utf8" }).status).to.equal(2);
    } finally {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });
});
