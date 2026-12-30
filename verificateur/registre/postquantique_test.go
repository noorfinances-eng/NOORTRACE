package registre

// Jeu de validateurs post-quantique (EX-11.7, EX-11.8, EX-11.14) : un
// certificat réel d'un réseau à quatre validateurs dont chaque ligne porte
// une signature secp256k1 et une signature ML-DSA-65, et le vecteur ML-DSA-65
// que la chaîne épingle. Trois bibliothèques se confrontent : la chaîne signe
// avec cloudflare/circl, la référence JavaScript vérifie avec
// @noble/post-quantum, ce paquet avec crypto/mldsa de la bibliothèque
// standard.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/noorfinances-eng/noortrace/verificateur/ancres"
)

const racinePQ = "../../test/fixtures/certificat-commit/post-quantique"

func lirePQ(t *testing.T, nom string, v any) {
	t.Helper()
	b, err := os.ReadFile(racinePQ + "/" + nom)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func hexPQ(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type reponsePQ struct {
	Result struct {
		Height     string `json:"height"`
		Round      string `json:"round"`
		ChainID    string `json:"chainId"`
		ValsetHash string `json:"valsetHash"`
		BlockHash  string `json:"blockHash"`
		Proposal   struct {
			Line string `json:"line"`
		} `json:"proposal"`
		Precommits []struct {
			Line string `json:"line"`
		} `json:"precommits"`
	} `json:"result"`
}

// chargerPQ rend le certificat du fixture et son jeu ; avecPQ = false retire
// les clés post-quantiques du jeu.
func chargerPQ(t *testing.T, avecPQ bool) (*certificat, *ancres.JeuValidateurs) {
	t.Helper()
	var rep reponsePQ
	lirePQ(t, "certificat-3.json", &rep)
	var fichier struct {
		Validators []struct {
			ID          string `json:"id"`
			PubKeyHex   string `json:"pubKeyHex"`
			PQPubKeyHex string `json:"pqPubKeyHex"`
		} `json:"validators"`
	}
	lirePQ(t, "validators.json", &fichier)
	jeu := &ancres.JeuValidateurs{}
	for _, v := range fichier.Validators {
		val := ancres.Validateur{ID: v.ID, CleHex: v.PubKeyHex, Cle: hexPQ(t, v.PubKeyHex)}
		if avecPQ {
			val.ClePQ = hexPQ(t, v.PQPubKeyHex)
		}
		jeu.Validateurs = append(jeu.Validateurs, val)
	}
	h, okH := quantite(rep.Result.Height)
	r, okR := quantite(rep.Result.Round)
	if !okH || !okR {
		t.Fatal("hauteur ou tour illisibles")
	}
	c := &certificat{hauteur: h, tour: r, chainID: rep.Result.ChainID, proposition: rep.Result.Proposal.Line}
	copy(c.valset[:], hexPQ(t, rep.Result.ValsetHash))
	copy(c.bloc[:], hexPQ(t, rep.Result.BlockHash))
	for _, p := range rep.Result.Precommits {
		c.precommits = append(c.precommits, p.Line)
	}
	return c, jeu
}

// reecrirePQ remplace le sigPq d'une ligne par f(sigPq), sans toucher au
// reste de ses octets.
func reecrirePQ(t *testing.T, ligne string, f func([]byte) []byte) string {
	t.Helper()
	const marque = `,"sigPq":"`
	i := strings.LastIndex(ligne, marque)
	if i < 0 || !strings.HasSuffix(ligne, `"}`) {
		t.Fatal("ligne sans sigPq final")
	}
	b, err := base64.StdEncoding.DecodeString(ligne[i+len(marque) : len(ligne)-2])
	if err != nil {
		t.Fatal(err)
	}
	n := f(b)
	if n == nil {
		return ligne[:i] + "}"
	}
	return ligne[:i] + marque + base64.StdEncoding.EncodeToString(n) + `"}`
}

func TestPostQuantiqueVecteurEpingle(t *testing.T) {
	var v struct {
		Condense, ClePublique, Signature, SignatureDeterministe string
	}
	lirePQ(t, "vecteur-ml-dsa-65.json", &v)
	var condense [32]byte
	copy(condense[:], hexPQ(t, v.Condense))
	cle := hexPQ(t, v.ClePublique)
	if len(cle) != ancres.LongueurClePQ {
		t.Fatalf("clé de %d octets", len(cle))
	}
	for nom, s := range map[string]string{"signature de la bibliothèque JavaScript": v.Signature, "signature déterministe de la chaîne": v.SignatureDeterministe} {
		sig := hexPQ(t, s)
		if len(sig) != longueurSignaturePQ {
			t.Fatalf("%s : %d octets", nom, len(sig))
		}
		if !verifierPQ(condense, sig, cle) {
			t.Fatalf("%s : refusée par crypto/mldsa", nom)
		}
		sig[40] ^= 1
		if verifierPQ(condense, sig, cle) {
			t.Fatalf("%s : acceptée après altération d'un bit", nom)
		}
		sig[40] ^= 1
		autre := condense
		autre[0] ^= 1
		if verifierPQ(autre, sig, cle) {
			t.Fatalf("%s : acceptée pour un autre condensé", nom)
		}
		if verifierPQ(condense, sig[1:], cle) || verifierPQ(condense, sig, cle[1:]) || verifierPQ(condense, sig, nil) {
			t.Fatalf("%s : longueurs fausses acceptées", nom)
		}
	}
}

func TestPostQuantiqueCertificatReel(t *testing.T) {
	c, jeu := chargerPQ(t, true)
	if !jeu.PostQuantique() {
		t.Fatal("le jeu du fixture devrait être post-quantique")
	}
	if hachageJeu(jeu) != c.valset {
		t.Fatalf("hachage du jeu %x différent du valsetHash du certificat %x", hachageJeu(jeu), c.valset)
	}
	r := verifierCertificat(c, jeu)
	if !r.valide {
		t.Fatalf("certificat refusé : %s", r.detail.Fr)
	}
	if got := strings.Join(r.signataires, ","); got != "v1,v2,v3,v4" {
		t.Fatalf("signataires %s", got)
	}
	if len(r.nonCanonique) != 0 {
		t.Fatalf("%d ligne(s) jugée(s) non canonique(s) : le membre sigPq doit faire partie de la forme du nœud", len(r.nonCanonique))
	}
}

func TestPostQuantiqueRefus(t *testing.T) {
	basculer := func(b []byte) []byte { b[100] ^= 1; return b }
	cas := []struct {
		nom    string
		f      func([]byte) []byte
		attend string
	}{
		{"sigPq altéré", basculer, "signature post-quantique (ML-DSA-65) d'une autre clé"},
		{"sigPq absent", func([]byte) []byte { return nil }, "signature post-quantique de 0 octets au lieu de 3309"},
		{"sigPq tronqué", func(b []byte) []byte { return b[:3308] }, "signature post-quantique de 3308 octets au lieu de 3309"},
	}
	for _, k := range cas {
		c, jeu := chargerPQ(t, true)
		for i := range c.precommits {
			c.precommits[i] = reecrirePQ(t, c.precommits[i], k.f)
		}
		r := verifierCertificat(c, jeu)
		if r.valide || len(r.signataires) != 0 || !strings.Contains(r.detail.Fr, k.attend) {
			t.Fatalf("%s : valide=%v, %d signataire(s), détail %q", k.nom, r.valide, len(r.signataires), r.detail.Fr)
		}
	}
	// La proposition aussi porte les deux signatures.
	c, jeu := chargerPQ(t, true)
	c.proposition = reecrirePQ(t, c.proposition, basculer)
	if r := verifierCertificat(c, jeu); r.valide || !strings.Contains(r.detail.Fr, "proposition : signature post-quantique") {
		t.Fatalf("proposition altérée : valide=%v, détail %q", r.valide, r.detail.Fr)
	}
	// Signatures post-quantiques échangées entre deux validateurs.
	c, jeu = chargerPQ(t, true)
	var a, b []byte
	reecrirePQ(t, c.precommits[0], func(x []byte) []byte { a = append([]byte{}, x...); return x })
	reecrirePQ(t, c.precommits[1], func(x []byte) []byte { b = append([]byte{}, x...); return x })
	c.precommits[0] = reecrirePQ(t, c.precommits[0], func([]byte) []byte { return b })
	c.precommits[1] = reecrirePQ(t, c.precommits[1], func([]byte) []byte { return a })
	if r := verifierCertificat(c, jeu); r.valide || len(r.signataires) != 2 {
		t.Fatalf("signatures échangées : valide=%v, %d signataire(s)", r.valide, len(r.signataires))
	}
	// Le jeu de l'ancre décide du domaine : sans clés post-quantiques, le
	// hachage du jeu n'est plus celui du certificat, et chaque ligne est
	// refusée sur son domaine.
	c, jeu = chargerPQ(t, false)
	if jeu.PostQuantique() || hachageJeu(jeu) == c.valset {
		t.Fatal("un jeu sans clés post-quantiques ne doit pas avoir le hachage du domaine 2")
	}
	if r := verifierCertificat(c, jeu); r.valide || !strings.Contains(r.detail.Fr, "domaine « noor/v2/bft » différent de noor/v1/bft") {
		t.Fatalf("jeu sans clés post-quantiques : valide=%v, détail %q", r.valide, r.detail.Fr)
	}
	// Une clé post-quantique changée dans le jeu : autre hachage, signature refusée.
	c, jeu = chargerPQ(t, true)
	jeu.Validateurs[0].ClePQ = append([]byte{}, jeu.Validateurs[1].ClePQ...)
	if hachageJeu(jeu) == c.valset {
		t.Fatal("le hachage du jeu doit couvrir la clé post-quantique")
	}
	if r := verifierCertificat(c, jeu); r.valide {
		t.Fatal("clé post-quantique changée : certificat accepté")
	}
}
