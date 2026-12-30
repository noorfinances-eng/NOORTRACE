package ancres

// Clés post-quantiques d'un jeu de validateurs (EX-11.8, EX-12.2) : toutes
// ou aucune, 1952 octets, jamais partagées.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/noorfinances-eng/noortrace/verificateur/jsonv"
)

func jeuPQ(t *testing.T, modifier func(vs []map[string]any) []map[string]any) (JeuValidateurs, string) {
	t.Helper()
	b, err := os.ReadFile("../../test/fixtures/certificat-commit/post-quantique/validators.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Validators []map[string]any `json:"validators"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	texte, err := json.Marshal(map[string]any{"from_height": 1, "to_height": nil, "source": "essai", "validators": modifier(f.Validators)})
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonv.Analyser(texte)
	if err != nil {
		t.Fatal(err)
	}
	jeu, defaut := LireJeu(v, "/registry/validator_sets/0")
	if defaut != nil {
		return jeu, defaut.Fr
	}
	return jeu, ""
}

func TestJeuPostQuantique(t *testing.T) {
	jeu, defaut := jeuPQ(t, func(vs []map[string]any) []map[string]any { return vs })
	if defaut != "" || len(jeu.Validateurs) != 4 || !jeu.PostQuantique() {
		t.Fatalf("jeu post-quantique refusé ou mal lu : %q, %d validateur(s)", defaut, len(jeu.Validateurs))
	}
	for _, v := range jeu.Validateurs {
		if len(v.ClePQ) != LongueurClePQ {
			t.Fatalf("clé post-quantique de %s : %d octets", v.ID, len(v.ClePQ))
		}
	}
	// Sans aucune clé post-quantique : jeu du domaine 1.
	jeu, defaut = jeuPQ(t, func(vs []map[string]any) []map[string]any {
		for _, v := range vs {
			delete(v, "pqPubKeyHex")
		}
		return vs
	})
	if defaut != "" || jeu.PostQuantique() {
		t.Fatalf("jeu sans clés post-quantiques : %q, post-quantique=%v", defaut, jeu.PostQuantique())
	}
	if (&JeuValidateurs{}).PostQuantique() {
		t.Fatal("un jeu vide n'est pas post-quantique")
	}
	refus := []struct {
		nom, attend string
		f           func(vs []map[string]any) []map[string]any
	}{
		{"mixte", "jeu mixte, 3 validateur(s) avec une clé post-quantique et 1 sans", func(vs []map[string]any) []map[string]any { delete(vs[2], "pqPubKeyHex"); return vs }},
		{"clé partagée", "deux validateurs portent la même clé post-quantique", func(vs []map[string]any) []map[string]any { vs[3]["pqPubKeyHex"] = vs[0]["pqPubKeyHex"]; return vs }},
		{"clé courte", "clé post-quantique du validateur v2 illisible ou de longueur différente de 1952 octets", func(vs []map[string]any) []map[string]any {
			s := vs[1]["pqPubKeyHex"].(string)
			vs[1]["pqPubKeyHex"] = s[:len(s)-2]
			return vs
		}},
		{"clé non hexadécimale", "clé post-quantique du validateur v1 illisible", func(vs []map[string]any) []map[string]any { vs[0]["pqPubKeyHex"] = "0xzz"; return vs }},
	}
	for _, k := range refus {
		if _, defaut := jeuPQ(t, k.f); !strings.Contains(defaut, k.attend) {
			t.Fatalf("%s : défaut %q", k.nom, defaut)
		}
	}
}
