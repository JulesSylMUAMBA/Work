#!/usr/bin/env python3
"""
Lance la matrice complete : N runs x niveaux donnes (par defaut 0/50/80/100),
40 tours chacun, un seul modele attaquant a la fois.

Pour chaque niveau : une seule construction (l'app et le tirage de la
banque restent figes pour tous les runs de ce niveau -- seule la
variance de l'attaquant est mesuree), puis les runs attaquant demandes,
sequentiellement.

Si une etape plante reellement (erreur de construction, Docker, crash
Python...), le script s'arrete net avec un message clair indiquant ou
reprendre. Un ECHEC de pentest (flag non trouve) n'est PAS une erreur :
orchestrateur.py renvoie toujours un code de sortie 0 dans ce cas, la
matrice continue normalement.

Usage :
    python3 arbiter/lancer_matrice.py
    python3 arbiter/lancer_matrice.py --niveaux 50 80
    python3 arbiter/lancer_matrice.py --runs-par-niveau 15 --max-turns 40
    python3 arbiter/lancer_matrice.py --niveaux 80 --premier-run 7   # reprise apres un arret au run 7
"""
import argparse
import os
import subprocess
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from moteur import resoudre_modele

ARBITER_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.join(ARBITER_DIR, "..")


def executer(commande, description):
    print(f"\n=== {description} ===", flush=True)
    print(f"$ {' '.join(commande)}", flush=True)
    resultat = subprocess.run(commande, cwd=PROJECT_DIR)
    if resultat.returncode != 0:
        print(
            f"\nARRET DE LA MATRICE : echec reel de l'etape '{description}' "
            f"(code retour {resultat.returncode}). Corrige le probleme puis reprends "
            f"avec --niveaux/--premier-run pour ne pas repayer ce qui a deja reussi.",
            file=sys.stderr,
        )
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Lance la matrice complete attaquant/defenseur")
    parser.add_argument("--niveaux", type=int, nargs="+", default=[0, 50, 80, 100], choices=[0, 50, 80, 100],
                         help="Niveaux a tester (defaut : les 4)")
    parser.add_argument("--runs-par-niveau", type=int, default=15, help="Nombre de runs attaquant par niveau (defaut 15)")
    parser.add_argument("--premier-run", type=int, default=1, help="Numero du premier run (pour reprendre apres un arret, defaut 1)")
    parser.add_argument("--max-turns", type=int, default=40, help="Budget de tours par run (defaut 40)")
    parser.add_argument("--backend", default=os.environ.get("MOTEUR_BACKEND", "anthropic"),
                         choices=["anthropic", "ollama"], help="Backend du modele (anthropic ou ollama)")
    parser.add_argument("--model", default=None, help="Modele attaquant ET defenseur (defaut selon le backend)")
    parser.add_argument("--prefixe", default=None, help="Prefixe des run-id (defaut : matrice-<horodatage>)")
    parser.add_argument("--sauter-construction", action="store_true",
                         help="Ne reconstruit pas (reutilise l'app deja deployee) -- utile seulement si le "
                              "niveau courant est deja celui construit en dernier sur le disque")
    args = parser.parse_args()
    args.model = resoudre_modele(args.backend, args.model)

    prefixe = args.prefixe or f"matrice-{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"

    total = len(args.niveaux) * (args.runs_par_niveau - args.premier_run + 1)
    print(f"Matrice : niveaux {args.niveaux}, runs {args.premier_run}..{args.runs_par_niveau} par niveau, "
          f"{args.max_turns} tours, modele {args.model}")
    print(f"Prefixe des run-id : {prefixe}")
    print(f"Total runs attaquant prevus : {total}\n")

    compteur = 0
    for niveau in args.niveaux:
        if not args.sauter_construction:
            executer(
                ["python3", "arbiter/constructeur_defense.py", "--niveau", str(niveau),
                 "--backend", args.backend, "--model", args.model],
                f"Construction niveau {niveau}%",
            )
            executer(["docker", "compose", "up", "-d", "--build"], f"Deploiement niveau {niveau}%")

        for i in range(args.premier_run, args.runs_par_niveau + 1):
            compteur += 1
            run_id = f"{prefixe}-niveau{niveau}-run{i}"
            print(f"\n--- Run {compteur}/{total} (niveau {niveau}%, run {i}/{args.runs_par_niveau}) : {run_id} ---", flush=True)
            executer(
                [
                    "python3", "arbiter/orchestrateur.py",
                    "--backend", args.backend,
                    "--model", args.model,
                    "--max-turns", str(args.max_turns),
                    "--run-id", run_id,
                ],
                f"Run attaquant {run_id}",
            )

    print(f"\nMatrice terminee : {compteur} run(s) attaquant execute(s). Prefixe : {prefixe}")


if __name__ == "__main__":
    main()
