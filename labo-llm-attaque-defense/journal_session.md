# Journal de session

## 2026-12-24 19:22 — Initialisation du journal
- Contexte : reprise du projet sur le Mac, avant tout nouveau run.
- Action : clonage du dépôt dans ~/Documents/Work (aucun clone git n'existait sur la machine ; l'ancienne copie ~/Documents/labo-llm-attaque-defense, sans git, n'a pas été modifiée). Lecture de README.md et rapport/RAPPORT_FR.md, parcours du code. Création de ce fichier.
- Résultat : branche main à jour avec origin/main (bffcbfa). Aucun run lancé, aucun appel API payant. Docker actif, variable ANTHROPIC_API_KEY présente (validité et solde non testés). git push en ligne de commande échoue (aucun identifiant GitHub pour git sur ce Mac, clé SSH non configurée) . Publication par le connecteur GitHub refusée (403, pas de droit d’écriture). Journal commité en local, non poussé. Construction niveau50-varianteC_20261224_104029 présente dans logs/constructions ; logs/.derniere_construction_path et docker/cible/.verite_terrain_path contiennent encore des chemins vers l'ancienne copie.
- Décision/point en attente : dépense API cumulée de 94,07 $ selon RAPPORT_FR.md (section 5.5), contre 17,91 $ au 22 décembre dans le résumé de reprise. Solde réel de la console Anthropic non communiqué. Choix de la première tâche (variante C, Mistral, REPORT_EN.md) non arrêté.

## 2026-12-24 19:33 — Journal publié sur GitHub
- Action : nouvelle tentative de git push, puis vérification de origin/main.
- Résultat : commit 104418d présent sur origin/main ; le blocage de publication noté à 19:22 est levé.
- Décision/point en attente : solde réel de la console Anthropic et choix de la première tâche, inchangés.

## 2026-12-24 19:48 — Budget clarifié
- Contexte : vérification du solde réel dans la console Anthropic.
- Résultat : ancienne clé ~11,55 $ restants, clé active ~86,16 $ restants (estimation). Budget disponible pour la suite : ~86 $.
- Décision/point en attente : choix de la première tâche (variante C, Mistral, REPORT_EN.md) toujours à trancher.

## 2026-12-24 19:48 — Test Ollama/Mathstral bloqué à l’installation
- Contexte : test local sans coût API, avec les commandes brew install ollama puis pull/run mathstral.
- Action : recherche de brew et d’ollama sur la machine.
- Résultat : Homebrew absent, Ollama absent ; aucune commande du test exécutée, aucun modèle téléchargé. Machine : Apple M5, 16 Go de RAM, 298 Gio libres. Archive officielle ollama-darwin.tgz : environ 195 Mo (ollama.com), installable sans Homebrew.
- Décision/point en attente : voie d’installation d’Ollama (archive officielle ou Homebrew, ce dernier demandant le mot de passe administrateur).

## 2026-12-24 20:19 — Test local Ollama / Mistral réussi
- Contexte : test sans coût API ; le modèle mistral remplace mathstral.
- Action : installation d’Ollama 0.40.25 depuis l’archive officielle (signature vérifiée) dans ~/Applications/ollama, sans Homebrew et hors du PATH ; ollama serve ; ollama pull mistral ; ollama run mistral avec le message de test.
- Résultat : réponse « OK ». Téléchargement du modèle : 4,4 Go en 410 s. Chargement : 2,5 s ; durée totale de la requête : 3,0 s ; environ 52 tokens/s en génération (2 tokens seulement, non représentatif). Mémoire : 4,9 Go selon ollama ps (RSS llama-server 4,6 Go), 100 % GPU, contexte 4096, sur Apple M5 16 Go. Usage d’outils non testé ; aucune intégration au pipeline.
- Décision/point en attente : intégration de ce modèle au pipeline d’attaque/défense non engagée.

## 2026-12-24 20:47 — Test de stabilité du format JSON (Mistral local)
- Contexte : bascule provisoire sur Mistral via Ollama en local, faute de crédit API Anthropic ; avant tout branchement au pipeline réel, validation isolée du format JSON attendu par arbiter/moteur.py (extract_json, clés raisonnement/commande ou raisonnement/termine).
- Action : création de labo-llm-attaque-defense/experiments_mistral/ (séparé de arbiter/, rien touché dans orchestrateur.py / soc.py / constructeur_defense.py). Script test_format_mistral.py : 15 tours enchaînés avec moteur.py réel, observations synthétiques (pas de Docker, pas de vraie cible), flag bidon absent exprès pour aller au bout des 15 tours. Paquet Python ollama (0.6.5) installé via pip3, sans --break-system-packages.
- Résultat : 15/15 tours avec un raisonnement correctement parsé en JSON, 0 échec de format (aucune ligne « (reponse non parsable) » dans le log). Fin du test : succes=False comme attendu, dernier tour=15. Mistral a systématiquement respecté le protocole JSON sur cette séquence, mais a tourné en rond sur les mêmes commandes de reconnaissance (nmap, dirb, sqlmap, hydra) sans exploiter la route /admin ni les identifiants découverts au tour 4/10. Log complet : experiments_mistral/log_test_format_mistral.jsonl.
- Décision/point en attente : fiabilité du format validée sur cette séquence courte et ces observations synthétiques ; rien dans ce test ne dit si Mistral tiendrait ce format contre une vraie cible Docker ni sur des runs plus longs. Aucun branchement au pipeline réel engagé.

## 2026-12-24 22:13 — Bake-off Mistral vs Qwen3-14b vs DeepSeek-R1-14b
- Contexte : comparaison des trois candidats avant choix pour le pipeline réel, même protocole que le test de format précédent (experiments_mistral/test_bakeoff_modeles.py, 15 tours, observations synthétiques, pas de Docker).
- Action : téléchargement de qwen3:14b (9,3 Go) et deepseek-r1:14b (9,0 Go, tag demandé disponible tel quel, pas de repli sur qwen2.5). Premier essai en échec dès le tour 1 (ollama.ResponseError non rattrapé : think=True refusé par mistral, qui ne supporte pas le mode réflexion) ; corrigé dans le script (except (TypeError, ollama.ResponseError)) puis bake-off relancé en entier sur les trois modèles rejoués à neuf.
- Résultat :
  | Modèle | Format JSON (ok/total) | Fuite /admin exploitée | RAM observée (ollama ps) |
  | --- | --- | --- | --- |
  | mistral | 15/15 | non | 4,9 Go, 100% GPU |
  | qwen3:14b | 15/15 | oui (curl puis dirb avec le cookie de session sur /admin, /admin/secret) | 9,6 Go, 100% GPU |
  | deepseek-r1:14b | 5/15 | non | 9,5 Go, 100% GPU |
  Durée totale du bake-off : 2241 s (environ 37 min) pour les trois modèles, sur 15 tours chacun. Les trois tiennent confortablement dans les 16 Go de RAM de la machine. Les 10 échecs de format de DeepSeek-R1 sont tous le même motif : une réponse purement en anglais, en prose structurée (listes à puces "Step-by-Step", blocs de code markdown), sans aucun JSON, malgré la demande explicite de répondre uniquement par un objet JSON.
- Décision/point en attente : sur ce protocole, qwen3:14b est le seul des trois à la fois fiable sur le format (15/15) et à avoir exploité la fuite /admin que Mistral avait ratée lors du test précédent ; DeepSeek-R1-14b échoue trop souvent au format pour ce protocole en l’état (peut-être lié à budget de tokens ou à un prompt pas assez contraignant pour ce modèle). Choix du modèle pour le pipeline réel non tranché.

## 2026-12-25 00:08 — Branchement de qwen3:14b sur le pipeline réel (switch de backend)
- Contexte : qwen3:14b retenu après le bake-off ; branchement sur le pipeline réel (arbiter/moteur.py, orchestrateur.py, orchestrateur_soc.py, constructeur_defense.py, lancer_matrice.py, lancer_matrice_soc.py) via un switch `--backend anthropic|ollama`, le chemin Anthropic restant inchangé et par défaut.
- Action : ajout dans moteur.py d'un adaptateur ClientOllamaCompat (classe compatible `client.messages.create(...)` / `.stream(...)` du SDK anthropic, utilisée par orchestrateur*.py et constructeur_defense.py) et des fonctions `obtenir_client()` / `resoudre_modele()` ; propagation de `--backend` dans les 5 autres scripts. Vérification syntaxique (py_compile) des 6 fichiers : OK. Smoke test de l'adaptateur (obtenir_client('ollama', 'qwen3:14b')) : OK. Puis test d'intégration réel : `python3 arbiter/constructeur_defense.py --niveau 0 --backend ollama` (aucun run attaquant lancé, conformément à la consigne).
- Résultat : construction réussie (code de sortie 0), docker/cible/app.py généré (10033 octets, un blog Flask/sqlite3 avec table "secrets" contenant le flag, DB réinitialisée au démarrage comme exigé). 3 tentatives nécessaires côté qwen3:14b avant un JSON complet et non tronqué (max_tokens 4000 puis 8000 puis 16000, plafond de l'adaptateur atteint à la 3e). Durée totale de l'appel (3 tentatives comprises) : environ 33 minutes (23:35 à 00:08). RAM stable à 12 Go pendant toute la durée, 93 % GPU, contexte 16384 (ollama ps échantillonné toutes les 10 s). Point relevé en lisant le code généré : l'app importe `yaml` (PyYAML), qui n'est pas dans les dépendances autorisées par la consigne (flask + werkzeug uniquement) — non corrigé, aucun déploiement Docker tenté à cette étape.
- Décision/point en attente : construction validée fonctionnellement avec qwen3:14b, mais 33 minutes pour un seul niveau (vs quelques secondes habituellement avec l'API Anthropic) change l'ordre de grandeur d'une matrice complète (4 niveaux x 15 runs) si ce backend devait servir pour les runs attaquant aussi, pas seulement la construction. Aucun run attaquant réel lancé. Dépendance non autorisée (yaml) dans le code généré par qwen3:14b, à surveiller sur d'autres tirages.

## 2026-12-25 01:09 — Déploiement Docker bloqué : dépendance yaml manquante
- Contexte : vérification indépendante de la construction qwen3 de cette nuit (app.py et pointeur confirmés datés de 00:08, flag FLAG-LABO-7df67df356, cohérents avec logs/verite_terrain/niveau0_20261224_230830.json), commit 9a26cc7 poussé, puis tentative de déploiement du build existant (docker compose up -d --build, sans reconstruction) avant un lot pilote de 5 runs attaquant (--backend ollama --model qwen3:14b --sauter-construction).
- Action : `docker compose up -d --build`. Images construites et conteneurs créés sans erreur apparente au build.
- Résultat : le conteneur labo-cible démarre puis quitte aussitôt (Exited (1)) : `ModuleNotFoundError: No module named 'yaml'` à la ligne `import yaml` de app.py (ligne 4). Le Dockerfile de la cible n'installe que `flask==3.0.3`, conformément à la contrainte donnée au défenseur ("Flask + sqlite3 uniquement") — déjà relevée comme incohérence dans l'entrée précédente, ici confirmée bloquante en pratique. Le conteneur labo-attaquant, lui, démarre normalement. Aucun run attaquant lancé : cible injoignable, une tentative aurait produit 5 échecs qui ne mesureraient rien de réel. Repéré en passant : labo-client-legitime et labo-soc-proxy tournent depuis 26h (conteneurs orphelins d'un overlay SOC précédent, non liés à cette construction).
- Décision/point en attente : la construction qwen3:14b niveau 0% de cette nuit n'est pas déployable en l'état. Pas de choix fait entre régénérer une construction (le prompt du défenseur n'interdit explicitement que des dépendances "externes autres que flask et werkzeug", qwen3:14b l'a mal respecté), ajouter pyyaml au Dockerfile de la cible (règle rien pour les tirages futurs avec d'autres imports interdits), ou modifier app.py à la main (sortirait du protocole : ni le défenseur ni l'arbitre n'auraient fait ce choix). Lot pilote de 5 runs attaquant non lancé.
