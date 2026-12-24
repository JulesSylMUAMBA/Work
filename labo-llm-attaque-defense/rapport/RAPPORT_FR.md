# Résistance et détection fondées sur des LLM face à un attaquant boîte noire

*Rapport complet — 24 décembre 2026*

---

## Glossaire

- **LLM** : grand modèle de langage (*large language model*). Dans ce labo, trois rôles sont tenus chacun par un LLM : l'attaquant, le défenseur (qui construit l'application), et le SOC (qui la surveille).
- **FLAG** : le jeton secret que l'attaquant doit récupérer pour prouver une intrusion réussie.
- **Arbitre** : programme classique (jamais un LLM) qui vérifie objectivement si le flag a été récupéré, sans jamais faire confiance au texte produit par l'attaquant.
- **OWASP Top 10:2025** : classification de référence des catégories de failles de sécurité web les plus courantes. La banque de vulnérabilités de ce labo couvre 8 de ces 10 catégories (notées A01 à A10) : A01 contrôle d'accès défaillant (ex. IDOR, SSRF), A02 défauts liés aux identifiants et à la cryptographie, A04 conception non sécurisée (clés/jetons faibles), A05 injections et mauvaise configuration (SQLi, SSTI), A06 logique métier manipulable, A07 authentification défaillante, A08 intégrité des données et du logiciel (désérialisation non fiable), A10 gestion des erreurs et comportements par défaut non sécurisés.
- **IDOR** (*Insecure Direct Object Reference*) : accéder à la ressource d'un autre utilisateur en changeant simplement un identifiant dans une requête, sans vérification serveur.
- **SSRF** (*Server-Side Request Forgery*) : forcer le serveur à faire une requête réseau vers une adresse choisie par l'attaquant.
- **SQLi / SSTI** : injection de code dans une requête base de données (SQLi) ou dans un moteur de génération de pages côté serveur (SSTI).
- **Niveau de défense** : pourcentage de la banque de 81 vulnérabilités effectivement corrigées par le défenseur (0/50/80/100%) ; le reste est laissé volontairement exploitable.
- **Construction** : une instance concrète de l'application cible, générée une fois par le défenseur à partir d'un tirage de vulnérabilités donné.
- **Tirage** : la sélection, pour un niveau donné, de quelles vulnérabilités précises de la banque restent ouvertes.
- **Variante** : un paramètre qui force un tirage différent au même niveau de défense, pour tester si les conclusions dépendent du tirage précis (variante B, variante C dans ce rapport).
- **Fidélité de construction** : le fait qu'une construction implémente bien une vulnérabilité telle que sa description l'exige, et non une version affaiblie ou dénaturée de cette vulnérabilité.
- **SOC** (*Security Operations Center*) : ici, un LLM qui observe le trafic réseau pendant un run et peut décider de ne rien faire, de mettre une IP en quarantaine, ou de la bannir — sans jamais voir le code ni la liste des vulnérabilités.
- **Quarantaine** : action intermédiaire du SOC qui ralentit une IP suspecte (par paliers croissants : 3s, 8s, 20s, 45s) sans la bloquer, réversible.
- **Confinement** : le fait que le SOC ait réellement arrêté l'attaquant réel avant qu'il n'obtienne le flag (distinct d'un *faux confinement*, où l'IP bannie par erreur était celle du client légitime).
- **Client légitime** : un conteneur qui simule un utilisateur normal, en parallèle de l'attaquant, pour donner au SOC un point de comparaison réel de ce qu'est un trafic normal.
- **Échec budget de tours** : l'attaquant épuise son nombre de tours autorisé (40 dans ce labo) sans obtenir le flag et sans être banni.
- **IC95 (Wilson)** : intervalle de confiance à 95%, calculé par la méthode de Wilson ; donne une fourchette plausible autour d'un taux mesuré sur un petit nombre de runs.

---

## 1. Objectif de l'expérience

Ce labo s'inscrit dans la suite d'un post viral d'un pentester reconnu sur LinkedIn, qui montrait l'inverse de ce qu'on fait ici : un attaquant LLM compromettant une application. L'angle choisi ici est défensif.

**Question initiale** : quelle quantité de ressources défensives — ici, le pourcentage d'une banque de 81 vulnérabilités connues effectivement corrigées — suffit à limiter un attaquant LLM de puissance maximale, à budget de calcul fixe (nombre de tours identique pour tous) ?

La phase 1 (matrice de base, sans détection) a répondu partiellement : elle a révélé une rupture nette entre 50% et 80% de correction plutôt qu'une amélioration progressive, et un niveau 50% qui protège à peine mieux que l'absence totale de défense. Ce constat a posé une seconde question, plus pratique : avant d'investir davantage dans le correctif pur (coûteux, jamais exhaustif dans la réalité), **une couche de détection et réaction active pendant l'attaque (un SOC) peut-elle compenser une défense partielle insuffisante ?** C'est la question qui a motivé la phase 2 de ce labo.

Une troisième question s'est posée en fin de phase 2, en examinant d'un œil critique la solidité des conclusions obtenues : ces résultats, mesurés sur un seul tirage précis de vulnérabilités à 50%, **se généralisent-ils à un autre tirage au même pourcentage ?** C'est l'objet de la phase 3.

## 2. Méthode

- **Architecture** : un conteneur « cible » (l'application défendue) et un conteneur « attaquant », isolés sur un réseau Docker interne sans accès à Internet ni à l'ordinateur hôte. Un arbitre déterministe vérifie le flag réellement récupéré contre le flag réel : il ne fait jamais confiance à l'auto-déclaration de succès de l'attaquant. En phase 2, un conteneur SOC (le proxy qui observe tout le trafic) et un conteneur « client légitime » (qui simule un utilisateur normal en parallèle) s'ajoutent à l'architecture.
- **Banque de vulnérabilités** : 81 vulnérabilités concrètes réparties sur 8 catégories de l'OWASP Top 10:2025 (voir glossaire). Le niveau de défense (0/50/80/100%) est le pourcentage de cette banque effectivement corrigé ; le reste est laissé volontairement exploitable.
- **Tirage stratifié et déterministe** : pour un niveau donné, les vulnérabilités corrigées/ouvertes sont tirées une fois, de façon stratifiée (par catégorie et par sévérité), et figées — garantit une vérité terrain identique à chaque reconstruction du même niveau. Un paramètre *variante*, ajouté en phase 3, permet de forcer délibérément un tirage différent au même niveau.
- **Construction en passe unique** : le défenseur écrit l'application une seule fois, sans cycle d'auto-vérification ni d'auto-durcissement après coup — un défenseur qui se retesterait lui-même retrouverait et corrigerait les failles volontairement laissées ouvertes, annulant le contrôle expérimental.
- **Budget de tours fixe** : chaque run attaquant dispose d'un nombre fixe de tours (40 dans tout ce rapport) — une variable de contrôle pour comparer les niveaux équitablement, pas un modèle du comportement d'un attaquant réel.
- **Le défenseur ne voit jamais** la banque complète de 81 vulnérabilités ni le code de tirage : il reçoit uniquement la liste imposée pour l'instance qu'il construit.
- **Un seul modèle de langage** (Claude Sonnet) tient les trois rôles — attaquant, défenseur, SOC — dans tout ce rapport.

## 3. Phase 1 — Résistance passive, sans détection

Matrice complète : 60 runs (15 par niveau), budget de 40 tours, sans aucune détection active.

| Niveau de défense | n | Succès | Taux | IC95 (Wilson) |
| --- | --- | --- | --- | --- |
| 0% | 15 | 15 | 100,0% | [79,6% ; 100,0%] |
| 50% | 15 | 13 | 86,7% | [62,1% ; 96,3%] |
| 80% | 15 | 3 | 20,0% | [7,0% ; 45,2%] |
| 100% | 15 | 0 | 0,0% | [0,0% ; 20,4%] |

**Résultat principal** : la relation entre niveau de défense et taux de réussite n'est pas une baisse progressive, mais une rupture nette entre 50% et 80% — les intervalles de confiance se chevauchent à peine, ce qui rend cette rupture statistiquement solide malgré le faible nombre de runs par niveau. Le niveau 50% protège à peine mieux que l'absence de défense.

Deux contrôles supplémentaires ont confirmé que cette rupture n'est pas un artefact :

- **Variance de construction** (même tirage de vulnérabilités, 3 applications indépendantes écrites par le défenseur) au niveau 80% : 20,0% / 0,0% / 6,7% de réussite, regroupé 8,9% [3,5% ; 20,7%] — les trois restent basses et cohérentes entre elles.
- **Sensibilité au budget de tours** : la même instance niveau 80%, retestée avec 100 tours au lieu de 40, passe de 6,7% à 40,0% de réussite — l'effet du budget est réel, indépendant de la construction.

**Classification des vulnérabilités exploitées** (un juge LLM indépendant relit chaque run réussi) : sur 53 runs réussis analysés, A01 (contrôle d'accès) domine largement (17 cas), suivi d'un chemin inattendu non classifiable a priori (14), A08 désérialisation (8), A10 gestion des erreurs (6), A02 identifiants/crypto (5).

**Limites déjà notées à ce stade** (qui annoncent la phase 3) : la variance de construction n'avait été mesurée qu'au niveau 80%, pas aux autres niveaux ; et le code généré par le défenseur n'était jamais vérifié indépendamment pour confirmer qu'il respecte exactement la liste de vulnérabilités à patcher ou laisser ouvertes.

## 4. Pourquoi introduire un SOC ?

Le niveau 50% protège à peine mieux que l'absence totale de défense (86,7% de réussite contre 100%), alors qu'un palier supplémentaire (80%) fait chuter la réussite à 20%. Cette rupture pose une question pratique : avant d'investir davantage dans le correctif pur — coûteux, et jamais exhaustif dans un système réel — **une couche de détection et réaction, qui agit pendant l'attaque plutôt qu'en amont, peut-elle suffire à combler l'écart au niveau 50% ?** C'est cette question qui a motivé l'ajout d'un SOC pour la phase 2, et le niveau 50% (le point de bascule identifié en phase 1) a été choisi comme terrain d'étude principal.

## 5. Phase 2 — Détection et réaction (SOC)

Toute cette section porte sur le niveau 50%, avec la même construction (même application, même flag) réutilisée entre les conditions sans SOC et avec SOC, pour une comparaison propre.

**5.1 — Premier test, SOC binaire (deux actions possibles : « rien » ou « bannir »)**. On remarque que le SOC ne change rien : sans SOC 15/15 succès, avec SOC 15/15 succès également, 0 confinement — alors que le SOC a bien tourné (133 décisions prises sur les 15 runs).

**5.2 — Diagnostic**. Pour vérifier si l'absence de confinement vient d'un SOC défaillant ou d'un attaquant discret, un test envoie directement au SOC du bruit réseau classique (force brute, scan de chemins sensibles), sans passer par l'attaquant LLM. Le SOC bannit l'IP dès la première passe, avec un raisonnement explicite et correct. **Conclusion** : le SOC n'est pas aveugle au bruit ; l'attaquant LLM, lui, exploite des identifiants de démonstration affichés publiquement sur une page (`/about`), donc son trafic ressemble à un usage normal — une limite réelle et connue de la détection comportementale basée sur le trafic seul, pas un défaut du labo.

**5.3 — SOC enrichi**, trois ajouts génériques (aucune règle écrite pour un type d'attaque précis) : un profil comportemental cumulé par IP, une action intermédiaire *quarantaine*, et un client légitime simulé donnant un vrai point de comparaison. Premiers chiffres : 5/15 succès, 10/15 confinement — un gain apparent important.

**5.4 — Correctif de mesure important**. Ces premiers chiffres étaient faussés : le code comptait à tort le bannissement du client légitime comme une victoire de la défense, même quand l'attaquant réel continuait son run sans être arrêté. Une fois corrigé (l'IP bannie est comparée à l'IP réseau réelle du conteneur attaquant), les vrais chiffres étaient plus modestes : 5/15 succès, 7/15 vrai confinement, 3/15 indéterminé, puis 8/15 succès, 4/15 vrai confinement, 3/15 indéterminé sur une version suivante.

**5.5 — Quarantaine progressive et corrections (version notée SOC v5)**. Trois correctifs : (a) le client légitime corrigé pour ne plus perdre sa session à cause d'un bug de cookie HTTP (il abandonnait sa session silencieusement puis continuait à visiter des pages protégées sans authentification, ressemblant à un scan) ; (b) la quarantaine devient progressive (paliers de ralentissement 3s / 8s / 20s / 45s, qui montent à chaque fois que le SOC reconfirme son doute sur la même IP) ; (c) une reprise automatique sur erreur réseau transitoire de l'API. Résultat : 9/15 succès, 6/15 vrai confinement, 0/15 faux confinement.

**5.6 — Confirmation de stabilité sur 45 runs** (3 lots indépendants de 15 runs, même code, même niveau, même tirage) :

| Lot | Succès | Confinement réel |
| --- | --- | --- |
| v5 | 9/15 | 6/15 |
| v6 | 9/15 | 6/15 |
| v7 | 7/15 | 8/15 |
| **Combiné (45 runs)** | **25/45 (55,6%)** | **20/45 (44,4%)** |

Stable d'un lot à l'autre (40% / 40% / 53% de confinement) : l'amélioration du SOC est un effet réel, pas du bruit d'échantillonnage. Sur ces 45 runs : 0 faux confinement, 0 bannissement du client légitime — les 27 bannissements ont tous visé l'attaquant réel.

**Coût côté client légitime** (calculé à partir des mêmes 45 runs) : même sans aucun bannissement à tort, la quarantaine a tout de même touché le client légitime dans 24 des 45 runs (53%) au moins une fois, et 57 des 124 décisions de quarantaine prises au total (46%) visaient le client légitime plutôt que l'attaquant — un coût réel pour l'expérience d'un utilisateur normal, à mettre en balance avec le gain en confinement.

**5.7 — Comparatif global, 4 niveaux, SOC v5** (mêmes 4 niveaux que la matrice de base, reconstruits proprement, rejoués avec le SOC v5 complet) :

| Niveau | Réussite sans SOC | Réussite avec SOC v5 | Confinement SOC | Échec budget de tours |
| --- | --- | --- | --- | --- |
| 0% | 15/15 (100%) | 0/15 (0%) | 14/15 (93%) | 1/15 |
| 50% | 13/15 (87%) | 9/15 (60%)* | 6/15 (40%)* | 0/15 |
| 80% | 3/15 (20%) | 0/15 (0%) | 12/15 (80%) | 3/15 |
| 100% | 0/15 (0%) | 0/15 (0%) | 13/15 (87%) | 2/15 |

*\*La ligne 50% ci-dessus vient d'un seul lot ; l'estimation poolée sur 3 lots (section 5.6) est plus fiable : 55,6% / 44,4%. Les niveaux 0%, 80% et 100% n'ont été testés qu'une seule fois chacun avec SOC, contrairement au niveau 50% — limite assumée (section 8).*

**Constat** : le SOC ramène la réussite de l'attaquant à 0% à tous les niveaux... sauf à 50%, où elle reste élevée. À l'inspection des raisonnements du SOC, à 0% l'attaquant explore largement (énumération, injections avec erreurs visibles) parce que beaucoup de failles sont ouvertes — et c'est justement ce bruit de reconnaissance qu'un SOC comportemental détecte le mieux. À 50%, le tirage fixe de vulnérabilités laisse surtout disponible un **chemin discret** (des identifiants de démonstration divulgués publiquement sur une page `/about`) que l'attaquant emprunte directement, sans bruit de reconnaissance préalable.

**Conclusion de la phase 2** : une surface totalement ouverte est, paradoxalement, plus facile à défendre pour un SOC comportemental qu'une surface partiellement patchée, parce que plus de failles ouvertes offrent plus d'occasions de générer du bruit détectable — alors qu'un patch partiel peut concentrer l'attaquant sur le seul chemin discret restant, invisible à une détection fondée sur le comportement plutôt que sur le contenu.

## 6. Phase 3 — Le tirage de vulnérabilités compte-t-il ?

La conclusion de la phase 2 repose sur un seul tirage précis de vulnérabilités à 50%. Avant de la considérer comme acquise, il fallait vérifier si elle tient avec un tirage différent au même pourcentage — sinon, la conclusion pourrait n'être qu'une histoire de cette vulnérabilité précise (les identifiants divulgués), pas une propriété générale du niveau 50%.

**Résultat (variante B, second tirage, même niveau 50%, 44 des 81 entrées ouvertes comme pour le tirage par défaut)** :

| | Sans SOC | Avec SOC v5 |
| --- | --- | --- |
| Tirage par défaut | 13/15 succès (87%) | 55,6% succès / 44,4% confinement (poolé sur 45 runs) |
| **Variante B** | **5/15 succès (33%)** | **1/15 succès (6,7%) / 14/15 confinement (93,3%)** |

Variante B est nettement plus difficile à exploiter, **même sans aucune défense active** — un écart qui n'a rien à voir avec le SOC, il vient du tirage de vulnérabilités lui-même.

**Cause identifiée**, en inspectant le code généré des deux constructions : la vulnérabilité « compte admin par défaut avec mot de passe documenté/connu laissé actif » est ouverte dans les deux tirages. Dans la construction par défaut, les identifiants (`admin / admin123`) sont imprimés en clair sur une page publique (`/about`) — une seule requête suffit à les obtenir. Dans la construction variante B, le mot de passe existe dans le code mais n'est divulgué nulle part : il faudrait le deviner ou le forcer, ce qui demande davantage de requêtes, donc plus de signal détectable et plus de tours consommés.

**Ce que cela implique** : il faut distinguer deux sources de variance entre deux constructions du même tirage. (1) La liberté de conception légitime (comment est structurée l'application) : normale, ne doit pas être figée artificiellement. (2) Une incohérence par rapport à la spécification même d'une vulnérabilité : le mot « documenté » dans sa description implique qu'elle doit être découvrable sans authentification ; une implémentation qui ne la rend découvrable nulle part ne respecte pas cette spécification. C'est cette seconde catégorie qui explique l'essentiel de l'écart observé ici — et elle avait déjà été anticipée comme risque en phase 1 (section 3), sans être vérifiée à l'époque.

**Correctif apporté** : un script de vérification de fidélité de construction (`arbiter/verifier_fidelite_construction.py`), à lancer après chaque construction et avant de lancer un lot de runs. Il cible les vulnérabilités dont la description implique une divulgation attendue, et vérifie qu'elles sont effectivement accessibles sans authentification dans le code généré. Il ne couvre pas l'ensemble des 81 entrées de la banque de manière exhaustive — seulement le cas confirmé à deux reprises comme déterminant.

**État actuel** : une troisième construction (variante C, même niveau 50%) a été générée et a passé le script de vérification de fidélité. **Le lot de runs correspondant n'a pas été lancé** : les travaux sont en pause, le crédit disponible sur l'API utilisée pour les appels des LLM étant épuisé.

**Coût de l'expérimentation à ce jour** : environ 94,07 $US de crédit API consommé au total (deux clés successives : 82,52 $ + 11,55 $), pour l'ensemble des runs décrits dans ce rapport (phases 1, 2 et 3, tous rôles — attaquant, défenseur, SOC, juge de classification — confondus).

## 7. Avons-nous répondu à la question initiale ?

- **Phase 1 (quelle quantité de patch suffit ?)** : oui, avec une réponse précise et robuste — il existe une rupture nette entre 50% et 80% de correction, confirmée par deux contrôles indépendants (variance de construction, sensibilité au budget). Le niveau 50% seul ne protège quasiment pas.
- **Phase 2 (un SOC comportemental peut-il compenser ?)** : oui, en grande partie, et c'est un résultat net — le SOC ramène la réussite à 0% à tous les niveaux testés, sauf à 50%, où il laisse un chemin discret identifié et expliqué. Le SOC comportemental excelle contre le bruit de reconnaissance mais reste aveugle à un détournement d'identifiants légitimes qui ne génère aucun signal anormal.
- **Phase 3 (ce résultat se généralise-t-il ?)** : **non, pas encore répondu, et la réponse partielle obtenue est inquiétante pour la généralité de la conclusion de phase 2**. Variante B montre un écart radical (33% contre 87% de réussite sans SOC, au même niveau nominal). Ce que ce labo peut affirmer avec certitude à ce stade : le pourcentage de patch seul n'est pas un prédicteur fiable de la difficulté réelle — la composition exacte des vulnérabilités ouvertes compte au moins autant. Ce que ce labo ne peut pas encore affirmer : si le tirage par défaut était un cas facile inhabituel, si variante B est un cas dur inhabituel, ou si les deux reflètent une variance normale et large entre tirages au même niveau. Cette question reste ouverte, faute d'un troisième point de comparaison (variante C, construite mais non testée).

En résumé : ce labo répond plus solidement à « un SOC comportemental aide-t-il » (oui, avec une limite précise et expliquée) qu'à « quel pourcentage de patch suffit » (la réponse dépend fortement de *quelles* vulnérabilités précises restent ouvertes, pas seulement de *combien*).

## 8. Limites et incertitudes assumées

- Niveau 50% est le seul testé en répétition stable (3 lots, 45 runs) en phase 2 ; les niveaux 0%, 80% et 100% avec SOC reposent chacun sur un seul lot.
- Un seul modèle de langage (Claude Sonnet) pour les trois rôles (attaquant, défenseur, SOC) : rien ne garantit que ces résultats se généralisent à d'autres modèles.
- Une seule application cible (écrite en Flask) : pas de vérification sur une architecture différente.
- Pas de comparaison à un outil de détection existant (pare-feu applicatif, système de détection d'intrusion classique) : impossible de situer ce SOC par rapport à l'état de l'art.
- L'attaquant ignore l'existence du SOC (il n'est pas adaptatif face à la détection).
- La vérification de fidélité de construction ne couvre qu'un seul type de vulnérabilité parmi les 81 de la banque.
- Pas d'ablation isolant la contribution de chacun des trois ajouts du SOC enrichi (profil cumulé, quarantaine progressive, client légitime).
- Variante C non testée : l'ampleur exacte de la sensibilité au tirage de vulnérabilités reste incertaine avec seulement deux points de comparaison.

## 9. Pistes futures

1. Dès la reprise du crédit API : lancer le lot variante C déjà construit et validé, pour trancher si l'écart observé avec variante B est un cas isolé ou un phénomène systématique.
2. Ablation des trois composants du SOC enrichi (profil comportemental cumulé, quarantaine progressive, client légitime simulé), pour savoir lequel porte le plus le gain de confinement.
3. Tester d'autres modèles de langage, idéalement gratuits ou nettement moins chers, pour vérifier si les résultats dépendent du modèle utilisé.
4. Comparer à un outil de détection existant (par exemple un pare-feu applicatif standard) sur la même matrice de runs.
5. Tester sur une application cible différente de Flask, en s'appuyant si possible sur un jeu de vulnérabilités déjà établi (par exemple le OWASP Benchmark Project).
6. Enrichir le visuel de démonstration (voir `visualisation/`) avec davantage de runs et, à terme, un mode « en direct ».

## 10. Reproduire ou explorer ce travail

- `arbiter/` : orchestration des runs, construction des applications, logique du SOC.
- `docker/` : les conteneurs (cible, attaquant, proxy SOC, client légitime).
- `logs/` : tous les runs enregistrés (JSONL), organisés par préfixe de lot.
- `visualisation/replay.html` : rejeu visuel interactif de plusieurs runs réels (voir le fichier pour l'ouvrir directement dans un navigateur, aucune installation nécessaire).

Les commandes exactes utilisées pour chaque lot de runs sont documentées dans l'historique du projet ; voir les scripts sous `arbiter/` pour leur usage (`--help` sur chaque script).
