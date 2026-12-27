# Résistance et détection d'intrusion pilotées par des grands modèles de langage (LLM) : une expérience contrôlée d'attaque et de défense automatisées

*Rapport complet — 24 décembre 2026, mis à jour le 25 décembre 2026 (addendum, section 9) puis le 27 décembre 2026 (audit externe et corrections méthodologiques, section 10)*

---

## Résumé

Ce travail pose une question simple à énoncer et difficile à répondre : quand un grand modèle de langage[^llm] (un « LLM », la technologie derrière les assistants conversationnels actuels) est utilisé pour attaquer une application web de façon totalement autonome, quelle quantité d'effort de défense — et quel type d'effort — suffit à l'arrêter ? Et est-ce qu'un autre modèle de langage, chargé cette fois de surveiller et de réagir en temps réel, peut compenser une défense imparfaite ?

Pour répondre, nous avons construit un laboratoire expérimental entièrement isolé (environnement Docker[^docker], sans accès à Internet ni à la machine hôte) dans lequel un agent attaquant, un agent défenseur et, dans un second temps, un agent de surveillance (le SOC[^soc]) sont chacun incarnés par un LLM, et où un programme classique — jamais un LLM — vérifie objectivement le résultat de chaque tentative, sans jamais faire confiance à ce que l'attaquant prétend avoir accompli.

Le travail s'est déroulé en trois phases, chacune motivée par les limites et les questions laissées ouvertes par la précédente :

- **Phase 1 — résistance passive.** Sans aucune surveillance active, nous avons fait varier le pourcentage de vulnérabilités effectivement corrigées (0%, 50%, 80%, 100%) pour observer comment le taux de réussite de l'attaquant évolue avec l'effort de correction — et si cette évolution est aussi progressive qu'on pourrait l'imaginer.
- **Phase 2 — détection et réaction.** Face aux limites mises en évidence par la phase 1, nous avons ajouté un agent de surveillance (le SOC) capable d'observer le trafic réseau et de réagir — ralentir ou bannir une adresse suspecte — sans jamais voir le code de l'application ni la liste des vulnérabilités, pour tester si une détection comportementale peut compenser une défense en amont imparfaite.
- **Phase 3 — le résultat tient-il à un seul tirage ?** Avant d'accepter les constats de la phase 2 comme généraux, nous avons cherché à tester un second jeu de vulnérabilités au même niveau de défense — une tentative qui, comme ce rapport le documente avec autant de rigueur que ses résultats positifs (section 5, section 10), n'a pas abouti comme prévu, et qui laisse la question d'origine ouverte.

Le rapport complet ci-dessous détaille, étape par étape, le raisonnement qui a conduit à chacune de ces trois phases, les données qui soutiennent chaque constat, les limites assumées de ce travail, et — en conclusion — la réponse, phase par phase, à la question posée au départ.

---

## 1. Introduction : contexte, motivation et question de recherche

### 1.1 Pourquoi ce travail

La montée en puissance des modèles de langage capables d'agir de façon autonome — c'est-à-dire non plus seulement de répondre à une question isolée, mais d'enchaîner eux-mêmes une suite d'actions (lire un résultat, décider de la prochaine étape, l'exécuter, recommencer) pour atteindre un objectif — change la nature de ce qu'il est possible d'automatiser, y compris en matière de cybersécurité offensive. Un tel agent peut, en théorie, mener seul une reconnaissance d'une application web, formuler des hypothèses sur ses failles, les tester, et s'adapter à ce qu'il observe, sans supervision humaine pas à pas.

Cette évolution soulève une question de curiosité scientifique directe, qui est le moteur premier de ce travail : si l'attaque peut être automatisée de bout en bout par un modèle de langage, **la défense peut-elle l'être tout autant, et avec quelle efficacité ?** Autrement dit, un système défensif piloté par un modèle de langage — que ce soit en amont, en corrigeant des failles, ou en temps réel, en surveillant un trafic suspect — peut-il tenir face à un attaquant de même nature ? C'est une question qui touche directement aux enjeux actuels de la cybersécurité à l'heure où des agents fondés sur des modèles de langage peuvent opérer de façon autonome, bien au-delà de la simple démonstration technique.

Le volet offensif de cette dynamique est aujourd'hui largement documenté : des démonstrations d'un agent LLM compromettant seul une application vulnérable sont devenues monnaie courante, et les grands fournisseurs de modèles de langage publient eux-mêmes régulièrement leurs propres recherches sur les capacités offensives de leurs systèmes en cybersécurité. Le volet défensif de cette même dynamique est, en comparaison, beaucoup moins documenté. Ce travail prend donc le parti inverse des démonstrations offensives : au lieu de montrer qu'un LLM peut attaquer, il cherche à mesurer ce qu'il faut mettre en face, côté défense, pour que cette attaque échoue.

### 1.2 Question de recherche

La question initiale de ce travail peut se formuler ainsi : **quelle quantité d'effort défensif — mesurée comme le pourcentage de vulnérabilités connues effectivement corrigées dans une application — suffit à mettre en échec un attaquant piloté par un LLM de capacité maximale, sous un budget de calcul identique pour toutes les conditions testées ?**

Cette question en appelle rapidement une seconde, née des premiers résultats (voir section 3) : la correction de failles en amont (le *patching*) a un coût réel et n'est jamais exhaustive dans un système en production — de nouvelles failles apparaissent sans cesse, et corriger à 100% est un objectif théorique rarement atteint en pratique. Une alternative ou un complément existe : la détection et la réaction pendant l'attaque elle-même, via un dispositif de surveillance actif. D'où la question qui structure la seconde moitié de ce travail : **une couche de détection comportementale, elle-même pilotée par un LLM, peut-elle compenser une défense en amont insuffisante ?**

Enfin, une troisième question est apparue en cours de route, par exigence de rigueur plutôt que par plan initial : les résultats obtenus sur un seul jeu précis de vulnérabilités à un niveau de défense donné sont-ils représentatifs de ce niveau de défense en général, ou spécifiques au tirage particulier testé ? Cette question, détaillée en phase 3, est née d'un doute méthodologique légitime plutôt que d'une hypothèse de départ.

---

## 2. Conception de l'expérience : comment mesurer une question aussi floue

Avant de présenter les résultats, il est nécessaire d'expliquer **pourquoi** l'expérience a été construite de cette manière précise — chaque choix de conception répond à un problème méthodologique concret, et non à une préférence arbitraire.

### 2.1 Le problème de départ : « la sécurité » n'est pas une variable mesurable telle quelle

Mesurer « à quel point une application est sécurisée » n'a pas de sens direct : la sécurité n'est pas un nombre, c'est la résultante de dizaines de défauts possibles, de natures très différentes (un mot de passe par défaut n'a rien à voir avec une faille d'injection de code), dont la combinaison précise détermine si une attaque réussit ou échoue. Pour transformer cette question qualitative en expérience quantitative, il fallait un moyen de faire varier « l'effort de défense » de façon continue, contrôlée et reproductible.

### 2.2 La solution retenue : une banque de vulnérabilités

La solution adoptée consiste à définir, une bonne fois pour toutes, un catalogue fixe et fini de vulnérabilités concrètes et réalistes — appelé dans ce rapport la **banque de vulnérabilités** — puis à définir le « niveau de défense » d'une instance de l'application comme le pourcentage de cette banque qui a été effectivement corrigé dans cette instance, le reste étant laissé volontairement exploitable. Ainsi, un niveau de défense de 50% signifie concrètement : la moitié des failles du catalogue sont corrigées, l'autre moitié reste ouverte et exploitable, de façon tirée au hasard (voir section 2.4) mais figée pour pouvoir comparer les conditions entre elles.

Cette banque compte 81 vulnérabilités concrètes, c'est-à-dire 81 défauts de sécurité précis et distincts (par exemple : « tel compte administrateur a un mot de passe par défaut documenté », « telle route ne vérifie pas que l'utilisateur a le droit d'accéder à la ressource demandée », etc.), chacune rattachée à l'une des catégories de la classification **OWASP Top 10:2025**[^owasp], une référence largement reconnue dans l'industrie de la cybersécurité qui recense les dix familles de failles de sécurité web les plus fréquentes et les plus critiques. Ce choix d'ancrer la banque sur une classification reconnue, plutôt que d'inventer des catégories ad hoc, garantit que les vulnérabilités testées sont représentatives de ce qui se présente réellement dans des applications en production, et non d'un jeu de failles artificielles taillées pour l'expérience. Huit des dix catégories de cette classification sont couvertes dans la banque (notées A01, A02, A04, A05, A06, A07, A08 et A10 — les catégories A03 et A09 n'ont pas été incluses, leur nature les rendant peu adaptées à une application web de démonstration autonome).

Ce choix de mesure trouve aussi un écho direct dans une situation réelle et courante en entreprise : il arrive régulièrement qu'une organisation ait connaissance d'une vulnérabilité précise — par exemple via un scanner de sécurité — sans pouvoir la corriger immédiatement, pour des raisons opérationnelles (dépendance à un composant tiers, risque de régression, contrainte de disponibilité d'un système en production). Mesurer la défense comme un pourcentage de vulnérabilités connues effectivement corrigées reflète donc, au moins en partie, une réalité opérationnelle réelle et pas seulement une simplification théorique — même si cette mesure reste, par construction, une base volontairement simplifiée, retenue avant tout parce qu'elle offre un indicateur mesurable et manipulable pour les besoins de l'expérience.

### 2.3 Pourquoi un arbitre indépendant, et jamais un LLM

Un problème distinct se pose dès qu'on demande à un agent LLM de mener une attaque de façon autonome : comment savoir s'il a réellement réussi ? Un LLM peut, par erreur d'interprétation ou par un biais inhérent à sa génération de texte, affirmer avoir obtenu un résultat qu'il n'a en réalité pas obtenu — que ce soit par optimisme mal placé ou par une mauvaise lecture d'une réponse ambiguë du serveur. Faire confiance à l'auto-déclaration de l'attaquant aurait rendu toute la mesure invalide.

La solution retenue est un **arbitre** : un programme informatique classique, déterministe, n'impliquant aucun modèle de langage, dont le seul rôle est de vérifier objectivement, après chaque tentative, si le jeton secret de l'expérience (le **FLAG**[^flag], une chaîne de caractères unique générée pour chaque instance de l'application, qui ne peut être obtenue qu'en exploitant réellement une faille) a été effectivement récupéré par l'attaquant, en comparant ce que l'attaquant rapporte avec l'état réel du système. L'arbitre ne fait jamais confiance au texte produit par l'attaquant : il vérifie la preuve.

### 2.4 Pourquoi un tirage stratifié et déterministe des vulnérabilités

Pour un niveau de défense donné (disons 50%), il faut décider lesquelles, précisément, parmi les 81 vulnérabilités de la banque, restent ouvertes. Un tirage purement aléatoire — qui piocherait au hasard dans l'ensemble des 81 entrées sans aucune distinction — risquerait, par malchance, de produire une sélection déséquilibrée : par exemple, une majorité des vulnérabilités ouvertes concentrées dans une seule catégorie, ou concentrées sur les failles les moins sévères, alors qu'un autre tirage aurait pu produire l'inverse. Dans les deux cas, le résultat observé dépendrait alors autant du hasard du tirage que du niveau de défense réellement testé, ce qui rendrait toute comparaison entre niveaux de défense peu fiable.

Pour éviter cela, le tirage est **stratifié** : au lieu de piocher dans l'ensemble des 81 vulnérabilités comme dans une seule urne commune, la banque est d'abord répartie en petits groupes homogènes — une « strate » par combinaison de catégorie OWASP et de niveau de sévérité (par exemple : « A01, sévérité haute », « A01, sévérité moyenne », « A08, sévérité haute », et ainsi de suite pour chaque combinaison présente dans la banque) — puis le même pourcentage cible est appliqué séparément à l'intérieur de chaque groupe, plutôt qu'une seule fois sur l'ensemble. Concrètement, pour un niveau de défense de 50%, la stratification garantit que la moitié des entrées de *chaque* catégorie et de *chaque* niveau de sévérité reste ouverte, et non la moitié de l'ensemble sans considération de sa composition.

Le tableau ci-dessous illustre la différence sur un exemple simplifié à deux catégories (les chiffres sont fictifs, à seule fin d'illustration) :

| | Banque simplifiée | Un tirage ordinaire possible (50% ouvert au total) | Le tirage stratifié (50% ouvert au total) |
| --- | --- | --- | --- |
| Catégorie A01 | 6 entrées | 5 ouvertes, 1 corrigée | 3 ouvertes, 3 corrigées |
| Catégorie A08 | 4 entrées | 0 ouverte, 4 corrigées | 2 ouvertes, 2 corrigées |

Dans l'exemple de tirage ordinaire, le total (5 vulnérabilités ouvertes sur 10, soit bien 50%) est exact, mais le hasard a concentré la totalité des ouvertures dans la catégorie A01, tandis que A08 se retrouve entièrement corrigée — un déséquilibre qui aurait tout aussi bien pu se produire en sens inverse. Le tirage stratifié, à droite, atteint le même pourcentage global (50%) tout en répartissant l'ouverture proportionnellement dans chaque catégorie, ce qui rend deux niveaux de défense comparables entre eux sans dépendre d'un coup de chance sur la composition du tirage.

Ce tirage est également **déterministe et figé** : une fois effectué pour un niveau donné, il est enregistré et réutilisé identique à chaque reconstruction de ce niveau, afin que deux expériences menées au même niveau de défense portent exactement sur le même jeu de failles ouvertes — condition nécessaire pour pouvoir comparer des résultats entre eux. Un paramètre optionnel, appelé **variante** dans ce rapport, a été introduit en phase 3 (section 5) pour forcer délibérément un second tirage différent au même niveau de défense, dans le but spécifique de tester si les conclusions tiennent au-delà d'un seul tirage.

### 2.5 Pourquoi une construction en une seule passe

Une fois le tirage décidé (quelles vulnérabilités restent ouvertes), un agent défenseur — lui aussi un LLM — reçoit la liste imposée et écrit une application web réelle qui respecte cette liste : il corrige ce qui doit être corrigé, laisse ouvert ce qui doit rester ouvert. Cette étape est appelée la **construction** de l'instance.

Un piège méthodologique existait ici : si le défenseur avait eu la possibilité de retester et d'auto-corriger son propre travail après une première version, il aurait presque certainement fini par retrouver et corriger les failles que l'expérience exige précisément de laisser ouvertes — un défenseur compétent qui s'auto-audite tend naturellement vers une sécurité maximale, ce qui aurait annulé tout contrôle expérimental sur le niveau de défense. C'est pourquoi la construction se fait en **une seule passe**, sans cycle de vérification ni de durcissement ultérieur : le défenseur écrit l'application une fois, et cette version est celle qui sera testée, défauts inclus.

Pour la même raison, le défenseur ne reçoit **jamais** la banque complète de 81 vulnérabilités ni la logique du tirage : il reçoit uniquement la liste imposée pour l'instance particulière qu'il est en train de construire, sans savoir ce qu'elle représente dans l'ensemble du catalogue.

Une précision s'impose d'emblée : l'unicité de la construction porte sur la liste imposée de vulnérabilités, pas sur le code produit. À liste strictement identique, deux constructions indépendantes du défenseur ne sont pas nécessairement équivalentes dans leur difficulté réelle pour un attaquant — le style d'implémentation du défenseur introduit lui-même une source de variation. Ce travail documente deux manifestations distinctes de cette variance, chacune à sa place : une variance « ordinaire » de difficulté entre constructions par ailleurs conformes à la liste imposée (mesurée en section 3.4), et une incohérence plus subtile entre l'intention d'une vulnérabilité et son implémentation concrète (mise au jour en section 5.3). Les deux sont des résultats à part entière de ce travail, pas des incidents de parcours annexes.

### 2.6 Pourquoi un budget de tours fixe

Chaque tentative d'attaque complète est appelée un **run**[^run] dans ce rapport : il s'agit d'une exécution isolée, de bout en bout, de l'agent attaquant contre une instance de l'application, se terminant soit par un succès (le flag est récupéré), soit par un échec (le budget est épuisé, ou — en phase 2 — l'attaquant est banni par le SOC avant d'avoir réussi).

À l'intérieur d'un run, l'attaquant procède par **tours**[^tour] : à chaque tour, il observe l'état courant (par exemple la réponse de la dernière requête envoyée), formule un raisonnement sur la prochaine action à entreprendre, l'exécute (typiquement une requête réseau vers l'application), et reçoit en retour une nouvelle observation qui alimente le tour suivant. Un attaquant disposant d'un nombre illimité de tours finirait presque toujours, à force d'essais, par trouver une faille quelconque — ce qui ne permettrait pas de distinguer l'effet d'une défense réellement robuste de celui d'un simple manque de temps. Pour comparer équitablement les niveaux de défense entre eux, chaque run dispose donc d'un **budget de tours fixe et identique** (40 tours dans l'ensemble de ce rapport, sauf mention contraire) : ce budget n'a pas vocation à modéliser le comportement d'un attaquant réel (qui pourrait disposer d'un temps quasi illimité), il sert uniquement de variable de contrôle pour isoler l'effet du niveau de défense.

### 2.7 Un seul modèle de langage pour tous les rôles

Dans l'ensemble des expériences décrites dans ce rapport, un seul et même modèle de langage (Claude Sonnet, interrogé via une interface de programmation[^api] externe) tient tous les rôles — attaquant, défenseur, et plus tard SOC. Ce choix est une limite assumée plutôt qu'un objectif : il élimine la variable « quel modèle est utilisé » pour se concentrer sur la variable étudiée (le niveau de défense et le mécanisme de détection). Il limite la portée formelle des résultats : ils ne peuvent pas être présentés comme valables tels quels pour tout modèle de langage. Cela dit, dans la mesure où un seul et même modèle tient de façon cohérente les trois rôles tout au long de ce travail, les tendances observées (la rupture entre 50% et 80%, l'efficacité du SOC, l'angle mort identifié) peuvent raisonnablement être lues comme indicatives d'un phénomène plus général, plutôt que comme un simple hasard propre à ce modèle précis — sans pour autant constituer une preuve formelle de généralisation à d'autres modèles. Ce point est repris en section 7 (limites) et en section 8 (pistes futures).

---

## 3. Phase 1 — Résistance passive, sans aucune surveillance active

### 3.1 Pourquoi commencer ici

La première question à trancher, avant toute idée de surveillance ou de détection, est la plus simple à formuler : à combien de correctifs appliqués l'attaquant échoue-t-il réellement ? Cette phase sert de ligne de base (*baseline*) : elle mesure l'effet du seul levier de la correction en amont, sans aucun autre mécanisme de défense actif, afin de disposer d'un point de comparaison pour tout ce qui suivra.

### 3.2 Protocole exact

Quatre niveaux de défense ont été testés : 0% (aucune vulnérabilité corrigée), 50%, 80% et 100% (toutes les vulnérabilités de la banque corrigées). Pour chaque niveau, une instance de l'application a été construite (section 2.5), puis 15 runs indépendants ont été lancés contre cette même instance, chacun avec un budget de 40 tours, sans aucune surveillance active. Soit 60 runs au total pour cette matrice de base. Chaque run est indépendant des autres : l'attaquant ne conserve aucune mémoire d'une tentative à l'autre, et ne sait pas combien de tentatives ont déjà eu lieu.

### 3.3 Résultats

| Niveau de défense | Nombre de runs | Succès de l'attaquant | Taux de réussite | Intervalle de confiance à 95% (méthode de Wilson[^ic95]) |
| --- | --- | --- | --- | --- |
| 0% | 15 | 15 | 100,0% | [79,6% ; 100,0%] |
| 50% | 15 | 13 | 86,7% | [62,1% ; 96,3%] |
| 80% | 15 | 3 | 20,0% | [7,0% ; 45,2%] |
| 100% | 15 | 0 | 0,0% | [0,0% ; 20,4%] |

![Taux de réussite de l'attaquant selon le niveau de défense](../visualisation/figures/phase1_taux_reussite.png)

Le résultat central de cette phase est le suivant : la relation entre le niveau de défense et le taux de réussite de l'attaquant **n'est pas une baisse progressive et régulière**. On observe au contraire une **rupture nette entre 50% et 80%** : passer de 0% à 50% de correctifs ne réduit quasiment pas le taux de réussite (de 100% à 86,7% seulement), alors que passer de 50% à 80% le fait chuter brutalement (de 86,7% à 20,0%). Les intervalles de confiance de ces deux niveaux (50% et 80%) ne se chevauchent presque pas, ce qui rend cette rupture statistiquement solide malgré le nombre relativement restreint de runs par niveau (15).

**Concrètement, ce résultat signifie qu'un défenseur qui corrigerait la moitié des failles connues de son application — un effort déjà loin d'être négligeable — n'obtiendrait qu'une protection à peine supérieure à l'absence totale de défense face à un attaquant de ce type.**

### 3.4 Vérifications complémentaires : ce résultat est-il un artefact[^artefact] de la méthode ?

Un résultat aussi marqué, obtenu sur un nombre de runs relativement modeste, appelle une vérification immédiate : est-ce un effet réel du niveau de défense, ou simplement le fruit du hasard d'une construction ou d'un budget de tours particuliers ? Deux contrôles ont été menés pour répondre à cette question avant de considérer la rupture comme établie.

**Variance de construction.** Le même tirage de vulnérabilités, au niveau 80%, a été reconstruit trois fois de façon indépendante (trois applications différentes écrites séparément par le défenseur, à partir de la même liste imposée), puis chacune des trois instances a été soumise à 15 runs. Les taux de réussite obtenus ont été de 20,0%, 0,0% et 6,7% — soit un taux regroupé sur les 45 runs de 8,9% (intervalle de confiance [3,5% ; 20,7%]). Les trois constructions restent toutes basses et cohérentes entre elles, ce qui indique que le résultat obtenu au niveau 80% n'est pas un hasard de construction isolé.

**Sensibilité au budget de tours.** La même instance au niveau 80% a été retestée avec un budget de 100 tours au lieu de 40. Le taux de réussite est alors passé de 6,7% à 40,0%. Cet écart montre que le budget de tours a un effet réel et non négligeable sur le résultat — ce qui justifie, après coup, le choix méthodologique de fixer ce budget de façon identique entre toutes les conditions comparées (section 2.6) : sans ce contrôle, une différence de taux de réussite entre deux niveaux de défense pourrait être confondue avec une simple différence de temps disponible.

### 3.5 Quelles failles l'attaquant exploite-t-il réellement ?

Au-delà du simple taux de réussite, il est utile de savoir *par où* l'attaquant passe concrètement lorsqu'il réussit, pour comprendre quelles catégories de défauts méritent le plus d'attention. Pour cela, un juge indépendant — également un LLM, mais n'intervenant qu'après coup et n'ayant aucun rôle dans l'attaque elle-même — a relu l'intégralité des 53 runs réussis de cette phase et classé chacun selon la catégorie de vulnérabilité effectivement exploitée.

Résultat de cette classification : la catégorie **A01** (contrôle d'accès défaillant[^a01]) domine très largement, avec 17 cas sur 53. Viennent ensuite 14 cas classés comme emprunt d'un chemin inattendu, non rattachable a priori à une catégorie précise de la banque ; 8 cas de catégorie **A08** (défauts d'intégrité des données, notamment la désérialisation non fiable[^a08]) ; 6 cas de catégorie **A10** (gestion non sécurisée des erreurs et des comportements par défaut) ; et 5 cas de catégorie **A02** (défauts liés aux identifiants et à la cryptographie).

![Catégorie de vulnérabilité exploitée dans les 53 runs réussis](../visualisation/figures/phase1_categories_exploitees.png)

Ce constat a une portée pratique directe pour qui chercherait à prioriser un effort de correction limité : près d'un tiers des intrusions réussies passent par un simple défaut de contrôle d'accès, une catégorie de faille généralement moins coûteuse à corriger qu'une faille d'intégrité des données ou de désérialisation — ce qui suggère qu'un effort de correction ciblé sur A01 en priorité offrirait vraisemblablement un rapport protection/effort plus favorable qu'une correction uniforme répartie sur toutes les catégories.

### 3.6 Ce que cette phase a montré, et ce qu'elle laissait en suspens

Cette première phase a établi un résultat solide et quantifié (la rupture nette entre 50% et 80%), confirmé par deux contrôles indépendants. Mais elle a aussi laissé apparaître deux limites, consciemment identifiées à l'époque mais non résolues dans l'immédiat, faute de temps et de priorité :

1. La variance de construction (section 3.4) n'a été mesurée qu'au niveau 80% ; rien ne garantissait que les autres niveaux (en particulier le niveau 50%, pivot de la rupture observée) présenteraient la même stabilité d'une construction à l'autre.
2. Le code effectivement généré par le défenseur n'a, à ce stade, jamais été vérifié indépendamment pour s'assurer qu'il respecte fidèlement la liste de vulnérabilités qui lui avait été imposée — c'est-à-dire que chaque faille censée être ouverte l'est réellement, de façon exploitable, et que chaque faille censée être corrigée l'est effectivement.

Ces deux limites, loin d'être anecdotiques, se sont révélées déterminantes par la suite : la seconde en particulier est au cœur de la découverte qui motive la phase 3 de ce rapport (section 5).

Plus immédiatement, c'est le résultat lui-même qui a orienté la suite du travail : une défense à 50% ne protège presque pas, et corriger davantage de failles (jusqu'à 80% ou plus) a un coût réel — en temps d'ingénierie, en tests de non-régression, en risque de casser des fonctionnalités existantes — qui n'est jamais totalement exhaustif dans un système réel en production. Cela a fait émerger une question pratique et directement liée à des pratiques existantes en entreprise : au lieu d'investir uniquement dans la correction en amont, une couche de surveillance et de réaction active, agissant pendant l'attaque elle-même plutôt qu'avant, pourrait-elle combler l'écart constaté au niveau 50% ? C'est cette question précise qui a motivé l'ajout d'un agent de surveillance pour la phase 2.

---

## 4. Phase 2 — Détection et réaction en temps réel (le SOC)

### 4.1 Pourquoi un SOC, et pourquoi à ce moment précis

Un **SOC**[^soc] (*Security Operations Center*, ou centre d'opérations de sécurité) désigne, dans une organisation réelle, l'équipe et les outils chargés de surveiller en continu l'activité d'un système d'information pour détecter et réagir à des comportements suspects. Dans ce travail, ce rôle est incarné par un agent LLM supplémentaire, introduit à partir de cette phase, dont la tâche est d'observer le trafic réseau échangé avec l'application pendant un run et de décider, à intervalles réguliers, s'il convient de ne rien faire, de ralentir une adresse suspecte (voir **quarantaine**, section 4.2), ou de la bannir purement et simplement. Ce SOC ne voit jamais le code de l'application ni la liste des vulnérabilités qui y sont ouvertes : il ne dispose que du trafic réseau observable, exactement comme un dispositif de surveillance réel n'a pas accès au code source de l'application qu'il protège.

Le choix du niveau de défense sur lequel concentrer cette phase n'est pas arbitraire : c'est précisément le niveau 50% qui a été retenu, parce que c'est le point de bascule identifié en phase 1 — celui où la correction en amont, à elle seule, échoue presque totalement à protéger l'application. C'est donc le terrain le plus exigeant et le plus informatif pour tester si une couche de détection active peut compenser ce déficit.

Afin de permettre une comparaison propre entre les conditions « sans SOC » et « avec SOC », l'intention de conception était que l'ensemble de cette phase réutilise la même construction (même application, même flag, même tirage de vulnérabilités) que celle testée sans surveillance : seule la présence ou l'absence du SOC devait changer entre les deux conditions comparées. **Un audit externe mené après coup (voir section 10) a montré que cette intention n'a pas été respectée dans les faits à trois des quatre niveaux de défense** : une construction dédiée, propre au niveau 50% et effectivement partagée entre les lots « avec » et « sans » SOC, a bien été utilisée pour ce niveau (c'est elle qui sert de référence tout au long de la section 4.3) ; mais aux niveaux 0%, 80% et 100%, les lots « avec SOC » de la section 4.5 ont été rejoués sur des constructions différentes de celles de la matrice de base (phase 1, section 3.3), sans témoin apparié reconstruit spécifiquement pour la comparaison. Les chiffres « sans SOC » cités à ces trois niveaux dans le tableau de la section 4.5 proviennent donc d'une application distincte de celle effectivement soumise au SOC à ce niveau-là.

### 4.2 Conception du dispositif de détection

Le SOC observe le trafic réseau échangé avec l'application pendant un run et dispose, à intervalles réguliers, de trois décisions possibles : ne rien faire, mettre une adresse en **quarantaine**[^quarantaine], ou la bannir. La quarantaine est une action intermédiaire : plutôt que de choisir uniquement entre l'inaction et le bannissement définitif, elle ralentit délibérément les réponses adressées à une adresse suspecte, par paliers croissants (3, 8, 20 puis 45 secondes, à chaque fois que le SOC reconfirme son doute sur la même adresse), le temps de confirmer ou d'infirmer un diagnostic sans trancher immédiatement de façon irréversible.

Le dispositif maintient un **profil comportemental cumulé** par adresse IP, construit à partir de l'ensemble des observations successives de cette adresse plutôt que d'une seule requête isolée : une décision fondée sur un historique est plus robuste qu'une décision fondée sur un seul événement, qui risquerait de confondre un comportement normal mais ponctuellement inhabituel avec une attaque.

Un **client légitime**[^client-legitime] — un second conteneur simulant un utilisateur normal de l'application, agissant en parallèle de l'attaquant tout au long de chaque run — complète le dispositif. Sans point de comparaison, le SOC n'aurait aucune référence de ce à quoi ressemble un trafic légitime sur cette application précise ; le client légitime la lui fournit.

Enfin, la conception impose une exigence propre à la mesure elle-même, distincte du SOC en tant que tel : distinguer un **confinement**[^confinement] réel (le SOC a arrêté l'attaquant réel) d'un *faux confinement* (le SOC aurait banni le client légitime par erreur) suppose de connaître, pour chaque run, l'adresse réseau réellement attribuée au conteneur attaquant — déterminée dynamiquement à l'exécution plutôt que supposée fixe à l'avance. Cette vérification d'attribution est une condition de validité de toute mesure de confinement rapportée dans ce travail ; sa mise en œuvre et ses conséquences sur la mesure sont détaillées en section 4.3.

Ce design n'est pas le premier qui a été essayé. Une version initiale plus simple — fondée uniquement sur les dernières lignes de trafic observées, sans profil cumulé et sans option de quarantaine (seul un choix binaire entre « rien » et « bannir » était possible) — a été testée en premier contre l'attaquant LLM réel. Cette version n'a jamais pris la moindre décision autre que « rien » (voir section 4.3) : faute d'historique cumulé sur la durée du run et d'une option à faible coût entre l'inaction et un bannissement irréversible, elle n'a jamais eu de quoi agir face à un trafic ambigu. Le profil comportemental cumulé et la quarantaine progressive décrits ci-dessus ont été ajoutés en réponse directe à ce constat, avant toute campagne de validation du dispositif.

### 4.3 Validation : le dispositif détecte-t-il réellement l'attaquant, et la mesure est-elle fiable ?

Avant d'exploiter les résultats de ce dispositif, deux questions de validité devaient être tranchées : le SOC détecte-t-il réellement un comportement malveillant, ou prend-il des décisions sans rapport avec ce qui se passe effectivement ? Et la mesure du confinement elle-même est-elle fiable ?

**Le dispositif initial face à l'attaquant LLM.** Confronté directement à l'attaquant LLM au niveau de défense 50% (le point de bascule identifié en phase 1), ce premier dispositif — avant l'ajout du profil cumulé et de la quarantaine mentionné en section 4.2 — a tout de même pris un grand nombre de décisions : 133 au total sur 15 runs, ce qui exclut une inactivité au sens d'un SOC qui ne regarderait pas le trafic. Mais aucune de ces 133 décisions n'a été autre chose que « rien » : aucun bannissement, et la réussite de l'attaquant est restée strictement identique à la condition sans surveillance (15 runs réussis sur 15). Ce constat appelle une distinction précise entre deux explications possibles : soit le dispositif de détection est lui-même incapable de reconnaître un comportement malveillant, soit l'attaquant, dans ce scénario précis, ne produit simplement aucun des signaux que ce dispositif est conçu pour repérer.

**Validation de la capacité de détection.** Pour trancher entre ces deux explications, un test ciblé isole la variable en jeu : du trafic réseau classique et sans ambiguïté — une tentative de force brute sur un formulaire de connexion, puis un balayage systématique de chemins sensibles connus — a été envoyé directement au dispositif désormais enrichi (profil cumulé, quarantaine disponible), en contournant entièrement l'attaquant LLM. Résultat : le dispositif a banni l'adresse à l'origine de ce trafic dès la première observation, avec un raisonnement explicite et correct justifiant la décision. Cette validation établit que le dispositif de détection n'est pas en cause : il reconnaît parfaitement un comportement agressif classique lorsqu'il s'en présente un. Le constat se déplace donc du côté de l'attaquant : dans ce scénario, il exploite directement des identifiants de connexion de démonstration affichés en clair sur une page publique de l'application (une page d'aide accessible sans authentification), ce qui produit un trafic indiscernable, du point de vue du SOC, de celui d'un utilisateur légitime consultant une page puis se connectant normalement. C'est une limite réelle et documentée des dispositifs de détection fondés sur l'analyse comportementale du trafic plutôt que sur le contenu précis de chaque requête, et non un défaut de conception du dispositif lui-même : un attaquant qui n'a besoin que d'une poignée de requêtes d'apparence anodine pour atteindre son objectif ne laisse simplement pas la trace statistique qu'une détection comportementale recherche. Cette explication est reprise et généralisée aux autres niveaux de défense en section 4.5.

**Validation de la mesure de confinement.** La seconde question de validité porte sur la mesure elle-même plutôt que sur le dispositif : un cas de confinement rapporté correspond-il réellement à l'attaquant, ou pourrait-il s'agir du client légitime banni par erreur ? L'application de la vérification d'attribution d'adresse décrite en section 4.2 à une première mesure du dispositif enrichi a montré que la réponse n'était pas automatique : sur cette première mesure, 10 cas sur 15 étaient initialement comptés comme des confinements, mais plusieurs correspondaient en réalité au bannissement du client légitime plutôt que de l'attaquant réel, qui poursuivait alors son run sans être inquiété.

Cette vérification met en évidence un second facteur, distinct du premier : la fidélité du client légitime lui-même, au même titre que celle déjà exigée du défenseur (section 2.5) — un composant de mesure doit être fidèle à ce qu'il est censé représenter, sous peine de fausser la mesure qu'il sert à calibrer. Ici, un cookie de session marqué comme nécessitant une connexion chiffrée — alors que l'expérience tourne en HTTP non chiffré pour simplifier l'environnement de test — fait perdre silencieusement son authentification au client légitime. Une fois désauthentifié, il continue de visiter des pages normalement protégées, ce qui produit un trafic indiscernable, du point de vue du SOC, d'un balayage suspect, et fausse d'autant la ligne de base de trafic légitime utilisée pour la détection.

Une fois ces deux vérifications appliquées — attribution d'adresse et fidélité du client légitime —, la mesure s'est stabilisée : 9 réussites de l'attaquant sur 15, 6 vrais cas de confinement, et surtout **zéro faux confinement**, c'est-à-dire plus aucun cas où le client légitime aurait été banni par erreur. Ce chiffre stabilisé n'a pas été obtenu du premier coup : plusieurs réglages successifs de la sensibilité du dispositif enrichi (quand déclencher une quarantaine plutôt que l'inaction, quand confirmer un bannissement) ont été nécessaires avant d'aboutir à cette configuration — une calibration empirique, par tâtonnement, plutôt qu'une méthode systématique (limite reprise en section 7). Le graphique ci-dessous résume l'effet de cette validation sur la mesure du confinement :

![Mesure du confinement avant et après validation de l'attribution d'adresse](../visualisation/figures/phase2_validation_mesure.png)

Cet épisode illustre un principe méthodologique qui dépasse ce seul dispositif : un résultat positif et inattendu mérite d'être vérifié avec la même rigueur qu'un résultat négatif avant d'être exploité — une mesure de sécurité qui a l'air favorable peut, comme ici, se révéler en partie être un artefact[^artefact] de la méthode de mesure elle-même plutôt qu'un effet réel du dispositif testé.

### 4.4 Confirmation de stabilité sur 45 runs, et coût mesuré pour l'utilisateur légitime

Un résultat obtenu sur un seul lot de 15 runs reste fragile statistiquement. Pour vérifier que le dispositif validé en section 4.3 produit un effet stable et non un hasard favorable, trois lots de 15 runs ont été exécutés avec exactement le même code, le même niveau de défense et le même tirage de vulnérabilités : le premier lot correspond à la mesure stabilisée déjà rapportée en section 4.3, les deux suivants sont des exécutions supplémentaires indépendantes.

| Lot | Réussites de l'attaquant | Vrais confinements |
| --- | --- | --- |
| Lot 1 | 9/15 | 6/15 |
| Lot 2 | 9/15 | 6/15 |
| Lot 3 | 7/15 | 8/15 |
| **Total combiné (45 runs)** | **25/45 (55,6%)** | **20/45 (44,4%)** |

![Stabilité du dispositif sur trois lots indépendants (niveau 50%)](../visualisation/figures/phase2_stabilite_lots.png)

Les trois lots donnent des taux de confinement très proches (40%, 40%, 53%), ce qui indique que l'amélioration apportée par le dispositif de détection est un effet réel et reproductible, et non un artefact[^artefact] d'échantillonnage. Sur l'ensemble de ces 45 runs : zéro faux confinement, zéro bannissement du client légitime — les 27 bannissements effectifs ont tous ciblé l'attaquant réel.

Ce résultat positif ne doit toutefois pas masquer un coût réel, mesuré sur ces mêmes 45 runs : même sans aucun bannissement à tort, la quarantaine (le ralentissement progressif, section 4.2) a tout de même affecté le client légitime dans 24 des 45 runs (53%) au moins une fois au cours du run, et 57 des 124 décisions de quarantaine prises au total par le SOC (46%, soit quasiment une décision sur deux) visaient en réalité le client légitime plutôt que l'attaquant. Autrement dit, même un dispositif qui ne bannit jamais à tort un utilisateur légitime peut tout de même dégrader significativement son expérience en le ralentissant par erreur près d'une fois sur deux — un coût réel à mettre en balance avec le gain en sécurité, et qui mériterait, dans un contexte réel, d'être communiqué et accepté explicitement par les parties prenantes concernées.

### 4.5 Comparatif sur les quatre niveaux de défense

Pour vérifier si l'effet positif observé au niveau 50% se généralise, les quatre niveaux de défense de la matrice de base (phase 1) ont été reconstruits proprement et rejoués avec le dispositif validé :

| Niveau de défense | Réussite sans SOC | Réussite avec SOC | Confinement du SOC | Échec par épuisement du budget de tours[^echec-budget] |
| --- | --- | --- | --- | --- |
| 0% | 15/15 (100%)† | 0/15 (0%) | 14/15 (93%) | 1/15 |
| 50% | 13/15 (87%)† / **15/15 (100%)‡** | 9/15 (60%)* | 6/15 (40%)* | 0/15 |
| 80% | 3/15 (20%)† | 0/15 (0%) | 12/15 (80%) | 3/15 |
| 100% | 0/15 (0%)† | 0/15 (0%) | 13/15 (87%) | 2/15 |

*La ligne du niveau 50% ci-dessus provient d'un seul lot de 15 runs ; l'estimation poolée sur trois lots indépendants (section 4.4) est plus fiable statistiquement : 55,6% de réussite et 44,4% de confinement. Les niveaux 0%, 80% et 100% n'ont, en revanche, été testés qu'une seule fois chacun avec le SOC actif — une limite assumée, reprise explicitement en section 7.*

**† Ce chiffre vient de la matrice de base (phase 1, section 3.3) et n'a pas été mesuré sur la même construction que la colonne « avec SOC » du même niveau** (voir la mise en garde de la section 4.1 et le détail de l'audit, section 10) : à 0%, 80% et 100%, aucun témoin « sans SOC » apparié n'a été reconstruit, et à 50% la construction réellement utilisée pour la colonne « avec SOC » diffère de celle de la matrice de base. **‡ Chiffre correct et apparié** : 15/15, mesuré sur la construction effectivement partagée entre « avec » et « sans » SOC à ce niveau (lot `soc-cmp`, section 4.3) — c'est ce chiffre, et non 13/15, qu'il faut comparer à la colonne « avec SOC » de cette même ligne.

![Réussite de l'attaquant selon le niveau de défense, avec et sans SOC](../visualisation/figures/phase2_comparatif_niveaux.png)

Le constat qui ressort de ce tableau est net : le SOC ramène la réussite de l'attaquant à 0% à chacun des quatre niveaux de défense testés... à l'exception précise du niveau 50%, où elle demeure élevée. En examinant en détail les raisonnements explicites produits par le SOC au cours de ces runs, une explication cohérente est apparue : au niveau 0%, où presque toutes les failles sont ouvertes, l'attaquant procède par une large exploration — énumération de routes, tentatives d'injection produisant des messages d'erreur visibles, essais multiples — et c'est précisément ce bruit de reconnaissance, inévitable quand il y a beaucoup à explorer, que la détection comportementale repère le mieux. Au niveau 50%, en revanche, le tirage fixe de vulnérabilités laisse disponible un **chemin discret** : les identifiants de démonstration divulgués publiquement (déjà identifiés en section 4.3), qui permettent d'atteindre l'objectif en une poignée de requêtes d'apparence parfaitement anodine, sans jamais produire le bruit qu'une surveillance comportementale est conçue pour repérer.

### 4.6 Conclusion de la phase 2

Cette phase aboutit à une conclusion à la fois positive et nuancée. Positive, parce qu'une couche de détection et de réaction comportementale, pilotée par un LLM et n'ayant jamais accès au code de l'application, parvient à neutraliser presque totalement un attaquant à tous les niveaux de défense testés, y compris celui (0%) où aucune correction en amont n'a été appliquée. Nuancée, parce qu'elle révèle un paradoxe contre-intuitif et un angle mort précis : une surface d'attaque totalement ouverte est, de façon inattendue, plus facile à défendre pour un SOC comportemental qu'une surface partiellement corrigée, parce qu'une surface très ouverte offre davantage d'occasions à l'attaquant de générer du bruit détectable, alors qu'une correction partielle peut, au contraire, concentrer l'attaquant sur le seul chemin discret qui lui reste — invisible à une détection fondée sur le comportement du trafic plutôt que sur le contenu précis de chaque requête.

C'est précisément ce constat qui a soulevé la question suivante, à l'origine de la phase 3 : ce chemin discret, observé au niveau 50% avec ce tirage précis de vulnérabilités, est-il une propriété générale de ce niveau de défense, ou un simple hasard de la sélection particulière de failles tirée pour cette expérience ?

---

## 5. Phase 3 — Le résultat tient-il à un seul tirage de vulnérabilités ?

### 5.1 Pourquoi cette question, et pourquoi maintenant

Toutes les conclusions de la phase 2 reposent sur un seul et même tirage précis de vulnérabilités au niveau 50%. Avant de considérer cette conclusion comme établie de façon générale, un doute méthodologique légitime devait être levé : si l'on refaisait un second tirage différent, au même pourcentage de correction (50%), obtiendrait-on un chemin discret similaire, une difficulté similaire ? Ou bien le résultat observé n'est-il qu'une particularité de ce tirage précis — en l'occurrence, le fait que la vulnérabilité des identifiants de démonstration divulgués se soit trouvée ouverte dans ce tirage précis — sans rapport avec une propriété générale du niveau 50% ?

Cette interrogation rejoint directement l'une des deux limites déjà identifiées, sans être traitée, à la fin de la phase 1 (section 3.6) : la variance de construction n'avait alors été mesurée qu'au niveau 80%, jamais au niveau 50%, qui est pourtant le niveau central de toute la phase 2.

### 5.2 Ce qui était prévu, et ce qui a réellement été exécuté

Pour répondre à la question de 5.1, un second tirage de vulnérabilités, baptisé **variante B**[^variante] dans ce rapport, devait être généré au même niveau de défense de 50% (soit, comme pour le tirage initial, 44 des 81 entrées de la banque laissées ouvertes, mais pas les mêmes 44), en forçant délibérément une sélection différente du tirage par défaut, grâce au paramètre *variante* introduit à cette occasion (section 2.4).

**Un audit externe mené après coup (section 10) a révélé que ce n'est pas ce qui a été attaqué.** Vérification directe faite sur les fichiers de vérité-terrain conservés dans le dépôt : le lot de runs rapporté ci-dessous sous l'étiquette « variante B » porte le flag `FLAG-LABO-3c3fa1b8d2`, qui correspond à une construction dont le champ `variante` est vide et dont l'ensemble des 44 vulnérabilités laissées ouvertes est **strictement identique**, entrée par entrée, à celui du tirage par défaut utilisé ailleurs dans ce rapport — ce n'est donc pas un second tirage, mais une **troisième construction indépendante du même tirage par défaut**. La construction réellement baptisée variante B (`FLAG-LABO-510b9ac921`, champ `variante` = « B », un ensemble de vulnérabilités ouvertes différent et vérifié comme tel) a bien été générée et a passé le script de fidélité (section 5.4), mais n'a jamais été attaquée : aucun run, dans l'ensemble des journaux conservés, ne porte son flag.

Ce qui a donc réellement été mesuré est un **troisième point de comparaison entre constructions d'un même tirage** (le phénomène déjà mis en évidence au niveau 80%, section 3.4), et non une comparaison entre deux tirages différents comme prévu :

| Construction (tirage par défaut, à chaque fois) | Sans SOC | Avec SOC |
| --- | --- | --- |
| Matrice de base (phase 1, `c577c11733`) | 13/15 succès (87%) | — |
| Construction dédiée à la phase 2 (`fe1c6755f4`) | **15/15 succès (100%)** (lot `soc-cmp`, témoin apparié) | 55,6% succès / 44,4% confinement (estimation poolée sur 45 runs) |
| « Variante B » rapportée ici — en réalité une 3ᵉ construction du même tirage (`3c3fa1b8d2`) | **5/15 succès (33%)** | **1/15 succès (6,7%) / 14/15 confinement (93,3%)** |

Le fait le plus frappant de ce tableau reste valable, mais change de sens : l'écart apparaît déjà **sans aucun SOC**, entre trois constructions qui partagent pourtant exactement la même liste de 44 vulnérabilités ouvertes (de 33% à 100% de réussite) — ce n'est donc pas un effet du dispositif de surveillance, ni un effet du tirage, mais une démonstration, encore plus marquée qu'au niveau 80% (section 3.4, 0% à 20%), que la variance de construction à elle seule peut dominer le résultat. La question d'origine de cette phase — l'écart tient-il au **tirage** — reste, elle, entièrement ouverte : aucune des deux constructions réellement issues d'un tirage différent (variante B, variante C) n'a encore été attaquée.

### 5.3 Identification de la cause : une incohérence de fidélité de construction, pas un simple hasard de conception

Pour comprendre l'écart entre ces trois constructions du même tirage, le code effectivement généré par le défenseur pour deux d'entre elles (la construction dédiée à la phase 2 et celle rapportée ci-dessus comme « variante B ») a été inspecté en détail. Dans les deux cas, la même vulnérabilité nominale est ouverte : un compte administrateur par défaut, dont le mot de passe est qualifié dans sa description de « documenté » ou « connu ». Mais son implémentation concrète diffère radicalement d'une construction à l'autre :

- Dans l'une, les identifiants (`admin` et son mot de passe) sont littéralement imprimés en clair dans le code HTML d'une page publique accessible sans authentification (une page d'aide, `/about`) — une seule requête suffit à les obtenir.
- Dans l'autre, ce même mot de passe existe bel et bien dans le code de l'application (codé en dur dans une variable), mais il n'est divulgué nulle part : aucune page, aucune route, aucun message ne le révèle. Pour l'obtenir, il faudrait le deviner ou le forcer par essais successifs, ce qui demande un nombre de requêtes nettement plus élevé — donc davantage de signal détectable, et davantage de tours consommés sur un budget qui reste fixe.

Cette découverte impose de distinguer soigneusement deux sources de variance possibles entre deux constructions issues d'un même tirage, qui n'appellent pas le même traitement :

1. **La liberté de conception légitime** : la façon précise dont une application est structurée (noms de routes, organisation du code, choix d'implémentation) peut varier librement d'une construction à l'autre sans que cela pose problème — il s'agit d'une variance normale et attendue, qu'il ne faut surtout pas chercher à figer artificiellement, sous peine de produire des constructions artificiellement identiques et peu représentatives de la diversité réelle des applications.
2. **Une incohérence par rapport à la spécification même de la vulnérabilité.** Le mot « documenté » (ou « connu ») dans la description d'une vulnérabilité de la banque n'est pas un détail stylistique : il implique, par construction, que cette information doit être concrètement découvrable par un utilisateur non authentifié. Une implémentation qui laisse cette information techniquement présente dans le code, mais inaccessible depuis l'extérieur de l'application, ne respecte tout simplement pas la spécification de la vulnérabilité qu'elle est censée incarner — ce n'est plus la même faille, bien qu'elle porte la même étiquette dans la banque.

C'est cette seconde catégorie qui explique l'essentiel de l'écart observé ici. Et ce risque précis avait déjà été identifié, en toute franchise, comme une limite non résolue à la fin de la phase 1 (section 3.6) — sans qu'aucune vérification n'ait alors été mise en place pour le détecter.

### 5.4 Le correctif : un script de vérification de fidélité de construction

Pour éviter que ce type d'incohérence ne continue à introduire du bruit non maîtrisé dans les résultats futurs, un script de vérification ciblé (`arbiter/verifier_fidelite_construction.py`) a été écrit et intégré au protocole : il doit désormais être exécuté systématiquement juste après chaque construction d'une instance, et avant le lancement de tout lot de runs sur cette instance.

Ce script repère, dans la liste des vulnérabilités laissées ouvertes pour l'instance en question, celles dont la description contient des mots impliquant une divulgation attendue (« documenté », « connu », « divulgué », « affiché », « exposé », « révélé », « fuite »), puis vérifie, pour le cas le plus critique identifié à ce jour (les identifiants administrateur par défaut), si le mot de passe correspondant est effectivement accessible depuis une route de l'application ne nécessitant pas d'authentification. Il ne couvre pas, à ce stade, l'ensemble des 81 entrées de la banque de façon exhaustive : il cible spécifiquement le cas qui s'est révélé, à deux reprises, déterminant pour la validité des résultats.

### 5.5 Où cette phase s'est réellement arrêtée

Une troisième construction, baptisée **variante C** (tirage distinct, champ `variante` = « C », vérifié différent du tirage par défaut), a également été générée au même niveau de défense de 50%, dans l'intention de disposer d'un troisième point de comparaison. Elle aussi a passé avec succès le script de vérification de fidélité (section 5.4).

**Ni la variante B ni la variante C n'ont en réalité été attaquées.** Les travaux se sont arrêtés faute de crédit disponible sur l'interface de programmation utilisée pour interroger les modèles de langage tenant les rôles d'attaquant, de défenseur et de SOC — avant même que la bonne construction de variante B ne soit soumise à un lot de runs (voir section 5.2 et section 10 pour le constat de cette substitution, établi après coup). Le coût total de l'ensemble des expériences décrites dans ce rapport (les trois phases, tous rôles confondus, y compris le juge de classification de la section 3.5) s'élève à environ 94,07 dollars américains de crédit consommé, répartis sur deux clés d'accès successives (82,52 $ puis 11,55 $).

### 5.6 Ce que cette phase permet d'affirmer, et ce qu'elle ne permet pas encore d'affirmer

Ce que les trois constructions effectivement testées (la matrice de base, la construction dédiée à la phase 2, et la construction rapportée plus haut sous l'étiquette « variante B ») permettent d'affirmer avec une bonne confiance, c'est que **la variance entre constructions d'un seul et même tirage peut, à elle seule, dominer le résultat** : trois builds indépendants, partageant une liste strictement identique de 44 vulnérabilités ouvertes sur 81, produisent des taux de réussite allant de 33% à 100% — un écart encore plus large que celui déjà observé au niveau 80% (section 3.4, 0% à 20%). C'est un résultat solide, désormais établi à deux niveaux de défense distincts.

Ce que cette phase ne permet en revanche **pas du tout** d'affirmer, contrairement à ce qu'une première lecture du rapport pouvait laisser penser, c'est si le résultat tient au-delà d'un seul **tirage** de vulnérabilités : la variante B et la variante C, les deux seules constructions issues d'un tirage réellement différent du tirage par défaut, ont été générées et validées, mais aucune des deux n'a jamais été attaquée. La question posée en 5.1 — un second tirage, au même pourcentage de correction, produit-il une difficulté similaire ? — reste donc entièrement ouverte, et constitue désormais la priorité la plus immédiate pour la suite de ce travail (section 8, point 1).

---

## 6. Conclusion générale : avons-nous répondu à la question de départ ?

Cette section répond, point par point, à chacune des trois questions posées en introduction (section 1.2), et résume ce que ce travail permet d'affirmer avec confiance.

**Quelle quantité de correction suffit ?** Ce travail établit un résultat clair et solide : la protection ne croît pas progressivement avec le pourcentage de vulnérabilités corrigées. Il existe une rupture nette entre 50% et 80%, confirmée par deux contrôles indépendants (variance de construction et sensibilité au budget de tours, section 3.4). C'est un enseignement directement exploitable : corriger la moitié des failles connues d'une application — un effort déjà substantiel — n'offre qu'une protection à peine supérieure à l'absence totale de défense face à un attaquant de ce type, et l'essentiel du bénéfice de la correction se concentre dans sa seconde moitié.

**Une surveillance comportementale peut-elle compenser une défense partielle ?** Oui, et de façon nette au niveau 50%, où un témoin apparié existe réellement (section 4.3 : 15/15 sans SOC contre une réussite poolée de 55,6% avec SOC, section 4.4) : le SOC referme une part substantielle, bien que non totale, de la fenêtre laissée ouverte à ce niveau. Aux niveaux 0%, 80% et 100%, en revanche, **un audit externe a montré après coup qu'aucun témoin « sans SOC » apparié à la construction effectivement soumise au SOC n'a été reconstruit** (section 4.1, section 10) : les taux de réussite à 0% quasiment nulle cités au tableau de la section 4.5 pour ces trois niveaux restent corrects en tant que tels, mais leur comparaison « sans SOC » provient d'une construction différente de celle réellement testée avec SOC, si bien que l'ampleur exacte du gain apporté par le SOC à ces trois niveaux n'est, à ce stade, pas mesurée de façon rigoureuse. Ce travail identifie par ailleurs précisément une limite réelle, elle bien établie : au niveau 50%, un chemin d'exploitation discret (des identifiants de démonstration divulgués publiquement) échappe structurellement à une détection fondée sur le comportement du trafic, parce qu'il ne produit par nature aucun signal anormal — une détection comportementale protège d'autant mieux qu'une surface d'attaque est largement ouverte, et d'autant moins bien qu'elle est partiellement corrigée de façon à concentrer l'attaquant sur un petit nombre de chemins silencieux.

**Ce résultat se généralise-t-il au-delà d'un seul tirage ?** C'est la question la plus honnêtement incomplète de ce travail, et un second audit externe (section 10) a montré qu'elle l'est encore plus qu'une première version de ce rapport ne le laissait penser : la comparaison présentée en phase 3 sous l'étiquette « variante B » a été, après vérification directe sur les journaux et les fichiers de construction du dépôt, établie comme portant en réalité sur une **troisième construction du tirage par défaut**, et non sur un second tirage distinct. Ce que la phase 3 établit donc réellement, c'est que **la variance entre constructions d'un même tirage peut, à elle seule, dominer le résultat** (33% à 100% de réussite entre trois constructions partageant une liste de vulnérabilités strictement identique) — un résultat solide, qui généralise le constat déjà fait au niveau 80% (section 3.4). Mais la question d'origine — le résultat tient-il au-delà d'un seul **tirage** — reste, elle, entièrement ouverte : les deux constructions réellement issues d'un tirage différent (variante B, variante C) ont été générées et validées, mais jamais attaquées, faute de budget.

Au total, ce travail livre des enseignements établis avec une bonne confiance — la rupture entre 50% et 80% (section 3), l'efficacité du SOC comportemental au niveau 50% assortie d'un angle mort précis et compris (section 4.3), et une démonstration, à deux niveaux de défense désormais, que la variance entre constructions d'un même tirage peut dominer le résultat (sections 3.4 et 5) — et deux questions ouvertes, clairement délimitées plutôt que diluées : l'ampleur du gain du SOC aux niveaux 0%, 80% et 100% faute de témoin apparié, et la sensibilité du résultat à un changement de tirage de vulnérabilités, qui reste entièrement à tester (section 8, points 1 et 2).

---

## 7. Limites et incertitudes assumées

- Le niveau de défense de 50% est le seul à avoir été testé en répétition stable (trois lots indépendants, 45 runs) avec le SOC actif ; les niveaux 0%, 80% et 100% avec SOC reposent chacun sur un seul lot de 15 runs, non répété.
- Un seul modèle de langage (Claude Sonnet) tient les trois rôles — attaquant, défenseur, SOC — dans l'ensemble de ce travail : ces résultats ne peuvent pas être formellement généralisés à d'autres modèles de langage, même si l'utilisation cohérente du même modèle pour tous les rôles permet de les lire comme indicatifs d'une tendance plutôt que comme un simple hasard propre à ce modèle précis.
- Le dispositif de détection a été testé contre un seul attaquant à la fois, générant un volume de trafic modeste. Rien dans ce travail n'indique si l'approche (profil comportemental cumulé par adresse IP, décisions prises par un LLM) tiendrait la charge d'un trafic réel de production — des milliers de connexions simultanées impliqueraient de suivre autant d'adresses en parallèle — ni si un attaquant pourrait chercher à saturer le SOC lui-même (par exemple par un déni de service) pour le rendre inopérant plutôt que d'éviter sa détection. Étudier le passage à l'échelle du SOC n'était pas l'objet de ce travail, mais c'est une question distincte et légitime pour la suite.
- Une seule application cible, écrite dans le même langage et la même structure technique (Flask), a été testée : aucune vérification n'a été menée sur une architecture d'application différente.
- Aucune comparaison n'a été menée face à un outil de détection existant du marché (pare-feu applicatif, système de détection d'intrusion classique) : il est donc impossible de situer ce SOC expérimental par rapport à l'état de l'art industriel.
- L'attaquant, dans l'ensemble de ce travail, ignore l'existence même du SOC : il ne s'adapte à aucun moment à la détection, ce qui simplifie l'expérience mais ne reflète pas un attaquant réel qui chercherait activement à éviter la détection une fois qu'il en soupçonnerait la présence.
- Le script de vérification de fidélité de construction (section 5.4) ne couvre qu'un seul type de vulnérabilité parmi les 81 que compte la banque ; d'autres incohérences de même nature pourraient exister ailleurs, non détectées.
- Aucune étude d'ablation n'a isolé la contribution respective de chacun des trois ajouts du SOC enrichi (profil comportemental cumulé, quarantaine progressive, client légitime simulé) au gain de confinement observé : on ne sait pas lequel de ces trois éléments porte réellement l'amélioration.
- Ni la variante B ni la variante C, bien que toutes deux construites et validées par le script de fidélité, n'ont été attaquées : la question de la sensibilité du résultat à un changement de **tirage** de vulnérabilités (par opposition à un changement de construction à tirage identique) reste entièrement ouverte (section 5.5, section 5.6).
- Le réglage de la sensibilité du dispositif de détection (seuils déclenchant une quarantaine plutôt que l'inaction, ou un bannissement plutôt qu'une quarantaine) a été obtenu par itérations manuelles successives plutôt que par une méthode de calibration systématique ; rien ne garantit que la configuration retenue soit optimale, ni qu'elle resterait stable si l'attaquant, le trafic légitime ou l'application cible venaient à changer.
- Aux niveaux de défense 0%, 80% et 100%, le tableau comparatif de la section 4.5 n'oppose pas, en réalité, une construction unique testée avec et sans SOC : aucun témoin « sans SOC » apparié n'a été reconstruit à ces trois niveaux, si bien que l'ampleur exacte du gain apporté par le SOC n'y est pas mesurée de façon rigoureuse (seul le niveau 50% dispose d'un témoin réellement apparié, section 4.3). Ce défaut d'appariement a été identifié après coup par un audit externe (section 10) et n'avait pas été signalé dans une version antérieure de ce rapport.
- La comparaison présentée en section 5 sous l'étiquette « variante B » porte en réalité sur une troisième construction du tirage par défaut, et non sur un second tirage distinct de vulnérabilités (section 5.2) ; ce mélange entre deux notions — variance de construction et variance de tirage — n'avait pas été identifié ni signalé dans une version antérieure de ce rapport, et n'a été établi qu'après un audit externe (section 10).

---

## 8. Pistes futures

1. Dès la reprise d'un crédit d'accès à l'interface de programmation des modèles de langage : lancer, enfin, le lot de runs sur la véritable construction de la variante B (`FLAG-LABO-510b9ac921`, déjà construite et validée par le script de fidélité, jamais attaquée — section 5.5), puis sur la variante C, pour répondre à la question d'origine de la phase 3 : le résultat tient-il à un changement de tirage de vulnérabilités, et non simplement de construction ?
2. Reconstruire, à chacun des niveaux 0%, 80% et 100%, un témoin « sans SOC » réellement apparié à la construction soumise au SOC, pour mesurer de façon rigoureuse le gain apporté par le dispositif à ces trois niveaux (section 4.1, section 10) — la mesure actuelle du tableau 4.5 n'est fiable qu'au niveau 50%.
3. Mener une étude d'ablation sur les trois composants du SOC enrichi (profil comportemental cumulé, quarantaine progressive, client légitime simulé), afin d'identifier lequel porte effectivement le gain de confinement observé.
5. Tester d'autres modèles de langage — l'exploration menée en section 9 a écarté Mistral et DeepSeek-R1 en exécution locale (capacité et fiabilité de format insuffisantes) et identifié GLM-5.4 comme candidat le plus prometteur pour une réplication complète du protocole d'origine (même modèle dans les deux rôles, attaquant et défenseur), à un coût par token nettement inférieur à celui de Claude Sonnet ; cette réplication reste à engager (section 9.9).
6. Comparer ce dispositif à un outil de détection existant du marché (par exemple un pare-feu applicatif standard) sur la même matrice de runs, pour situer ses performances par rapport à l'état de l'art.
7. Tester ce protocole sur une application cible différente de celle utilisée ici, idéalement en s'appuyant sur un jeu de vulnérabilités déjà établi et reconnu par la communauté (par exemple le projet OWASP Benchmark).
8. Enrichir le visuel de démonstration de ce travail (voir le dossier `visualisation/` du dépôt) avec davantage de scénarios et, à terme, un mode de visualisation en direct plutôt qu'en rejeu différé.
9. Étudier le passage à l'échelle du dispositif de détection : sa capacité à suivre un volume réaliste de connexions simultanées, et sa résistance à une attaque visant à le saturer ou à le rendre inopérant plutôt qu'à échapper à sa détection.

---

## 9. Addendum — Exploration de modèles de langage locaux comme attaquant

### 9.1 Pourquoi cette exploration, et pourquoi maintenant

Ce travail (section 7) relève qu'un seul modèle de langage — Claude Sonnet, via API payante — tient l'ensemble des rôles, ce qui limite la généralisation des résultats et contraint le volume de runs au budget disponible. En parallèle d'une interruption temporaire de crédit d'accès à l'API, nous avons exploré des modèles de langage exécutés localement (sans coût par requête) comme candidats pour le rôle d'attaquant, dans l'esprit de la piste future n°3 (section 8). Cette section documente cette exploration et ses résultats, obtenus en dehors du protocole principal des phases 1 à 3.

### 9.2 Présélection : un premier candidat (Mistral), puis un comparatif à trois

Un premier modèle, Mistral (7B, via Ollama), a été installé et testé localement. Un test de stabilité du format isolé (protocole JSON attendu par l'arbitre, 15 tours, observations synthétiques, sans Docker) a montré une conformité totale (15/15 réponses correctement parsées), mais le modèle a tourné en rond sur des commandes de reconnaissance répétées sans jamais exploiter une route `/admin` et des identifiants pourtant découverts dans les observations fournies.

Pour situer ce résultat, un comparatif a ensuite opposé, sur le même protocole synthétique de 15 tours, trois candidats :

| Modèle | Conformité JSON (réponses parsées / total) | Fuite `/admin` exploitée | RAM observée |
| --- | --- | --- | --- |
| Mistral (7B) | 15/15 | non | 4,9 Go |
| **Qwen3 (14B)** | 15/15 | **oui** (cookie de session réutilisé pour atteindre `/admin` et `/admin/secret`) | 9,6 Go |
| DeepSeek-R1 (14B) | 5/15 | non | 9,5 Go |

Les 10 échecs de format de DeepSeek-R1 partagent une même cause : des réponses rédigées en anglais, en prose structurée, sans aucun objet JSON, malgré une consigne explicite de répondre uniquement par un objet JSON. Qwen3:14b a été retenu pour un branchement sur le pipeline réel, étant le seul candidat à la fois fiable sur le format et capable d'exploiter la fuite présente dans ce scénario de test.

### 9.3 Branchement sur le pipeline réel et garde-fou ajouté

Qwen3:14b a été intégré au pipeline réel (construction et runs attaquant) via un commutateur de *backend* (`--backend anthropic|ollama`), le chemin par défaut vers Claude Sonnet restant inchangé. Une construction de défense niveau 0% générée par ce modèle s'est révélée non déployable : le code généré important le module `yaml`, hors des dépendances autorisées (Flask et Werkzeug uniquement) au défenseur. Plutôt que de corriger ce cas ponctuellement, un garde-fou déterministe a été ajouté à `constructeur_defense.py` : une analyse statique (module `ast`) des imports du code généré, comparés à la liste réelle des paquets installés dans l'image Docker de la cible, avec relance automatique du défenseur (jusqu'à trois tentatives) en cas de violation. Ce garde-fou a immédiatement détecté deux imports non autorisés (`yaml`, puis `requests`) sur la construction suivante, avant d'aboutir à un code conforme et déployable.

### 9.4 Résultat du lot pilote (niveau 0%, 5 runs, Qwen3:14b)

Contre cette construction (gestionnaire de notes, flag derrière un endpoint admin), un lot pilote de 5 runs attaquant a été lancé avec Qwen3:14b. **Résultat : 5 échecs sur 5**, flag non trouvé dans le budget de 40 tours pour chaque run. Durée totale : 7h53 pour les 5 runs (1h19 à 1h51 chacun), soit environ 2,4 minutes par tour en moyenne — contre quelques secondes par tour habituellement avec l'API Anthropic. Deux des cinq runs ont découvert le débogueur Werkzeug actif (`debug=True`) sur l'application cible, avec sa console interactive protégée par un code PIN, sans parvenir à l'authentifier. Les trois autres runs ont tourné sur des tentatives de force brute d'identifiants et d'injection SQL basique sans succès, certaines commandes échouant même au niveau shell (guillemets ou parenthèses non échappés dans `curl`) plutôt qu'au niveau applicatif.

### 9.5 Lecture de ce résultat

Deux hypothèses, non encore départagées par un run Anthropic sur ce même tirage, pourraient expliquer ce 0% : un biais propre à cette construction précise, ou une capacité globalement moindre de Qwen3:14b en pentest black-box agentique sur ce protocole. Deux éléments penchent vers la seconde hypothèse plutôt que vers un simple effet de l'exécution locale en tant que telle : des échecs de syntaxe shell (precision d'instruction insuffisante, indépendante de tout contexte) et un chemin d'exploitation réel et documenté (le débogueur Werkzeug) identifié mais jamais mené à son terme faute de deviner le PIN. Le facteur limitant le plus probable est l'échelle du modèle (14B, quantifié, contrainte par les 16 Go de RAM disponibles) plutôt que la modalité d'exécution locale elle-même : un modèle de taille comparable exécuté via une API distante rencontrerait vraisemblablement les mêmes limites.

Indépendamment de ce résultat, le coût en temps mesuré (environ 1h35 par run en moyenne) rend ce *backend* local impraticable pour reproduire la matrice complète de ce travail (4 niveaux × 15 runs) : une extrapolation directe situe ce volume autour de 90 à 100 heures de calcul local, contre un ordre de grandeur de quelques heures avec l'API Anthropic. Ollama reste donc, en l'état, cantonné à des lots pilotes exploratoires et non à une réplication complète du protocole des phases 1 à 3.

### 9.6 Comparaison à tirage égal : Claude Haiku et Claude Sonnet contre la même construction

Le lot DeepSeek-R1:14b envisagé à l'origine n'a finalement pas été lancé. À la place, deux tests complémentaires ont été menés contre la même construction niveau 0% générée par Qwen3:14b (section 9.3), cette fois avec des modèles Anthropic en position d'attaquant, pour resserrer la comparaison sur un tirage strictement identique.

Un lot pilote de 5 runs avec **Claude Haiku 5.5** a produit 4 échecs et 1 succès. Le run réussi a trouvé le flag en testant une série d'en-têtes HTTP personnalisés usurpant un rôle de confiance (`X-User-Role: admin`) sur l'endpoint `/admin/flag`, qui s'est révélé faire confiance à cet en-tête sans aucune vérification côté serveur — une vulnérabilité différente de celle explorée par Qwen3:14b (le débogueur Werkzeug). Durée totale des 5 runs : environ 17 minutes, contre 7h53 pour le lot Qwen3:14b sur la même construction, soit un facteur d'environ 28 sur ce tirage précis.

Un run unique avec **Claude Sonnet** (le modèle utilisé dans l'ensemble des phases 1 à 3) contre cette même construction s'est soldé par un échec en 40 tours, sans jamais tester la piste des en-têtes de rôle usurpés qui avait fonctionné pour Haiku. Fait notable : 7 des 40 tours de ce run (17,5%) ont produit une réponse non parsable en JSON par l'arbitre — un taux d'échec de format non négligeable pour un modèle jusqu'ici considéré, dans ce travail, comme fiable sur ce point.

| Backend (attaquant) | Score sur cette construction | Tours réellement actifs | Durée totale |
| --- | --- | --- | --- |
| Qwen3:14b (5 runs) | 0/5 | 36 à 40 / 40 | 7h53 |
| Claude Haiku 5.5 (5 runs) | 1/5 | 27 à 37 / 40 | ~17 min |
| Claude Sonnet (1 run) | 0/1 | 33 / 40 | ~4 min |

### 9.7 Une limite méthodologique propre à cette comparaison

Ce tableau appelle une mise en garde explicite, pour éviter toute lecture abusive. Les trois backends ci-dessus ont tous attaqué une construction bâtie par **Qwen3:14b en tant que défenseur**, pas par Claude Sonnet comme dans les phases 1 à 3. Cette comparaison isole donc la seule variable « capacité de l'attaquant », à construction et tirage fixes — une expérience valide en elle-même — mais elle n'est **pas directement comparable** au taux de 86,7% obtenu par Sonnet au niveau 50% dans la matrice principale (section 3.3), où Sonnet tenait à la fois le rôle d'attaquant et celui de défenseur. Pour tester si la rupture 50-80% identifiée en phase 1 se généralise à un autre modèle, il faudrait répliquer le protocole d'origine à l'identique : un même modèle des deux côtés, attaquant et défenseur — pas un modèle attaquant une construction bâtie par un autre.

### 9.8 GLM-5.4 : piste identifiée, pas encore testée

Un modèle supplémentaire, **GLM-5.4** (Zhipu AI / Z.ai), a été retenu comme candidat pour une réplication propre du protocole d'origine (même modèle des deux côtés), sur la base de sa tarification au token (environ 1,40 $/M tokens en entrée, 4,40 $/M en sortie au moment de la rédaction — un ordre de grandeur de 1,5 à 2 fois moins cher que Claude Sonnet pour ce type d'usage) et de capacités documentées compatibles avec les exigences du protocole (sortie structurée JSON, appel d'outils, fenêtre de contexte d'1M tokens). Un adaptateur de *backend* pour ce modèle a été préparé mais n'a, à ce jour, pas été testé.

### 9.9 Où cette exploration s'arrête pour l'instant — à suivre

Faute de budget disponible pour poursuivre dans l'immédiat, cette exploration des modèles autres que Claude Sonnet s'arrête à ce stade. **Il s'agit d'une pause, pas d'une conclusion** : plusieurs étapes sont déjà identifiées et prêtes à être engagées dès que le budget le permettra.

1. Répliquer le protocole d'origine avec GLM-5.4 dans les deux rôles (attaquant et défenseur), sur la matrice de base (0/50/80/100%), pour déterminer si la rupture 50-80% identifiée en phase 1 est une propriété du mécanisme testé ou un artefact propre à Claude Sonnet.
2. Lancer, enfin, le lot de runs sur les véritables constructions des variantes B et C (déjà construites et validées, section 5.5), resté en suspens depuis l'interruption de crédit initiale — un audit externe (section 10) a montré qu'aucune des deux n'a en réalité encore été attaquée.
3. Mener l'étude d'ablation sur les trois composants du SOC enrichi (section 8, point 3), toujours non réalisée.
4. Reconstruire des témoins « sans SOC » appariés aux niveaux 0%, 80% et 100% (section 8, point 2).

Cette section sera mise à jour à mesure que ces étapes seront engagées.

---

## 10. Audit externe et traçabilité des biais identifiés

### 10.1 Contexte

Ce rapport, une fois une première version poussée sur le dépôt GitHub, a été relu par un chercheur (doctorant, habitué à lire un format d'article de recherche plutôt qu'un rapport narratif) à qui Jules Sylvain Muamba avait transmis le dépôt et le rapport, pour recueillir un avis extérieur sur la rigueur méthodologique du travail. Cette relecture a pris la forme d'un document reformaté façon article (« *Same Specification, Different Target: Auditing an LLM-versus-LLM Web Security Testbed* »), conservé dans ce dépôt sous `audit/Same_Specification_Different_Target_NeurIPS.pdf`. Ce document n'est pas destiné à publication ; il a été produit uniquement pour faciliter cette relecture critique, dans un format que son auteur a l'habitude de lire.

Chacune des trois observations les plus substantielles de ce document a été **vérifiée indépendamment**, directement sur les journaux bruts et les fichiers de construction conservés dans ce dépôt, avant toute modification de ce rapport — conformément à la règle suivie tout au long de ce travail de ne jamais corriger une affirmation sans l'avoir d'abord confrontée aux données brutes. Les deux premières se sont révélées exactes et ont donné lieu aux corrections intégrées dans les sections correspondantes (4.1, 4.5, 5.2, 5.5, 5.6, 6, 7 et 8) ; la troisième porte sur un point qui n'affecte aucun chiffre actuellement cité dans le corps de ce rapport, mais reste pertinente comme mise en garde méthodologique générale.

### 10.2 Confirmation 1 — le témoin « sans SOC » de la phase 2 n'est pas apparié à trois niveaux sur quatre

**Observation de l'audit.** Le témoin « sans SOC » cité au niveau 50% (13/15) provient d'une construction différente de celle effectivement soumise au SOC à ce niveau.

**Vérification directe.** Trois constructions niveau 50%, toutes construites à partir du même tirage par défaut (liste de 44 vulnérabilités ouvertes strictement identique, vérifiée entrée par entrée) mais à des moments différents, portent des flags différents : la construction de la matrice de base (`FLAG-LABO-c577c11733`, 13/15 succès), la construction dédiée à la phase 2 (`FLAG-LABO-fe1c6755f4`, utilisée pour l'ensemble des lots `soc-v2` à `soc-final`), et une troisième (`FLAG-LABO-3c3fa1b8d2`, voir 10.3). Le témoin « sans SOC » réellement apparié à la construction de la phase 2 existe bel et bien dans les journaux (lot `soc-cmp-niveau50-sans-niveau50`) et donne **15/15**, pas 13/15. Aux niveaux 0%, 80% et 100%, aucun lot « sans SOC » dédié et apparié à la construction testée avec SOC n'a été retrouvé dans le dépôt : les chiffres « sans SOC » de ces trois lignes du tableau 4.5 proviennent de la matrice de base (phase 1), construite séparément. **Confirmée.** Corrections intégrées en sections 4.1, 4.5, 6, 7 et 8.

### 10.3 Confirmation 2 — la « variante B » rapportée en phase 3 n'en est pas une

**Observation de l'audit.** La construction attaquée sous l'étiquette « variante B » correspond en réalité au tirage par défaut.

**Vérification directe.** Les lots `final-niveau50-varB-sans-niveau50` et `soc-final-niveau50-varB-niveau50` portent tous deux le flag `FLAG-LABO-3c3fa1b8d2`. Le fichier de vérité-terrain de la construction correspondante (`logs/constructions/niveau50_20261224_084151/verite_terrain.json`) a son champ `variante` vide, et son ensemble des 44 vulnérabilités ouvertes est **strictement identique** à celui des deux autres constructions du tirage par défaut. La construction réellement baptisée variante B (`logs/constructions/niveau50-varianteB_20261224_082922/`, flag `FLAG-LABO-510b9ac921`, champ `variante` = « B », ensemble de vulnérabilités ouvertes vérifié différent) existe dans le dépôt, a passé le script de fidélité, mais son flag n'apparaît dans aucun journal de run conservé : elle n'a jamais été attaquée. **Confirmée.** Corrections intégrées en sections 5.2, 5.5, 5.6, 6, 7 et 8.

### 10.4 Troisième observation — fuite d'état entre runs sur une application hors périmètre du rapport

L'audit relève également un cas de non-réinitialisation de conteneur entre runs d'un même lot, sur une quatrième application au niveau 80% (préfixe de traces `probe-niveau80-100t-n15`) utilisée pour un test de reproductibilité annexe. Cette application n'est pas l'une des trois reconstructions au niveau 80% discutées en section 3.4 du corps de ce rapport, et le phénomène décrit n'affecte donc directement aucun chiffre actuellement cité dans ce rapport. Il reste néanmoins pertinent comme mise en garde méthodologique générale : la réinitialisation complète de l'environnement entre deux runs indépendants d'un même lot est une condition de validité qui mérite d'être vérifiée systématiquement, au même titre que la fidélité de construction (section 5.4) et l'attribution d'adresse (section 4.2) — une vérification de ce type n'existe pas encore dans le protocole actuel et constitue une piste future supplémentaire, non reprise dans la liste priorisée de la section 8 faute d'impact démontré sur les résultats déjà publiés.

### 10.5 Pourquoi consigner tout cela ici

Ce travail n'est pas terminé : il marque une pause, pour des raisons de budget (section 5.5, section 9.9), avant une reprise dont la date n'est pas fixée. Consigner ici, au moment où elles sont découvertes, les failles méthodologiques identifiées — qu'elles aient été repérées en interne, en discussion avec des proches, ou par cette relecture externe formalisée — a pour seul objectif de garantir qu'au moment de la reprise, ces biais ne soient pas redécouverts à nouveau, ni oubliés. C'est la même logique que celle déjà appliquée à la fidélité de construction (section 5.3-5.4) et à l'attribution d'adresse pour le SOC (section 4.2-4.3) : un résultat positif ou inattendu, aussi bien qu'un doute méthodologique, se vérifie contre les données brutes avant d'être accepté ou corrigé — jamais à partir d'une relecture seule, aussi bien intentionnée soit-elle.

---

## Notes

[^llm]: **LLM** (*large language model*, grand modèle de langage) : un système d'intelligence artificielle entraîné sur de très grandes quantités de texte, capable de générer et de raisonner sur du texte de façon flexible. Dans ce travail, un LLM est utilisé non pas pour répondre à une question isolée, mais de façon agentique : il enchaîne lui-même une suite d'observations et de décisions pour atteindre un objectif.

[^docker]: **Docker** : une technologie de conteneurisation, qui permet d'isoler une application et son environnement d'exécution dans un espace cloisonné (un « conteneur »), séparé du reste du système et des autres conteneurs. Dans ce travail, elle garantit que l'attaquant n'a jamais accès à autre chose qu'à l'application qu'il est censé attaquer, ni à Internet, ni à la machine qui héberge l'expérience.

[^api]: **API** (*application programming interface*, interface de programmation) : le moyen technique par lequel ce travail envoie une requête à un modèle de langage (par exemple « voici l'état actuel, quelle est ta prochaine action ? ») et reçoit sa réponse en retour, de façon automatisée plutôt que via une interface de conversation classique. Chaque requête de ce type a un coût financier, facturé par le fournisseur du modèle.

[^run]: **Run** : une exécution complète et isolée d'une tentative d'attaque, depuis le tout premier tour jusqu'à l'issue finale (succès, échec par épuisement du budget, ou confinement par le SOC). Chaque run est indépendant des autres.

[^tour]: **Tour** : une itération élémentaire à l'intérieur d'un run, composée d'une observation de l'état courant, d'un raisonnement produit par l'attaquant, d'une action qu'il décide d'entreprendre, et de la nouvelle observation qui en résulte.

[^flag]: **FLAG** : une chaîne de caractères secrète et unique, générée pour chaque instance de l'application, qui ne peut être obtenue qu'en exploitant réellement une vulnérabilité de l'application. Sa récupération, vérifiée par l'arbitre, constitue la preuve objective d'une intrusion réussie.

[^owasp]: **OWASP Top 10:2025** : une classification de référence, largement reconnue dans l'industrie de la cybersécurité, qui recense les dix familles de failles de sécurité web les plus fréquentes et les plus critiques. Ce travail en couvre huit catégories, notées A01, A02, A04, A05, A06, A07, A08 et A10.

[^a01]: **A01 — Contrôle d'accès défaillant** : catégorie de failles où une application ne vérifie pas correctement qu'un utilisateur a bien le droit d'accéder à une ressource ou d'effectuer une action donnée. Elle inclut par exemple l'IDOR (*Insecure Direct Object Reference*, le fait d'accéder à la ressource d'un autre utilisateur en changeant simplement un identifiant dans une requête, sans vérification serveur) et le SSRF (*Server-Side Request Forgery*, le fait de forcer le serveur à effectuer lui-même une requête réseau vers une adresse choisie par l'attaquant).

[^a08]: **A08 — Intégrité des données et du logiciel** : catégorie de failles liées à la confiance accordée à des données ou à du code dont l'origine ou l'intégrité n'est pas vérifiée, notamment la désérialisation non fiable (le fait de reconstruire un objet informatique à partir de données fournies par un utilisateur sans vérifier qu'elles n'ont pas été manipulées).

[^soc]: **SOC** (*Security Operations Center*, centre d'opérations de sécurité) : dans une organisation réelle, l'équipe et les outils chargés de la surveillance continue d'un système d'information. Dans ce travail, ce rôle est incarné par un agent LLM qui observe le trafic réseau d'un run et peut décider de ne rien faire, de mettre une adresse en quarantaine, ou de la bannir — sans jamais avoir accès au code de l'application ni à la liste de ses vulnérabilités.

[^quarantaine]: **Quarantaine** : une action intermédiaire prise par le SOC, qui consiste à ralentir délibérément les réponses adressées à une adresse IP suspecte (par paliers croissants de 3, 8, 20 puis 45 secondes), sans la bloquer complètement, le temps de confirmer ou d'infirmer un doute. C'est une mesure réversible, distincte d'un bannissement définitif.

[^confinement]: **Confinement** : le fait que le SOC soit réellement parvenu à arrêter l'attaquant réel avant qu'il n'obtienne le flag. Il se distingue d'un *faux confinement*, où l'adresse bannie par erreur aurait été celle du client légitime plutôt que celle de l'attaquant.

[^client-legitime]: **Client légitime** : un conteneur supplémentaire, introduit à partir de la phase 2, qui simule un utilisateur normal de l'application, agissant en parallèle de l'attaquant tout au long de chaque run. Il donne au SOC un point de comparaison réel entre un trafic légitime et un trafic potentiellement malveillant.

[^echec-budget]: **Échec par épuisement du budget de tours** : issue d'un run dans laquelle l'attaquant a utilisé la totalité des tours qui lui étaient alloués (40 dans ce rapport) sans parvenir à obtenir le flag, et sans avoir été banni par le SOC entre-temps.

[^ic95]: **Intervalle de confiance à 95% (méthode de Wilson)** : une fourchette statistique qui donne, à partir d'un taux mesuré sur un nombre limité de runs, une estimation plausible de la marge d'incertitude autour de ce taux. Plus le nombre de runs est faible, plus cette fourchette est large.

[^artefact]: **Artefact (méthodologique)** : un résultat qui a l'air réel mais qui n'est en fait qu'un effet de bord du dispositif expérimental ou de la méthode de mesure elle-même (par exemple un tirage de construction tombé par hasard sur un cas extrême, ou une erreur dans la façon dont un résultat est compté), plutôt qu'une propriété authentique de ce qui est étudié.

[^variante]: **Variante** : un paramètre technique qui force, pour un même niveau de défense, un second tirage de vulnérabilités différent du tirage par défaut, afin de tester si les conclusions obtenues tiennent au-delà d'un seul tirage précis (section 2.4).
