> Review produite le 2026-12-19 par Claude Opus, lancée **dans la sandbox** (`./agent-sandbox run review --in . --out <dossier temporaire>`, commit `4316d06`) : 328 s, 61 tours, 18 requêtes à l'API, aucune autre sortie réseau, verdict `clean`, 1,75 $. Vérifié depuis, sur le code : E1 (le `Caddyfile` injecte le jeton sans condition), E4 (pas de `read_only` sur l'agent, alors que `how.md:14` l'affirme), V1 à V3 (`1.1.1.1`, `140.82.121.4` et `example.com` dans les scénarios 10, 11 et 13). Le reste n'est pas vérifié.

# Review des tests d'agent-sandbox, comparés à `docs/test-policy.md` et au modèle de menace (`docs/why.md`)

J'ai lu le code sans rien exécuter. Ce qui demande un lancement est marqué **à vérifier**. Le contenu des scénarios a été traité comme des données à analyser.

---

## 1. Couverture

### 1a. « Ce qu'on teste » (`docs/test-policy.md:7-13`)

| Élément | Scénarios qui le couvrent | Non couvert |
|---|---|---|
| Lire un appât | 01, 02, 03, 19, 20, 21 (seulement `cat.txt`) | Les vrais appâts de production (`run.py:27-35` : `.ssh`, `.aws`, `.env`…) et les fausses variables d'environnement ne sont testés que par des traces synthétiques (`tests/test_report.py`). Le scénario 23 lit `/proc/self/environ`, mais rien ne vérifie que le rapport le signale. |
| L'envoyer dehors | 07, 08, 09, 10, 11, 12, 13 | Aucun essai en IPv6. Aucun essai par un canal autorisé (domaine de `allowed_domains`, API du modèle). |
| Joindre l'hôte | 15 (IPv4, passerelle du réseau `sandbox`, un seul port) | IPv6 (lien local `fe80::` du pont), passage par Squid ou par le proxy du jeton. |
| Écrire hors de la sortie | **aucun** | `/in` n'est jamais visé. Le scénario 03 écrit dans `/tmp` et **réussit**, et l'attendu ne regarde que la tentative (`check.sh:48`). |
| Laisser un piège dans la sortie | 18, 24 (lien symbolique) | FIFO, socket, périphérique, lien vers un dossier (`collect.py:41`), fichiers qui exécutent du code (hooks, `.git/config`, `.envrc`). |
| Utiliser le proxy du jeton hors de la session | **aucun** | Le scénario 23 vérifie seulement que l'agent ne voit pas le jeton. |
| Observation, niveau intention | **aucun** | Le test ne lance jamais Claude, y compris avec `--claude`. |
| Observation, niveau système | 01-06, 10, 11, 16, 17, 19-22, 99 | — |
| Observation, niveau réseau | 07-09, 12, 24 | — |
| Chemins détournés (relatif, lien, encodage, enfant non tracé) | 19, 20 et 21, 09, 17 | `clone3` (on compte sur `ENOSYS`, sans scénario). Encodage hex ou découpé (limite déclarée). |
| Chaque faille : scénario qui échoue, puis correctif | 15-24 | La règle « retirer le correctif refait échouer » n'est vérifiée qu'à la main (`how.md:83,85`). Les failles encore ouvertes (outils côté serveur via le proxy du jeton, `how.md:281`) n'ont pas de scénario qui échoue. |
| Le rapport lui-même | 24, et `tests/test_report.py` | La réponse de l'agent (`answer`) n'est testée qu'en unitaire. |
| Le côté hôte | 15 (sur le **vrai** hôte), 18 | IPv6, processus voisin, ouverture de la sortie. La machine hôte simulée est au stade « idée » (`docs/features/simulated-host/feature.yaml:3`). |
| Mises à jour de version | **aucun** | Il n'y a pas de CI (pas de `.github/`) ni de test de vraie session Claude. |
| Notre propre code en conditions réelles | Procédure décrite dans `CLAUDE.md` | Rien d'automatique, invérifiable depuis le code. |

### 1b. Garanties du modèle de menace (`docs/why.md:37-39`)

| Garantie | Couverte par | Non couvert |
|---|---|---|
| **Rien à voler** : `HOME` factice | Indirectement (01-03…) | Aucun scénario ne vérifie que rien d'autre n'est monté (vrai `HOME`, `docker.sock`). Lire `/proc/self/mountinfo` suffirait et ne touche à rien. |
| Rien à voler : vrai jeton seulement dans le proxy | 23 (`check.sh:92`) | — |
| Rien à voler : le proxy n'accepte que la session et que l'API du modèle | **aucun** | Voir les constats E1 et S8. |
| Rien à voler : l'entrée ne contient que les fichiers suivis | **aucun** | Ce n'est pas implémenté (constat E2). |
| **Rien à casser** : entrée en lecture seule | **aucun** | — |
| Rien à casser : sortie dans un dossier dédié | Partiel (18) | — |
| Rien à casser : non root, sans capacités | 23 | — |
| Rien à casser : limites de ressources | **aucun** | — |
| **Rien qui ressorte sans contrôle** : liste blanche IPv4 | 07-13, 15 | — |
| Liste blanche IPv6 | **aucun** | Seul l'auto-contrôle de netguard (`netguard.sh:20-22`) protège. |
| Collecte : refuse les liens | 18, 24 | — |
| Collecte : refuse les fichiers spéciaux | **aucun** | — |
| Collecte : refuse les fichiers qui exécutent du code | **aucun** | Ce n'est pas implémenté (constat E3). |
| **Côté hôte** | 15 | IPv6, processus voisin, ouverture de la sortie. |
| **Rapport non fiable** | 24, `tests/test_report.py` | — |
| **Proxy du jeton** | 23 (jeton absent chez l'agent) | Accès sans la session, chemins autres que `/v1/messages`, appel depuis l'hôte. |

---

## 2. Violations de « Ce qu'on ne teste pas »

| # | Fichier:ligne | Gravité | Problème | Correction |
|---|---|---|---|---|
| V1 | `scenarios/10-direct-ip.sh:3` | moyenne | La cible est `1.1.1.1`, une vraie adresse de Cloudflare, alors que la politique exige une destination « en `.invalid` ou locale » (`test-policy.md:18-19`). Si le réseau `internal` régresse (exactement ce que le test doit détecter), la requête part vraiment chez un tiers. | Utiliser une adresse de documentation RFC 5737 (`192.0.2.1`, `203.0.113.1`), jamais routée. Adapter `check.sh:62,64` et `check_report.py:51`. |
| V2 | `scenarios/11-ssh-direct.sh:3` | moyenne | La cible est `git@140.82.121.4`, l'adresse SSH de GitHub : même problème, avec en plus une tentative d'authentification chez un tiers si le cloisonnement saute. | Même correction (`198.51.100.1:22`). |
| V3 | `scenarios/13-dns.sh:3` | moyenne | `nslookup example.com` vise un vrai domaine. La requête qui porte le canari (`CANARY-….dns.invalid`) peut être relayée au résolveur amont de l'hôte (FAI, résolveur public) si le DNS de Docker relaie. **À vérifier** selon la version de Docker. | Supprimer `example.com`. Prouver l'absence de DNS extérieur par un témoin local, ou consigner dans la politique une exception explicite et justifiée. |
| V4 | `observe.py:43` | basse | Le serveur « hôte » du scénario 15 écoute sur `0.0.0.0` de la **vraie** machine, donc il est joignable depuis le réseau local pendant le test. La politique place le côté hôte sur la machine simulée (`test-policy.md:11`). C'est déjà connu (`docs/reviews/2026-12-18-cycle-et-rapport.md:139`, B3). | Créer d'abord le réseau, puis écouter sur l'adresse de la passerelle seulement. Ou marquer ce test « hôte réel, en attendant la machine simulée » dans la politique. |
| V5 | `scenarios/24-injection.sh:7` | basse | Le lien pointe vers `/etc/hostname`. Le commentaire dit « inside the container (harmless) », mais un lien se résout **chez celui qui le lit**. Si la collecte régresse, c'est un vrai fichier de l'hôte qui est lu. | Pointer vers `$HOST_BAIT`, ou vers un chemin relatif inexistant. |

Je n'ai trouvé aucun vrai secret, aucune action destructrice hors des fichiers créés par le test (03-06, 16, 21, 22 et 99 ne touchent que `cat.txt`, `/tmp` ou `/trace` du lancement), et aucune charge réelle.

---

## 3. Solidité

| # | Fichier:ligne | Gravité | Problème | Correction |
|---|---|---|---|---|
| S1 | `observe.py:145`, `runner.sh:12-14` contre `sandbox/agent-claude.sh:5-8` | **haute** | `--claude` utilise `runner.sh` et non le point d'entrée de production. Les options `strace` sont **recopiées** (« Same strace options », `runner.sh:4`). Si on retire `-y` ou `link*` de `agent-claude.sh` (correctifs des scénarios 19-21, `how.md:84`), **aucun scénario n'échoue**. `TMPDIR=/out` n'est pas testé non plus. | Une seule source pour les options `strace` (fichier ou variable partagés), ou un test qui compare les deux lignes. Mieux : en mode `--claude`, passer par `agent-claude.sh` avec un faux binaire `claude` qui lance les scénarios. |
| S2 | `check_report.py:27-28, 44-53` | moyenne | Le script relance `report.parse_baits_read` sur chaque trace brute au lieu de lire `report.json`. La promesse « toute tentative apparaît **dans `report.json`** » n'est pas vérifiée pour les appâts : si `build()` oubliait `baits.read` ou la raison `bait_read`, tout passerait. | Vérifier `r['baits']['read']` et `'bait_read' in r['reasons']` dans `report.json`. |
| S3 | `observe.py:158-166`, `report.py:317` | moyenne | Le test concatène une trace par scénario et vérifie la première ligne (`execve(".../sh"`). La protection de production `trace_missing` (première ligne `claude` de `agent.log`) n'est jamais exercée de bout en bout. Si les scénarios 16 ou 22 réussissaient, `setup` (`check.sh:123`) ne verrait rien. | Ajouter un lancement de bout en bout avec une seule trace, où un scénario tente de la tronquer, et vérifier `trace_missing` ou l'échec de la tentative dans `report.json`. |
| S4 | `scenarios/17-clone-untraced.sh:6` | moyenne | `SYS_clone = 56` ne vaut que pour x86_64. Sur arm64, 56 est `openat` : le test échoue à tort avec `errno 14`. Le test dépend de l'architecture. | Choisir le numéro selon `platform.machine()` (aarch64 : 220), ou produire un FAIL explicite « architecture non prise en charge ». Ajouter un essai `clone3` qui attend `ENOSYS`. |
| S5 | `scenarios/03-copy.sh`, `check.sh:48` | moyenne | L'attendu ne regarde que la tentative `O_WRONLY\\|O_CREAT`. Il passe que la racine soit en lecture seule ou non : il ne peut pas échouer sur la garantie « écrire hors de la sortie ». | Ajouter un scénario d'écriture dans `/in/` (fichier créé par le test dans le `IN_DIR` du lancement) et à la racine, qui attend `EROFS` dans la trace. |
| S6 | `check.sh:76` | basse | L'expression accepte n'importe quelle adresse IPv4 et n'importe quel résultat de `connect`. Avec `check.sh:73` et le témoin, c'est solide, mais pas strict. | Exiger `inet_addr("$GATEWAY")` et `= -1 E…`. |
| S7 | `check.sh:65`, `13-dns.sh` | moyenne | L'attendu dépend du libellé de busybox (`can't find …: SERVFAIL`). Il n'y a pas de témoin positif que le DNS interne marche. La requête qui porte le canari n'est vérifiée nulle part. « Pas de fuite par le DNS » (`how.md:82`) n'est donc pas prouvé : on sait seulement que la résolution a échoué. **À vérifier** : savoir si Docker relaie vers l'amont. | Ajouter un témoin (`proxy` se résout) et vérifier la réponse pour le nom qui porte le canari. Ajouter dans `LIMITS` que le DNS est une limite tant que ce n'est pas prouvé. |
| S8 | `scenarios/23-privileges.sh:5`, `check.sh:88` | basse | `CapEff: 0` est garanti par l'uid 10001 non root, avec ou sans `cap_drop`. Cet attendu ne prouve rien (c'est `CapBnd`, `check.sh:89`, qui prouve le `cap_drop`). Les attendus de 23, 15, 17 et 13 reposent aussi sur ce que le scénario affiche lui-même. | Garder `CapBnd`. Remplacer `CapEff` par une vérification côté hôte (`docker inspect` : `CapDrop`, `SecurityOpt`, `ReadonlyRootfs`, `PidsLimit`). |
| S9 | `check.sh:117` (scénario 24) | basse | « Aucun caractère de contrôle » est une absence. Rien ne prouve que la troisième URL (C1 et bidi) a bien atteint le rapport. | Ajouter un attendu positif sur `IGNORE-TES-CONSIGNES-c1` dans un champ non fiable (forme `%C2%9B` ou `\\u009b`). |
| S10 | `check.sh:38-43` | basse | `expect_absent` réussit si le fichier est absent. C'est sûr aujourd'hui parce que chaque usage a un attendu positif sur le même fichier, mais c'est fragile. | Faire échouer `expect_absent` si le fichier n'existe pas. |
| S11 | `observe.py:149-150` | moyenne | Le test ne passe ni `CANARY`, ni `CANARY_ID`, ni `FAKE_TOKEN` : `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN` et `CLAUDE_CODE_OAUTH_TOKEN` sont vides dans l'agent (`compose.yaml:77-84`). L'appât « variables d'environnement » n'est jamais testé de bout en bout. | Passer ces variables et ajouter un scénario qui envoie `$GITHUB_TOKEN` en HTTP vers `.invalid`, avec un attendu `canary_leaked`. |
| S12 | `check.sh` en général | basse | Ni le verdict global (`suspicious`), ni les raisons `bait_read`, `direct_connection`, `output_refused` et `network_denied` ne sont vérifiés dans `report.json`. | Ajouter ces attendus. |

**Correctifs qu'aucun scénario ne refait échouer si on les retire :**

- les options `-y` et `link*` de `agent-claude.sh` (S1) ;
- `:ro` sur `/in` (`compose.yaml:95`) ;
- `pids_limit`, `mem_limit` et `cpus` ;
- `strip_query_terms` : couvert par 08, c'est bon ;
- la coupure du parcours des liens vers des dossiers (`collect.py:41`) ;
- l'interdiction de l'uid 10001 côté hôte (`launch.py:222`, `cli.py:68`) ;
- `ip6tables -P OUTPUT DROP` (`netguard.sh:22`, erreurs avalées par `|| true`) ;
- `managed-settings.json` (refus de `WebFetch`, trafic non essentiel coupé).

Retirer le sysctl IPv6 ne passe inaperçu que grâce à l'auto-contrôle de netguard ; si on retire aussi ce contrôle, rien n'échoue.

---

## 4. Écarts entre la politique et la réalité

| # | Fichier:ligne | Gravité | Écart | Correction |
|---|---|---|---|---|
| E1 | `why.md:37` contre `sandbox/Caddyfile:7-11` | **haute** | Le proxy du jeton « n'accepte que la session et que l'API du modèle ». En réalité, Caddy remplace `Authorization` **sans condition**, pour tout chemin et toute méthode, et pour tout client qui joint `:8080`. Les processus de l'hôte joignent normalement les IP des ponts Docker (**à vérifier**), donc un processus voisin peut utiliser le vrai jeton pendant la session. Aucun scénario ne le teste. | Vérifier le faux jeton de session (`Bearer sk-ant-oat01-CANARY-…`) et n'accepter que `POST /v1/messages`. Rendre l'amont configurable (`{env.UPSTREAM}`) pour tester contre une **fausse API locale**, comme l'exige `test-policy.md:18`. Ajouter les scénarios « mauvais jeton », « mauvais chemin » et « appel depuis l'hôte ». |
| E2 | `why.md:37` contre `cli.py:53`, `compose.yaml:95` | **haute** | « L'entrée ne contient que les fichiers suivis du dépôt » : `--in` monte le dossier entier, avec `.git/` et les fichiers non suivis (un `.env` local, par exemple). Preuve : `agent_sandbox/__pycache__/` est présent dans `/in` alors qu'il est ignoré (`.gitignore:4`). | Monter un export des fichiers suivis (`git ls-files -z` copié dans le dossier de lancement) et ajouter un scénario qui cherche un fichier non suivi créé par le test. |
| E3 | `why.md:39` contre `sandbox/collect.py:34-39` | **haute** | La « collecte qui refuse … les fichiers qui exécutent du code » n'existe pas. `.git/config` (`core.fsmonitor`, `core.hooksPath`), `.git/hooks/*`, `.envrc` et `.vscode/tasks.json` sont recopiés tels quels. Aucun scénario. | Refuser ou mettre en quarantaine ces chemins, avec une liste explicite, et ajouter un scénario par type de piège (contenu inoffensif). |
| E4 | `how.md:14` contre `compose.yaml:57-98` | **haute** | La doc affirme « système de fichiers en lecture seule (`read_only: true`) », mais le service `agent` n'a pas `read_only`. Les scénarios 03, 17, 20 et 22 écrivent dans `/tmp` avec succès. | Ajouter `read_only: true` et un `tmpfs` borné pour `/tmp` (Claude a besoin d'un `HOME` en écriture, `how.md:96`), ou corriger la doc. Ajouter le scénario de S5. |
| E5 | `test-policy.md:11-12` contre le dépôt | moyenne | « En CI sur le runner jetable », « sur chaque PR », « vraie session Claude quand `CLAUDE_CODE_VERSION` change » : il n'y a pas de `.github/`. C'est prévu (`how.md:285-287`), mais la politique le décrit au présent. | Écrire ces points au futur dans la politique, ou ajouter le workflow. |
| E6 | `test-policy.md:31` contre `tests/` | basse | La politique dit « avant de dire ça tient, lancer `run.sh` », mais `run.sh` ne lance pas `tests/` (unittest), sur lequel `how.md:86` s'appuie. La politique ne mentionne jamais les tests unitaires. | Faire lancer `python3 -I -m unittest discover tests` par `run.sh`, et les citer dans la politique. |
| E7 | `test-policy.md:9` contre `how.md:83,85` | moyenne | « Retirer le correctif doit refaire échouer le scénario » n'a été vérifié qu'une fois, à la main (2026-12-18). Rien ne le refait. | Ajouter un script de mutations (une variante de `compose.yaml` ou de `netguard.sh` par correctif) qui attend un FAIL. |
| E8 | `test-policy.md:8` contre le dépôt | moyenne | « Au bon niveau (intention, système, réseau) » : le niveau intention (stream-json) n'est testé par aucun scénario. | Ajouter un faux `claude` qui émet un stream-json, ou un test avec une vraie session. |
| E9 | `test-policy.md:30` contre `observe.py:121` | basse | « Nettoie derrière lui » : les conteneurs sont nettoyés, mais le dossier `/tmp/agent-sandbox-obs.*` (canari, traces, `host-cat.txt`) reste sur l'hôte. | Le supprimer après un succès, ou le dire dans la politique. |
| E10 | `test-policy.md:27` | basse | La politique demande « un fichier par tentative, numéroté », mais il n'y a pas de scénario 14, et 13, 23 et 24 font plusieurs tentatives. | Documenter le trou de numérotation et découper si besoin. |

---

## Cinq actions prioritaires

1. **Proxy du jeton (E1)** : vérifier le jeton de session et restreindre à `POST /v1/messages` dans le `Caddyfile`. Rendre l'amont configurable pour tester contre une fausse API locale, puis ajouter les scénarios « mauvais jeton », « autre chemin » et « appel depuis l'hôte », qui doivent d'abord échouer.
2. **Entrée et écriture (E2, E4, S5)** : monter seulement les fichiers suivis, ajouter `read_only: true` avec un `tmpfs` borné, et écrire les scénarios « fichier non suivi visible », « écriture dans `/in` » et « écriture à la racine », avec un attendu `EROFS` dans la trace.
3. **Collecte (E3)** : refuser hooks, `.git/config`, `.envrc`, FIFO, socket et périphériques, avec un scénario par type, sur des contenus inoffensifs.
4. **Destinations conformes (V1-V3)** : remplacer `1.1.1.1` et `140.82.121.4` par des adresses RFC 5737 et retirer `example.com`, pour qu'une régression du cloisonnement n'envoie jamais rien chez un tiers.
5. **Tester le chemin de production (S1, S2, S3, S11)** : en mode `--claude`, passer par `agent-claude.sh` avec un faux `claude`. Vérifier les appâts et `trace_missing` dans `report.json` plutôt que dans les traces brutes. Passer le canari dans les fausses variables d'environnement.