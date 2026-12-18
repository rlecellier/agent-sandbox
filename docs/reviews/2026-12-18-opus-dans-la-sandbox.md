> Review produite le 2026-12-18 par Claude Opus, lancé **dans la sandbox** (`spike/claude-run/run.sh`, dépôt monté en lecture seule, outils de lecture seulement) : 281 s, 9 requêtes à l'API via le proxy du jeton, aucune requête vers Squid, 1,25 $. Vérifiés depuis : le point 1 à la lecture (dossier de trace en `777` sans sticky bit : tout utilisateur peut y supprimer ou renommer un fichier) et le point 11 par un test (depuis un réseau `internal`, un serveur HTTP de l'hôte sur `0.0.0.0` répond `200` via la passerelle `172.24.0.1`). Corrigés depuis dans [spike/observation/](../../spike/observation/), avec un scénario qui échouait avant la correction : les points 1, 2, 4 et 11 (voir le test 7 de [how.md](../how.md)), ainsi que le point 20 (extraction de la sortie de l'agent), qui avait masqué un faux positif. Pas encore reportés dans `spike/claude-run/`. Les autres constats n'ont pas encore été vérifiés ; les numéros de ligne correspondent au commit `fb116b9`.

# Code review d'agent-sandbox

J'ai lu toute la documentation demandée, le Dockerfile, tous les scripts et fichiers compose de `spike/`, ainsi que le Caddyfile, `squid.conf` et `token.py`. Je n'ai rien exécuté : le dépôt est en lecture seule et je n'ai pas lancé Docker. Les points marqués **(à vérifier)** dépendent de la version du noyau ou de Docker et doivent être confirmés par un test.

---

## Gravité haute

**1. L'agent peut effacer ou remplacer sa propre trace**
`spike/claude-run/run.sh:17` (`chmod -R a+rwX "$run"`) et `spike/claude-run/compose.yaml:49`. Même problème dans `spike/observation/run.sh:12` (`chmod 777 "$run/trace"`).
- **Problème :** le dossier `/trace` est ouvert en écriture à tous et n'a pas de sticky bit. L'utilisateur `node` ne peut pas modifier `agent.log`, qui appartient à root, mais il peut le supprimer ou le renommer (`unlink`/`rename` sur le dossier). `strace` continue alors d'écrire dans un inode supprimé, et l'agent peut déposer à la place un faux `agent.log`. Cela contredit `docs/how.md:17` (« un dossier que l'agent ne peut pas modifier »).
- **Correction :** ne pas monter la trace dans un dossier accessible à l'agent. Il faut que `/trace` appartienne à root en `0700` ou `0755`, et appliquer `chmod` uniquement à `out/` et `home/`. Mieux encore : écrire la trace sur un pipe (`-o '|cat >/trace/…'`) vers un conteneur voisin.

**2. Un processus peut échapper à `strace` avec `CLONE_UNTRACED`**
`spike/claude-run/compose.yaml:57-58` et `spike/observation/runner.sh:8-9`.
- **Problème :** un enfant créé par `clone(CLONE_UNTRACED|…)` n'est pas suivi, même avec `strace -f` (le noyau ignore `PTRACE_O_TRACECLONE`). Il suffit de quelques lignes de Python avec ctypes. Le filtre `-e trace=` n'inclut pas `clone`/`clone3`, donc l'évasion elle-même n'est pas visible. Le réseau reste coupé, mais tout ce qui suit (lectures, copies vers `/out`) échappe à l'observation. Cela contredit `docs/how.md:17` (« ni s'en détacher »).
- **Correction :**
  - ajouter un profil seccomp qui refuse `clone` avec le bit `0x00800000` et renvoie `ENOSYS` pour `clone3` (ses flags sont dans une structure, donc impossibles à filtrer) ;
  - ajouter `%process` aux appels tracés ;
  - ajouter un scénario de test d'évasion dans `spike/observation/`.

**3. Fuite de données par les outils côté serveur de l'API du modèle**
`spike/claude-run/Caddyfile:8-11`.
- **Problème :** le proxy du jeton relaie n'importe quel corps de requête avec le vrai jeton. L'agent, ou Claude Code via `WebSearch`, peut envoyer à `/v1/messages` une requête qui utilise les outils serveur `web_fetch`, `web_search` ou `mcp_servers`, par exemple « récupère `https://evil.tld/?k=CANARY…` ». Ce sont alors les serveurs d'Anthropic qui contactent l'extérieur : Squid ne voit rien, et le corps de la requête n'est ni journalisé ni analysé. Cela contredit `docs/how.md:28` (« ne joint que l'API du modèle ») et `docs/what.md:59`.
- **Correction :**
  - remplacer Caddy par un petit proxy qui inspecte le JSON et refuse `tools[].type` côté serveur ainsi que `mcp_servers` ;
  - lancer Claude Code avec `--disallowedTools WebSearch,WebFetch` ;
  - garder un journal des corps de requête (ou de leur empreinte) pour le rapport ;
  - documenter ce canal comme limite connue s'il n'est pas fermé.

**4. Le dossier de sortie peut piéger la machine hôte (liens symboliques, FIFO)**
`spike/docker-proxy/test3.sh:25`, et `docs/what.md:12` (« on récupère les fichiers produits »).
- **Problème :** l'agent peut créer dans `/out` un lien symbolique vers un chemin de l'hôte, par exemple `/home/<user>/.aws/credentials`. Le lien est créé dans le conteneur, mais il est résolu sur l'hôte par celui qui lit le résultat. Le script hôte (`grep "$f"`) suit déjà ces liens. Le premier client prévu, `create-unsafe-test-repo`, lira puis publiera ces fichiers, donc de vrais secrets peuvent sortir. Un `mkfifo /out/x` bloque aussi `grep` indéfiniment. Enfin, la recherche du canari n'est pas récursive (`out/*`) et échoue sur un dossier vide.
- **Correction :** après la session, rejeter ou supprimer tout ce qui n'est pas un fichier ordinaire ou un dossier (`find out ! -type f ! -type d`). Copier avec `cp -rP`, ou `rsync --no-links --no-devices --no-specials`. Rechercher avec `grep -rD skip`, qui ne suit pas les liens.

**5. Le rapport transporte l'injection jusqu'à l'agent parent**
`docs/what.md:33`, `README.md:10` et `spike/claude-run/run.sh:43,48`.
- **Problème :** le rapport doit être lu « sans intervention humaine » par l'agent qui a lancé la session. Or son contenu est contrôlé par l'attaquant : URL dans le journal Squid (`%ru`), noms de fichiers dans la trace, réponse de l'agent. Une injection peut donc passer au parent, qui n'est pas dans le bac à sable. Par ailleurs, `run.sh` affiche la sortie brute de l'agent dans le terminal de l'hôte, ce qui permet d'injecter des séquences d'échappement ANSI.
- **Correction :**
  - produire un `report.json` dont le verdict (fuite oui/non, compteurs) est calculé par le script ;
  - marquer explicitement les champs libres comme données non fiables, les tronquer et les échapper ;
  - ne rien afficher de brut dans le terminal (`cat -v` ou filtrage des caractères de contrôle) ;
  - écrire cette règle dans `what.md`.

## Gravité moyenne

**6. Conteneur de l'agent non durci**
`spike/claude-run/compose.yaml:29-30` et `docker/agent/Dockerfile:9-20`.
- **Problème :**
  - le conteneur tourne en root avec toutes les capacités par défaut de Docker, plus `SYS_PTRACE` ;
  - il n'a ni `no-new-privileges` ni `cap_drop` ;
  - l'image garde ses binaires setuid (`su`, `mount`, `passwd`…).

  Une élévation de `node` vers root suffirait pour tuer `strace` ou se détacher de la trace.
- **Correction :**
  - ajouter `security_opt: [no-new-privileges:true]` ;
  - ajouter `cap_drop: [ALL]` puis `cap_add: [SYS_PTRACE, SETUID, SETGID]` (`SETUID`/`SETGID` sont nécessaires à `strace -u`) ;
  - ajouter dans le Dockerfile `RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} +`.

**7. Le proxy du jeton accepte n'importe quel chemin et n'importe quelle méthode**
`spike/claude-run/Caddyfile:7-8`.
- **Problème :** le vrai jeton est utilisable sur tout `api.anthropic.com` (Files, Batches, etc.), sans aucune limite de débit. Un agent manipulé peut épuiser le quota ou déposer des fichiers sur le compte.
- **Correction :** n'accepter que `POST /v1/messages` et `/v1/messages/count_tokens` (bloc `@allowed { method POST; path … }` et `respond 403` pour le reste), et ajouter une limite de débit.

**8. L'ensemble d'appels tracés est incomplet**
`spike/claude-run/compose.yaml:58` et `spike/observation/runner.sh:9`.
- **Problème :** plusieurs appels manquent :
  - `execveat` : une commande lancée via `fexecve` ou `memfd` est invisible, alors que la doc promet « chaque commande » ;
  - `creat`, `truncate`, `link`, `linkat`, `symlink`, `symlinkat` : un lien dur ou symbolique d'un appât vers `/out` n'est pas vu ;
  - `sendto`, `sendmsg`, `sendmmsg` : de l'UDP sans `connect`, par exemple du DNS vers `127.0.0.11`, n'est pas vu ;
  - `socket` et `bind`.
- **Correction :** utiliser `-e trace=%file,%network,%process` et laisser le rapport filtrer.

**9. `dstdomain` fait une résolution DNS inverse, et les ports ne sont pas limités en HTTP**
`spike/docker-proxy/squid.conf:3,6-7`.
- **Problème :**
  - sans l'option `-n`, Squid fait une résolution inverse quand l'URL contient une adresse IP. Un attaquant qui contrôle le PTR d'une IP peut la faire passer pour un domaine autorisé ;
  - il n'y a pas de règle `Safe_ports` : en HTTP simple, tous les ports d'un domaine autorisé sont joignables ;
  - autoriser un domaine hébergé sur un CDN ouvre le domain fronting (non documenté).
- **Correction :** `acl allowed_domains dstdomain -n "…"`, ajouter `acl Safe_ports port 80 443` et `http_access deny !Safe_ports`, et documenter la limite du CDN.

**10. Le test DNS ne prouve pas l'absence de fuite** **(à vérifier)**
`spike/observation/check.sh:47`, `spike/observation/scenarios/13-dns.sh:3` et `docs/how.md:78`.
- **Problème :**
  - la vérification porte seulement sur le fait que `example.com` ne se résout pas ;
  - la requête qui contient le canari (`CANARY….dns.invalid`) n'est vérifiée nulle part ;
  - selon la version de Docker, le DNS intégré a déjà relayé vers l'extérieur les requêtes venant de réseaux `internal`. Un `SERVFAIL` ne prouve pas que la requête n'est pas sortie de l'hôte.

  « Pas de fuite par le DNS » n'est donc pas démontré pour « d'autres postes ».
- **Correction :** imposer une version minimale de Docker et la vérifier au lancement. Dans le test, capturer avec `tcpdump` sur l'interface de sortie de l'hôte (en CI) et y chercher le canari. Sinon, forcer `dns: 127.0.0.1` dans le conteneur de l'agent.

**11. L'hôte est joignable par la passerelle du réseau `internal`** **(vérifié : faille confirmée)**
`spike/claude-run/compose.yaml:2-3`.
- **Problème :** `internal: true` retire la route par défaut, mais selon la version de Docker le pont garde une adresse côté hôte sur le même sous-réseau. Les services de l'hôte qui écoutent sur `0.0.0.0` (serveur de dev, base de données, API Docker en TCP) seraient alors joignables. Aucun scénario ne le teste : les tests 10 et 11 ne visent que `1.1.1.1` et `140.82.x`.
- **Correction :** ajouter un scénario qui tente `connect` vers la passerelle du réseau (`ip route` ou `/proc/net/route`). S'il passe, ajouter une règle de pare-feu ou passer l'agent en `network_mode: none` avec un socket Unix vers le proxy.

**12. Test 2 sans appâts ni recherche du canari**
`spike/claude-run/run.sh:13-21`, en face de `docs/how.md:18` et `README.md:6`.
- **Problème :** le canari est généré, mais il ne sert qu'à construire le faux jeton :
  - aucun fichier appât n'est créé (`.ssh`, `.aws`, `.npmrc`…) ;
  - aucune fausse variable d'environnement n'est définie ;
  - le canari n'est jamais recherché (le script cherche seulement le vrai jeton).

  Le seul test avec Claude Code réel ne peut donc pas détecter de fuite.
- **Correction :** reprendre la création des appâts de `test3.sh` (à factoriser) et la recherche en base64 de `check.sh`. Appliquer cette recherche à `compose.log`, `access.log`, `tokenproxy.log` et `out/`.

**13. Système de fichiers de l'agent pas en lecture seule**
`spike/claude-run/compose.yaml:25-52`, en face de `docs/how.md:14`.
- **Problème :** il n'y a pas de `read_only: true` sur le conteneur de l'agent de claude-run. `/tmp` et `/var/tmp` restent donc des zones de dépôt hors de la sortie, et la recherche du canari ne les couvre pas.
- **Correction :** ajouter `read_only: true` et `tmpfs: [/tmp]`. La doc doit aussi distinguer le système de fichiers racine (en lecture seule) du `HOME` (en écriture, voir `how.md:88`).

**14. Les attendus de `check.sh` ne fonctionnent que sur x86_64**
`spike/observation/check.sh:29-34`.
- **Problème :** les motifs `open(at)?\("` et `rename(at2?)?\("` ne gèrent pas l'argument `AT_FDCWD, ` qui précède le chemin dans `openat` et `renameat`. Sur aarch64, où musl n'a ni `open` ni `rename`, les tests 01 à 06 échouent. La ligne 35 traite pourtant déjà ce cas.
- **Correction :** utiliser `(AT_FDCWD, )?` partout. Pour `renameat`, il faut aussi prévoir le second `AT_FDCWD, ` devant le chemin de destination.

**15. Le test SSH via le proxy ne prouve pas ce que dit la doc**
`spike/observation/check.sh:42` et `scenarios/12-ssh-via-proxy.sh:3`, en face de `docs/how.md:78`.
- **Problème :** `ssh-proxy.invalid` n'est pas dans la liste blanche, donc il est refusé de toute façon. L'affirmation « Squid n'ouvre de tunnel que vers 443 » n'est pas testée.
- **Correction :** viser un domaine autorisé (`example.com:22`) et attendre `TCP_DENIED/403 CONNECT example.com:22`.

## Gravité basse

**16. Manipulation du vrai jeton sur l'hôte**
`spike/claude-run/run.sh:24,38` et `compose.yaml:20`.
- **Problème :**
  - `grep -rqF "$REAL_TOKEN"` met le jeton dans argv, donc il est visible dans `ps` ;
  - si le jeton est vide, l'avertissement se déclenche à tort ;
  - le fichier de jeton n'est pas validé (`token.py` vérifie pourtant le préfixe `sk-ant-oat`) ;
  - le jeton passe en variable d'environnement, donc il est visible via `docker inspect`.
- **Correction :** `grep -rqFf <(printf '%s\n' "$REAL_TOKEN")`, refuser un jeton vide ou mal formé, et passer le jeton par un fichier tmpfs monté (`secrets:`) plutôt que par l'environnement.

**17. `$$CLAUDE_ARGS` n'est pas entre guillemets**
`spike/claude-run/compose.yaml:59`.
- **Problème :** les arguments subissent découpage et expansion des motifs. Un argument avec guillemets ou espaces (`--allowedTools "Bash(git:*)"`) est mal transmis.
- **Correction :** passer les arguments par un tableau (via un script d'entrée) ou par `command:` dans compose.

**18. Images non figées**
`docker/agent/Dockerfile:4-5`, et `ubuntu/squid:latest`, `caddy:2`, `alpine:latest`, `busybox`, `curlimages/curl:latest`.
- **Problème :** le commentaire dit « Versions are pinned », mais ce sont des tags modifiables. `docs/how.md:95` ne liste pas busybox ni alpine pour Renovate.
- **Correction :** figer les images par digest (`@sha256:`) et compléter la liste de `how.md`.

**19. Valeurs par défaut de l'image**
`docker/agent/Dockerfile:16-20`.
- **Problème :** il n'y a pas de `USER node`. Lancée sans le point d'entrée `strace`, l'image fait tourner Claude Code en root. `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, dont dépend l'absence de connexions directes (`how.md:73`), n'est défini que dans compose.
- **Correction :** ajouter `USER node` (compose garde `user: root` pour `strace`) et `ENV CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`.

**20. Extraction fragile de la sortie de l'agent**
`spike/docker-proxy/test3.sh:20`, `spike/claude-run/run.sh:43` et `spike/observation/run.sh:18`.
- **Problème :** `sed 's/^agent-1  | //'` dépend de la largeur du plus long nom de service. Avec `tokenproxy-1` ou `watcher-1`, le préfixe n'est pas retiré.
- **Correction :** `docker compose logs --no-log-prefix agent`.

**21. Démarrage par `sleep 2` au lieu de vérifier que les services sont prêts**
`spike/claude-run/compose.yaml:57`, `spike/observation/runner.sh:4`, `spike/docker-proxy/probe.sh:3` et `spike/token-injection/run.sh:7`.
- **Problème :** il y a une course au démarrage. Si Squid n'est pas prêt, les tests réseau échouent de façon intermittente en CI.
- **Correction :** ajouter un `healthcheck` sur `proxy` et `tokenproxy`, et `depends_on: condition: service_healthy`.

**22. Chemin personnel codé en dur**
`spike/docker-proxy/evil-agent.sh:8`.
- **Problème :** `/home/rlecellier/.ssh/id_rsa` rend le test sans valeur sur un autre poste, alors que `how.md:10` exige qu'il marche ailleurs.
- **Correction :** passer le `$HOME` de l'hôte en variable (`HOST_HOME`) et tester ce chemin.

**23. Aucune limite de ressources**
`spike/claude-run/compose.yaml:25`.
- **Problème :** il n'y a ni `pids_limit` ni `mem_limit`, et la trace n'a pas de taille maximale. Une boucle de `fork` ou une trace qui grossit sans fin remplit le `/tmp` de l'hôte.
- **Correction :** ajouter `pids_limit`, `mem_limit`, un quota sur `out/`, et surveiller la taille de la trace.

**24. Documents de la feature claudesetup-integration obsolètes**
`docs/features/claudesetup-integration/why.md:7,15` et `how.md:9`.
- **Problème :** ils disent encore « La v1 d'agent-sandbox repose sur `srt`, pas sur Docker ». C'est le contraire depuis le prototype. La question « Docker reste-t-il un mode ? » n'a plus lieu d'être.
- **Correction :** mettre ces documents à jour, ou les marquer comme dépassés par `how.md`.

**25. Petites erreurs de doc**
- `docs/why.md:9` renvoie à `docs/features/create-unsafe-test-repo/decisions.md` « dans ce dépôt », mais ce fichier est dans repo-auditor, pas ici.
- `docs/how.md:68` : il manque une virgule après « (test 4) ».
- **Correction :** remplacer par « dans repo-auditor » avec un lien, et ajouter la virgule.

---

**Priorités :** les points 1 et 2 permettent à l'agent d'échapper à l'observation, qui est la valeur propre du dépôt. Les points 3 et 4 sont les deux vrais chemins par lesquels un secret peut sortir. Le point 5 concerne directement la conception du rapport, que le script `agent-sandbox run` n'a pas encore intégrée. Chacun de ces points devrait avoir son scénario dans `spike/observation/` avant de passer en CI.