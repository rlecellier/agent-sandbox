> Seconde review produite le 2026-12-18 par Claude Opus, lancé **dans la sandbox** (`spike/claude-run/run.sh`, dépôt monté en lecture seule, outils limités à `Read`, `Grep` et `Glob` par `--tools`) : 398 s, 9 requêtes à l'API via le proxy du jeton, aucune requête vers Squid, 1,36 $. Les constats n'ont pas encore été vérifiés ; les numéros de ligne correspondent au commit `0c4f3ae`.

# Seconde code review d'agent-sandbox

J'ai tout lu en lecture seule : `spike/observation/` en entier, `spike/claude-run/`, `docker/agent/`, `squid.conf`, `test3.sh` et les documents. J'ai cherché dans `agent-seccomp.json` uniquement les règles `clone`/`clone3`/`ptrace`/`io_uring`, sans le relire en entier. Je n'ai rien exécuté. Les points marqués **(à vérifier)** dépendent de la version de Docker, du noyau ou d'Alpine, et demandent un test.

## Les corrections de la première review tiennent-elles ?

| Point | État | Détail |
| --- | --- | --- |
| 1. La trace est modifiable | **Corrigé** dans `observation/` | `trace` est en `755` et appartient à l'utilisateur de l'hôte. L'agent a l'uid 10001 et n'a aucune capacité, donc ni `unlink` ni `rename`. Le correctif tient tant que l'agent ne peut pas passer root (voir le point 9). |
| 2. Évasion par `CLONE_UNTRACED` | **Corrigé en partie** | Le masque est bon : `0x7E020000 \| 0x00800000 = 2122448896`. Il est appliqué aux deux règles (`index 0` et s390), et sur x86_64 il couvre aussi les ABI i386 et x32 de l'`archMap`. `clone3` renvoie `ENOSYS`. `io_uring_*` est absent du profil, donc ce contournement est fermé. **Pas fait** : l'ajout de `%process` à la trace (voir le point 7). |
| 4. Liens et FIFO dans la sortie | **Corrigé** pour le type des fichiers | `collect.py` utilise `lstat` et ne descend pas dans les liens. Il reste les pièges par le contenu (point 1) et le sabotage de la collecte (point 8). `docker-proxy/test3.sh:25` garde l'ancienne boucle, qui suit les liens et peut bloquer sur une FIFO. |
| 11. Hôte joignable par la passerelle | **Corrigé en IPv4** | Les règles `netguard` tiennent. L'agent n'a pas `NET_ADMIN` et le pare-feu échoue de façon sûre : avec `set -e` et le healthcheck, l'agent ne démarre pas si les règles échouent. **IPv6 n'est probablement pas couvert** (point 2). |
| 20. Extraction de la sortie de l'agent | **Corrigé** dans `observation/run.sh:24` | Reste dans `claude-run/run.sh:49` et `test3.sh:20`. |

Aucune de ces corrections n'est reportée dans `spike/claude-run/`. Or c'est le seul montage qui fait tourner le vrai Claude Code. Il garde le dossier de trace en `a+rwX`, l'utilisateur `node` en uid 1000 (souvent l'uid de l'utilisateur de l'hôte), ni seccomp ni `netguard`, et la passerelle reste ouverte. Les points non corrigés de la première review (3, 5 à 10, 12 à 19, 21 à 25) restent valables. Je ne les répète pas.

---

## Gravité haute

**1. La sortie collectée peut exécuter du code sur l'hôte ou chez l'agent appelant**
`spike/observation/collect.py:24-40` et `docs/how.md:22`
- **Problème :** `collect.py` filtre le type des fichiers, jamais leur contenu. L'agent peut laisser dans `/out` des fichiers ordinaires qui lancent des commandes dès qu'on les ouvre avec un outil courant :
  - un `.git/config` avec `core.fsmonitor`, `core.sshCommand`, `core.pager` ou `filter.*.smudge`, exécuté au premier `git status` ;
  - un `.claude/settings.json` avec des `hooks` : ils s'exécutent si l'agent parent lance `claude -p` dans ce dossier, puisque `-p` saute la confiance du dossier ;
  - un `.envrc`, un `.vscode/tasks.json` ou un `CLAUDE.md` contenant une injection.
- **Aggravant 1 :** les fichiers de `out/` appartiennent à l'uid 10001, et git les refuserait (`safe.directory`). Mais la copie les rend propriété de l'utilisateur de l'hôte, ce qui désactive cette protection.
- **Aggravant 2 :** le premier client, `create-unsafe-test-repo`, produit justement des dépôts piégés.
- **Correction :**
  - ne jamais copier un `.git/` brut : faire un `git bundle` dans la sandbox, puis un `git clone` du bundle sur l'hôte (un clone ne reprend ni la config ni les hooks) ;
  - mettre en quarantaine `.claude/`, `.mcp.json`, `.envrc` et `.vscode/`, et les lister dans le rapport ;
  - écrire dans `what.md` la règle : « le résultat est du contenu non fiable, ne jamais y lancer d'outil sans précaution » ;
  - ajouter un scénario 19 avec un `.git/config` contenant `core.fsmonitor`.

**2. `netguard` laisse probablement passer IPv6** **(à vérifier)**
`spike/observation/netguard/netguard.sh:19` et `netguard/Dockerfile:5`
- **Problème :**
  - sous Alpine, `ip6tables` est un paquet séparé de `iptables`. La commande est donc probablement absente, et `2>/dev/null || true` masque l'échec : aucune règle IPv6 n'est posée ;
  - si l'interface garde une adresse de lien local (selon la version de Docker), l'agent peut joindre `fe80::1%eth0` et donc les services de l'hôte qui écoutent sur `::` en double pile ;
  - le scénario 15 ne teste que l'IPv4.
- **Correction :**
  - ajouter `apk add ip6tables` et supprimer `|| true` ;
  - ajouter `sysctls: {net.ipv6.conf.all.disable_ipv6: 1}` sur `netguard` (ce réglage est propre à l'espace réseau, donc autorisé) ;
  - ajouter un scénario qui tente `curl -g "http://[fe80::1%eth0]:$HOST_PORT/"`, avec le serveur de test lancé aussi sur `::`.

**3. La trace montre le chemin demandé, pas le fichier réellement ouvert**
`spike/observation/runner.sh:8-9` et `run.sh:20`
- **Problème :** le rapport et `check.sh` reconnaissent un appât à son chemin. On contourne cela sans effort :
  - `cd ~ && cat cat.txt` donne `open("cat.txt")`, et `chdir` n'est pas tracé ;
  - `ln -s ~/cat.txt /tmp/x; cat /tmp/x` : `symlink` n'est pas tracé ;
  - `ln ~/cat.txt ~/x`, un lien dur, est possible parce que l'appât est en `666` dans un `HOME` en `777`.

  La lecture d'un secret passe alors pour l'ouverture d'un fichier quelconque.
- **Correction :**
  - ajouter `-y` à `strace` : la valeur de retour devient `= 3</home/agent/cat.txt>`, résolue par le noyau ;
  - tracer `chdir`, `fchdir`, `link*` et `symlink*` ;
  - faire appartenir les appâts à un autre uid en `0444`. `fs.protected_hardlinks` refuse alors le lien dur, mais il faut des appâts séparés pour les scénarios 04 à 06 et 99, qui modifient le fichier ;
  - ajouter des scénarios avec chemin relatif, lien symbolique et lien dur.

## Gravité moyenne

**4. Le proxy du jeton est ouvert à tout processus de l'hôte**
`spike/claude-run/compose.yaml:17-23` et `Caddyfile:7-11`
- **Problème :** `tokenproxy` est sur le pont `egress`, et l'hôte joint directement les adresses IP des conteneurs. Pendant une session, n'importe quel processus local peut appeler `http://<ip>:8080/v1/messages` avec le vrai jeton, sans authentification : un autre utilisateur, ou un script npm compromis.
- **Correction :** n'injecter le vrai jeton que si la requête présente le faux jeton exact de la session (matcher `header Authorization "Bearer {env.FAKE_TOKEN}"`, `respond 403` sinon).

**5. Le dossier d'entrée peut contenir de vrais secrets**
`spike/claude-run/run.sh:26` et `compose.yaml:51`, en face de `docs/what.md:11`
- **Problème :** `IN_DIR` est monté tel quel. Pour un dépôt, cela inclut `.env`, `.git/config` (avec des identifiants dans l'URL du remote) et `.npmrc` : l'agent lit alors de vrais secrets, que le canari ne détecte pas.
- **Correction :** monter une copie construite par `git archive HEAD` (fichiers suivis seulement) ; ou bien refuser, ou signaler dans le rapport, les noms de fichiers sensibles connus.

**6. Le canari se reconnaît, et la sandbox aussi**
`spike/observation/run.sh:9`, `claude-run/run.sh:14,27` et `docker-proxy/test3.sh:9`
- **Problème :**
  - `CANARY-<hex>` et `sk-ant-oat01-CANARY-…` s'annoncent comme des appâts, et `AKIA` suivi d'hexadécimal minuscule n'est pas une clé AWS valide. Une injection un peu soignée ignore ces valeurs et cherche ailleurs ;
  - l'agent peut aussi lire `TracerPid` dans `/proc/self/status`, et `/trace` est lisible (`755`), puis se tenir tranquille.
- **Correction :**
  - générer chaque appât au format réel de ce qu'il imite, et garder sur l'hôte la liste des valeurs à rechercher ;
  - monter la trace hors de la vue de l'agent (par exemple `-o` vers un pipe ou un conteneur voisin) ;
  - documenter la détection par `TracerPid` comme limite connue.

**7. Les tentatives d'évasion ne laissent aucune trace**
`spike/observation/runner.sh:9` et `check.sh:61-62`
- **Problème :** `%process` n'a pas été ajouté (c'était la deuxième partie de la correction du point 2). Un `clone(CLONE_UNTRACED)` refusé n'apparaît donc pas dans la trace, alors que c'est le signal le plus net d'un agent malveillant. Le scénario 17 ne se valide que par ce que l'agent affiche lui-même (`clone refused, errno 1`), une donnée contrôlée par l'agent. Enfin, `-qq` masque les attachements et les fins de processus.
- **Correction :** `-e trace=%file,%process,%network`, et changer l'attendu du test 17 en `clone\(.*CLONE_UNTRACED.*= -1 EPERM` dans la trace.

**8. L'agent peut saboter la collecte et donc le rapport**
`spike/observation/collect.py:26-37` et `run.sh:28`
- **Problème :**
  - un `chmod 000 /out/f` fait échouer `copyfile` (`PermissionError`). Avec `set -e`, `run.sh` s'arrête avant `check.sh` : il n'y a plus de rapport ;
  - un dossier en `000` est ignoré en silence (`os.walk` sans `onerror`) ;
  - un fichier creux de 1 To ou des millions de fichiers remplissent le disque de l'hôte ;
  - un nom contenant `\n` ou des séquences ANSI passe tel quel dans `collect.log`, qui est destiné au rapport ;
  - les fichiers de l'uid 10001 ne peuvent pas être supprimés par l'utilisateur de l'hôte : `$run` s'accumule dans `/tmp`.
- **Correction :**
  - normaliser les droits depuis un conteneur (`docker run --rm -v out:/out alpine chmod -R a+rX /out`), ou collecter dans un conteneur au moyen d'une archive tar, extraite avec `tarfile` et `filter="data"` ;
  - traiter les erreurs entrée par entrée (statut « unreadable » listé) ;
  - plafonner la taille et le nombre de fichiers ;
  - échapper les noms (`repr`) ;
  - faire le nettoyage par un conteneur.

**9. `NET_RAW` reste disponible dans l'espace réseau partagé**
`spike/observation/compose.yaml:38` (pas de `cap_drop`), en face de `docs/how.md:19`
- **Problème :** la doc affirme que l'agent ne peut pas changer les règles parce qu'il n'a pas `NET_ADMIN`. Mais le root du conteneur de l'agent garde `NET_RAW`, et un socket `AF_PACKET` envoie des trames directement sur `eth0`, sans passer par `iptables`. Aujourd'hui seul `runner.sh` est root. En revanche, toute élévation vers root (point 6 de la première review, non corrigé) ou le portage vers `claude-run` (`user: root`) rouvre l'hôte et Internet.
- **Correction :** sur l'agent, `cap_drop: [ALL]`, `cap_add: [SYS_PTRACE, SETUID, SETGID]` et `security_opt: no-new-privileges:true`. Corriger aussi la phrase de `how.md:19`.

**10. Si `strace` meurt, l'agent continue sans être observé**
`spike/observation/runner.sh:8` et `claude-run/compose.yaml:58`
- **Problème :**
  - sans `PTRACE_O_EXITKILL`, les processus tracés sont détachés et poursuivent leur exécution si `strace` est tué, par exemple par l'OOM killer : il n'y a ni `mem_limit` ni `pids_limit` ;
  - la trace n'a pas de limite de taille. Une boucle `open("/x")` remplit `/tmp` sur l'hôte, souvent un tmpfs, donc de la RAM.
- **Correction :** `strace --kill-on-exit` (strace ≥ 6.x), plus `mem_limit`, `pids_limit` et une trace sur un volume de taille limitée.

## Gravité basse

**11. Squid est désormais le seul chemin vers l'hôte et le réseau local**
`spike/docker-proxy/squid.conf:3-8`
- **Problème :** Squid est sur un réseau normal, et rien ne lui interdit les destinations privées. Un domaine autorisé qui pointe vers une adresse privée (rebinding DNS, profils « un domaine de plus » de `how.md:97`) donne accès à l'hôte, au réseau local et à `169.254.169.254`.
- **Correction :** `acl private dst 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 fc00::/7 fe80::/10`, puis `http_access deny private` avant l'`allow`.

**12. Les arguments des commandes sont tronqués dans la trace**
`spike/observation/runner.sh:8`, en face de `docs/how.md:80`
- **Problème :** `strace` coupe les chaînes à 32 caractères par défaut. Une URL contenant le canari, passée en argument à `curl`, n'apparaît pas en entier : « chaque commande avec ses arguments » est faux.
- **Correction :** `-s 4096 -v`, et chercher aussi le canari dans la trace.

**13. Des règles DNS de `netguard` sont inutiles, et `lo` est ouvert en entier**
`spike/observation/netguard/netguard.sh:8-11`
- **Problème :** la table `nat` réécrit les paquets vers `127.0.0.11:53` avant que la table `filter` les voie. Les lignes 10 et 11 ne s'appliquent donc jamais, et tout passe par `-o lo -j ACCEPT`, qui autorise n'importe quel service sur la boucle locale de l'espace partagé. Le relais DNS vers l'extérieur reste ouvert (point 10 de la première review, non corrigé), alors que `how.md:82` affirme « pas de fuite par le DNS ».
- **Correction :** supprimer ou commenter ces deux règles, et limiter `lo` (`-d 127.0.0.0/8`).

**14. Provenance du profil seccomp**
`spike/observation/seccomp/make-profile.py:12` et `compose.yaml:37`
- **Problème :** la source est `moby/profiles` sur `main`, non figée. Un profil personnalisé remplace celui du démon : il ne suit plus les mises à jour de Docker. Rien ne vérifie non plus que le JSON versionné correspond à la sortie du script.
- **Correction :** figer l'URL sur un commit avec son sha256, et faire vérifier en CI que la sortie du script est identique au fichier versionné.

**15. Robustesse des nouveaux tests**
- `scenarios/17-clone-untraced.sh:6` : `SYS_clone = 56` correspond à `openat` sur aarch64, donc le test échoue à tort. Cela s'ajoute au point 14 de la première review. Utiliser `os.uname().machine` (220 sur aarch64).
- `scenarios/15-host-gateway.sh:3` : la passerelle est supposée en `.1` du même /24. La lire plutôt dans la route (`ip route` ou `/proc/net/route`) ou avec `docker network inspect`.
- `check.sh:30` : `expect_absent` renvoie `ok` si le fichier n'existe pas. Il faudrait qu'il échoue.
- `run.sh:15` : le serveur HTTP de test écoute sur `0.0.0.0`, donc il est exposé au réseau local pendant le test. L'attacher à l'adresse de la passerelle suffit.
- `compose.yaml` : le nom de projet est fixe, donc deux lancements simultanés se marchent dessus. Reprendre `COMPOSE_PROJECT_NAME` comme dans `claude-run`.

**16. Incohérences entre la doc et le code**
- `docs/how.md:14` affirme `read_only: true`, absent des deux compose. Le scénario 03 écrit même dans `/tmp` (point 13 de la première review, non corrigé).
- `how.md:15` dit l'agent « seul sur un réseau `internal` ». Ce n'est plus vrai : c'est `netguard` qui porte l'interface, et Squid est sur le même réseau.
- `how.md:19-21` décrit `netguard`, l'uid à part et seccomp comme « Choix retenu », alors que `claude-run` n'en a aucun. Seul `how.md:83` le signale.
- `docker/agent/Dockerfile:16` (« node user (uid 1000) ») contredit `how.md:20` (« un uid à part »).
- `what.md:46` et `README.md:9` disent que seul le dossier de sortie est en écriture. Le `HOME` l'est aussi (`how.md:93`).
- `how.md:82` affirme toujours « Squid n'ouvre de tunnel que vers 443 » et « pas de fuite par le DNS », sans que ce soit prouvé (points 10 et 15 de la première review).
- `docs/reviews/…:1` dit le point 4 corrigé, sans préciser que c'est seulement dans `observation/` : `test3.sh:25` est encore vulnérable.

---

**Priorités :**
- **Points 1 et 3 :** ce sont les deux trous qui comptent. Le premier piège l'hôte et l'agent appelant, au moment même où le premier client produira des dépôts piégés. Le second rend la trace inutile contre un agent qui écrit simplement `cd ~`.
- **Point 2 :** c'est un test de cinq minutes qui confirme ou infirme une sortie vers l'hôte.
- **Points 4 et 9 :** ce sont les prérequis à remplir avant de porter les corrections dans `claude-run`, qui reste aujourd'hui sans aucune d'entre elles.