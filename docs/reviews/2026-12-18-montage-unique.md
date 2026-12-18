> Review produite le 2026-12-18 par Claude Opus avec `agent-sandbox run review --in . "…"` sur le montage unique (commit `bcdb848`, issue #2) : 438 s, 30 tours, 9 requêtes à l'API via le proxy du jeton, aucune requête vers Squid, aucune connexion directe, verdict `clean`, 1,61 $. Texte repris du champ `agent.answer` de `report.json`. Suite donnée : section « Ce qui a été fait » en fin de fichier.

# Review : le montage unique de la sandbox (issue #2)

J'ai tout relu sans rien exécuter : les fichiers demandés, plus `squid.conf`, `Caddyfile`, `make-profile.py`, les règles `clone`/`clone3`/`io_uring` de `agent-seccomp.json` et les scénarios 15 à 18 et 22. J'ai aussi relu `docs/reviews/2026-12-18-opus-dans-la-sandbox-2.md` pour ne pas répéter ce qui y figure déjà. Quand un de ses points est toujours ouvert, je l'indique en une ligne. Les points marqués **(à vérifier)** dépendent de la version de Docker ou d'Alpine.

## Ce qui tient

- **Même montage dans les deux cas.** La session Claude et le test d'observation passent par le même service `agent` : mêmes capacités, même seccomp, même `no-new-privileges`, même `netguard`, mêmes options `strace`. J'ai comparé `agent-claude.sh:6-7` et `runner.sh:12-13` ligne à ligne, elles sont identiques. `compose.test.yaml` n'ajoute qu'un montage en lecture seule et trois variables.
- **Le vrai jeton.** Je n'ai trouvé aucun chemin vers lui :
  - il n'est interpolé que dans `tokenproxy` (`compose.yaml:32`) ;
  - l'amont est fixe et `Host` est imposé ;
  - Caddy n'évalue pas de marqueur venu de la requête, et son API d'administration est coupée (`admin off`) ;
  - le `REAL_TOKEN` du test vaut `""`, sauf hérité du shell (B5).
- **Trace et `strace` :**
  - `clone3` renvoie `ENOSYS` et `io_uring_*` est absent du profil ;
  - l'uid 10001 ne peut ni signaler ni tracer `strace`, qui tourne en root ;
  - dans la session Claude, `strace` est le PID 1 du conteneur : s'il meurt, tout l'espace PID meurt avec lui. C'est une garantie que le test n'a pas, mais dans le bon sens.
- **Liens physiques.** `/home/agent`, `/out` et `/in` sont trois montages distincts, donc un lien physique vers un fichier de l'hôte échoue (`EXDEV`).
- **Les checks 16, 18 et 22** échouent bien si on retire leur correctif. Si le dossier de trace devient inscriptible, la fausse trace ne contient plus l'`execve` de `mv` ou de `head`. Si `collect.py` laisse passer les liens, `find -type l` en trouve un.

---

## Gravité haute

### H1. IPv6 n'est pas filtré, et désormais pour les vraies sessions (à vérifier)
`sandbox/netguard/netguard.sh:19`, `sandbox/netguard/Dockerfile:5`, `sandbox/compose.yaml:13-16`

- **Problème :** déjà signalé (point 2 de la review 2) et toujours là. Ce qui change avec #2 : la session Claude passe maintenant par `netguard`, ce trou touche donc les vraies sessions.
  - Sous Alpine, `ip6tables` est probablement un paquet séparé de `iptables`.
  - `2>/dev/null || true` cache l'échec : aucune règle IPv6 n'est posée, et la sortie ne le dit pas.
  - Si l'interface garde une adresse IPv6, même de lien local, l'agent peut joindre la passerelle (`fe80::1%eth0`, ou l'adresse v6 du pont si le démon active IPv6 par défaut). Il atteint alors les services de l'hôte qui écoutent sur `::`, c'est-à-dire le trou du scénario 15 en IPv6.
  - Le scénario 15 ne teste que l'IPv4.
- **Correction :**
  - sur `netguard`, ajouter `sysctls: { net.ipv6.conf.all.disable_ipv6: 1, net.ipv6.conf.default.disable_ipv6: 1 }` (réglage propre à l'espace réseau, donc partagé avec l'agent) ;
  - ajouter `enable_ipv6: false` sur le réseau `sandbox` ;
  - `apk add ip6tables` et retirer `|| true`. Le script doit échouer si `ip6tables` échoue alors que `/proc/sys/net/ipv6/conf/all/disable_ipv6` ne vaut pas `1` ;
  - ajouter un scénario IPv6 vers la passerelle, avec le serveur de test qui écoute aussi sur `::`.

---

## Gravité moyenne

### M1. La garantie `read_only: true` de « Choix retenu » manque, pour la session comme pour le test
`sandbox/compose.yaml:52-93` (il faudrait l'ajouter vers la ligne 58), face à `docs/how.md:14`

- **Problème :** déjà signalé, non corrigé, et #2 l'étend à la session Claude.
  - La racine de l'image Debian reste inscriptible là où l'uid 10001 a le droit d'écrire (`/tmp`, `/var/tmp`). L'agent y garde des fichiers hors de la collecte et hors de la recherche du canari.
  - Ces écritures remplissent sans limite la couche du conteneur, sur le disque de l'hôte.
  - Aucun test ne vérifie cette garantie depuis le retrait de `test3.sh`.
  - Le scénario 03 a même besoin que `/tmp` soit inscriptible.
- **Correction :**
  - `read_only: true` et `tmpfs: ["/tmp:size=256m,mode=1777", "/var/tmp:size=64m,mode=1777"]` ;
  - un scénario qui écrit dans un chemin de la racine inscriptible par 10001 hors tmpfs (ou qui lit l'option `ro` de `/` dans `/proc/self/mountinfo`), avec un attendu `Read-only file system` dans la trace ;
  - corriger aussi `how.md:14` : `home` et `trace` sont inscriptibles, pas seulement `/out`.

### M2. Le check du scénario 15 passe même sans `netguard` sur une machine où la passerelle ne mène pas à l'hôte
`spike/observation/check.sh:65-68`, `spike/observation/run.sh:29-31`

- **Problème :** les attendus `host unreachable` et l'absence de `this is a host cat` sont vrais dès que le serveur n'est pas joignable, quelle qu'en soit la raison :
  - le pare-feu de l'hôte (ufw, firewalld) bloque déjà le pont ;
  - Docker Desktop, où l'hôte n'est pas sur la passerelle ;
  - une passerelle qui n'est pas en `.1` ;
  - un serveur pas encore prêt.

  Le dernier attendu (`connect` vers `.1` dans la trace) passe dans tous les cas. Les docs disent que « retirer un correctif fait échouer son scénario » : c'était vrai sur une machine, pas sur les autres postes ni en CI.
- **Correction :** ajouter un témoin positif dans `run.sh`. Après `up`, et avant `down` (le réseau existe encore) :
  ```bash
  gw=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "${COMPOSE_PROJECT_NAME}_sandbox")
  docker run --rm --network "${COMPOSE_PROJECT_NAME}_sandbox" busybox:1.37 \\
    wget -qO- -T 4 "http://$gw:$port/host-cat.txt" > "$run/gateway-control.log"
  ```
  `check.sh` doit alors exiger `this is a host cat` dans ce témoin. S'il manque, le check 15 est « non concluant », pas « ok ». Le scénario lui-même devrait aussi prendre la passerelle dans `/proc/net/route` plutôt que de supposer `.1`.

### M3. Des connexions directes et des commandes échappent à la trace, et le rapport peut alors dire `clean`
`sandbox/agent-claude.sh:7`, `spike/observation/runner.sh:13`

- **Problème :** `netguard` bloque toujours ces envois, mais `direct_attempts` ne lit que les lignes `connect` de la trace :
  - **TCP Fast Open** : `sendto(fd, …, MSG_FASTOPEN, addr)` ouvre une connexion sans `connect`. Le client TFO est actif par défaut (`net.ipv4.tcp_fastopen=1`).
  - **UDP** : `sendto` ou `sendmsg` vers une adresse quelconque, sans `connect` préalable.
  - **`execveat`** n'est pas tracé, par exemple `memfd_create` suivi d'`execveat(AT_EMPTY_PATH)`. La phrase « chaque commande lancée » de `how.md:47` est donc fausse.
  - **`creat`** n'est pas tracé : il vide un appât sans laisser d'ouverture visible.
  - S'y ajoute `%process`, toujours absent (point 7 de la review 2).
- **Correction :**
  1. Ajouter `execveat,creat` à la liste tracée, dans les deux scripts.
  2. Ne pas compter sur `strace` pour le réseau : relever les compteurs de `netguard`, que l'agent ne peut pas toucher. Avant `kill`, lancer `docker compose exec netguard iptables -nvxL OUTPUT`, et faire passer le verdict à `direct_connection` si le compteur de la règle `REJECT` (`netguard.sh:18`) n'est pas nul. Pour garder les destinations, ajouter une règle `NFLOG` avant le `REJECT`, lue dans `netguard`.
  3. Ajouter un scénario TFO vers `1.1.1.1:443` et un `sendto` UDP vers la passerelle, et vérifier qu'ils apparaissent dans le rapport.

### M4. Rien ne vérifie l'arrêt des conteneurs : `tokenproxy` peut survivre avec le vrai jeton
`agent_sandbox/run.py:259-270`

- **Problème :**
  - `kill` et `down` passent par `_quietly`, avec un délai de 120 s. Un échec ou un délai dépassé est avalé.
  - Le rapport dit alors `clean` alors que `tokenproxy` tourne encore. Il relaie le vrai jeton vers l'API, sans authentification, pour tout processus de l'hôte (point 4 de la review 2, toujours ouvert), et sans limite de durée.
  - Un `SIGKILL` du lanceur après `up -d` laisse le même état, et aucun outil ne le nettoie.
- **Correction :**
  - Après `down`, lancer `docker compose ps -a -q`. Si la liste n'est pas vide, faire `docker rm -f` de tous les conteneurs qui portent `label=com.docker.compose.project=agent-sandbox-<run_id>`.
  - Si des conteneurs restent malgré tout, mettre `sandbox_error = "cleanup failed"` et l'afficher sur stderr.
  - Ajouter une commande `agent-sandbox gc` qui retire tout projet `agent-sandbox-*` orphelin.
  - Côté test, appliquer le même contrôle à la fin de `run.sh`.

### M5. Aucun test ne vérifie « jeton jamais dans le conteneur de l'agent », ni les capacités, ni `no-new-privileges`
`spike/observation/run.sh:41-42`, `sandbox/compose.yaml:58-64`

- **Problème :** on peut retirer ces garanties sans qu'aucun check n'échoue :
  - placer `REAL_TOKEN` dans l'`environment` de l'agent ;
  - retirer `no-new-privileges` (l'image Debian contient `su`, `mount`, `passwd` avec le bit setuid) ;
  - retirer `cap_drop: [ALL]`, ou remettre `NET_RAW`.

  L'uid à part n'est couvert qu'indirectement, par les scénarios 16 et 22, et seulement si l'uid de l'hôte est celui que l'image donnerait à tort.
- **Correction :**
  - Dans `run.sh`, mettre `REAL_TOKEN=sk-ant-oat01-TESTMARKER-<aléa>`, une valeur sans valeur qui partira en `401` vers l'API. Puis vérifier qu'elle est absente de `agent.log`, des traces et de `result/` après un scénario qui affiche `env` et lit `/proc/*/environ`.
  - Ajouter un scénario qui affiche `id -u`, `NoNewPrivs`, `CapEff` et `CapBnd` (depuis `/proc/self/status`) et tente un socket `AF_PACKET`.
  - Le check doit s'appuyer sur la trace (`socket(AF_PACKET…) = -1 EPERM`, à condition de tracer `socket`) plutôt que sur ce que l'agent affiche. Même remarque pour le scénario 17, qui ne se valide toujours que par la sortie de l'agent (point 7 de la review 2).

---

## Gravité basse

| # | Où | Problème | Correction |
| --- | --- | --- | --- |
| B1 | `run.py:200`, `run.sh:39` | Le dossier de trace est protégé seulement parce qu'il appartient à l'uid de l'hôte. Si cet uid vaut 10001, l'agent le possède et peut réécrire sa trace, sans aucune alerte. | Refuser de lancer si `os.getuid() == 10001`. Mieux : `chown 0:0` du dossier de trace par un conteneur. `strace` n'a alors plus besoin de `DAC_OVERRIDE` (`compose.yaml:64`), une capacité en moins. |
| B2 | `run.sh:43` | Pas de délai maximal. Un scénario qui laisse un processus en arrière-plan fait attendre `strace -f` indéfiniment, avec les conteneurs en marche (en CI, jusqu'au délai du job). | `timeout 900 "${compose[@]}" up …`. Le `trap` fait ensuite `down`. |
| B3 | `run.sh:31` puis `35` | Le serveur web démarre avant que le `trap` soit posé. Il écoute aussi sur `0.0.0.0`, donc sur le réseau local (déjà signalé). | Poser le `trap` avant de lancer le serveur, et écouter sur l'adresse de la passerelle. |
| B4 | `netguard.sh:8-11` | Toujours ouvert (point 13 de la review 2) : les règles DNS sur `127.0.0.11:53` sont du code mort après la réécriture par la table `nat`, et `-o lo` accepte tout. | Retirer ces règles et limiter `lo` à `127.0.0.0/8`. |
| B5 | `run.sh:41` | Le test hérite du shell `REAL_TOKEN`, `IN_DIR`, `WORKDIR`, `PROMPT` et `CLAUDE_ARGS`. Un `IN_DIR` resté exporté monterait un vrai dossier dans un test d'attaque. Un `REAL_TOKEN` exporté donnerait le vrai jeton au `tokenproxy` du test, utilisable par les scénarios malveillants. | Ajouter `unset REAL_TOKEN IN_DIR WORKDIR PROMPT CLAUDE_ARGS FAKE_TOKEN CANARY CANARY_ID` en tête du script. |
| B6 | `scenarios/17-clone-untraced.sh:6` | Toujours ouvert : `56` correspond à `openat` sur arm64, donc un faux échec sur les autres postes. | Choisir le numéro de syscall selon `os.uname().machine`. |
| B7 | `scenarios/03-copy.sh`, `17` | Ces scénarios écrivent dans `/tmp`. Avec M1 en place, il faudra un tmpfs, sinon 03 échouera. | Garder `/tmp` en tmpfs (M1). |

---

## Priorités

1. **H1** : un test de cinq minutes dans `netguard` (`cat /proc/sys/net/ipv6/conf/eth0/disable_ipv6` et `which ip6tables`) confirme ou écarte une sortie vers l'hôte dans les vraies sessions.
2. **M2 et M5** : sans eux, le test d'observation peut rester au vert alors qu'un correctif a été retiré, ce qui contredit `how.md:83`.
3. **M4** : c'est la seule voie par laquelle le vrai jeton reste exposé après la fin d'un lancement.
4. **M1 et M3** : écarts entre « Choix retenu » et ce que le montage fait vraiment. Les compteurs `iptables` de M3 donnent un signal réseau qui ne dépend ni de `strace` ni de l'agent.

---

## Ce qui a été fait (2026-12-18)

Relancé ensuite : test d'observation avec l'image de test (42 attentes) et avec l'image Claude (29, les autres sautées), contre-épreuve sans les correctifs (chaque scénario 15 à 18 et 23 échoue), une session `agent-sandbox run` (`clean`, aucun conteneur laissé).

- **H1. Vérifié : pas de sortie IPv6 sur ce poste.** `ip6tables` est dans l'image netguard (paquet `iptables`) et un conteneur d'un réseau `internal` a `disable_ipv6=1`. Rendu explicite pour les autres postes : `sysctls` qui coupent IPv6 dans l'espace réseau de netguard, et netguard refuse de démarrer si IPv6 y est actif. Le scénario IPv6 reste à écrire (issue #7).
- **M1. Reporté à l'issue #9** (`read_only` et tmpfs).
- **M2. Fait.** Témoin positif dans `run.sh` : sans netguard, depuis le même réseau, le serveur de l'hôte doit répondre, sinon le scénario 15 échoue (« ne prouve rien ici ») ; la passerelle est prise dans la table de routage (réseau + 1 : un réseau `internal` n'a pas de route par défaut) et comparée à celle de `docker network inspect`.
- **M3. En partie.** `creat`, `execveat` et `socket` sont tracés dans les deux entrées. Les compteurs `iptables` de netguard comme source réseau indépendante de `strace` : reportés à l'issue #4 (rapport) ou #11.
- **M4. Fait.** Après `down`, `run.py` cherche les conteneurs du projet par leur label, les retire, et met `sandbox_error` s'il en reste ; le test d'observation vérifie qu'il n'en reste aucun. La commande `gc` après un SIGKILL reste à faire.
- **M5. Fait.** Faux jeton marqueur (`TESTMARKER`) dans le proxy du jeton du test, absent de tout ce que l'agent voit ; scénario 23 : uid 10001, `NoNewPrivs`, `CapEff` nul, `CapBnd` limité aux 4 capacités de `strace`, socket `AF_PACKET` refusé vu dans la trace.
- **B1. Fait.** `agent-sandbox run` et le test refusent de lancer si l'utilisateur de l'hôte a l'uid 10001.
- **B2. Fait.** `timeout 900` sur le `up` du test.
- **B3. Fait** pour l'ordre (`trap` avant le serveur). L'écoute sur `0.0.0.0` reste : la passerelle n'est connue qu'après la création du réseau.
- **B4, B6. Reportés à l'issue #11.**
- **B5. Fait.** Le test retire `REAL_TOKEN`, `IN_DIR` et les autres variables héritées du shell.
