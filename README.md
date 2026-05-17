# net-watchdog

Surveille la qualité de la connexion réseau (lien wifi ou ethernet auto-détecté, LAN gateway, internet, DNS, Tailscale daemon, Tailscale peer) à intervalle régulier. Logue dans un fichier rotaté quotidiennement, avec rétention 7 jours.

Le **dashboard** terminal lit ces logs et affiche un timeline coloré sur 24h glissantes (par défaut) avec sparklines, en s'adaptant au type de lien détecté.

## Pourquoi

Mes sessions SSH se déconnectaient régulièrement. Plutôt que de subir, autant mesurer : où ça lâche ? Le wifi-répéteur ? Le DNS ? Tailscale ? La box ?

## Architecture

```
net-watchdog.sh         (service systemd user, en continu)
       ↓
~/.local/share/net-watchdog/logs/watchdog.log
       ↑
net-watchdog-dash.py    (lancé à la demande pour visualiser)
```

## Auto-détection du lien

À chaque sample, le watcher détecte l'interface utilisée pour la route par défaut :
- Si elle est wireless (présence de `/sys/class/net/<iface>/wireless`), on logue `link_type=wifi` + SSID, BSSID, signal, rate
- Sinon, on logue `link_type=eth` + état du lien et vitesse négociée

Le dashboard adapte sa première section en conséquence (signal dBm + détection de roams pour wifi, état + speed pour eth).

## Installation (Debian fraîche)

1. Cloner le repo :
   ```
   git clone https://github.com/<USER>/net-watchdog.git ~/net-watchdog
   ```
2. Installer les dépendances : `tailscale`, `iwconfig` (paquet `wireless-tools`), `iproute2`, `iputils-ping`.
3. Configurer le peer Tailscale à pinger (obligatoire) — soit via `systemctl --user edit --force --full net-watchdog.service` en ajoutant `Environment=TS_PEER=100.x.y.z` dans `[Service]`, soit en créant `~/.config/net-watchdog.env` et en y mettant `TS_PEER=100.x.y.z` (puis ajouter `EnvironmentFile=%h/.config/net-watchdog.env` à l'unité).
4. Symlinker l'unité systemd et activer :
   ```
   mkdir -p ~/.config/systemd/user
   ln -s ~/net-watchdog/systemd/net-watchdog.service ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable --now net-watchdog
   ```
5. Pour que le service tourne même quand l'utilisateur n'est pas loggé :
   ```
   sudo loginctl enable-linger <USERNAME>
   ```
6. Ajouter un alias dans `~/.bashrc` pour lancer le dashboard facilement :
   ```
   alias nwd='~/net-watchdog/net-watchdog-dash.py'
   ```

## Usage

```
nwd                # dashboard live, fenêtre 24h, refresh 5s
nwd --hours 6      # fenêtre 6h
nwd --hours 1      # fenêtre 1h (utile pour debug en direct)
nwd --once         # rendu unique (utile avec watch -c)
```

## Vérifier l'état du service

```
systemctl --user status net-watchdog
journalctl --user -u net-watchdog -f
tail -f ~/.local/share/net-watchdog/logs/watchdog.log
```

## Configuration

Variables d'environnement :

- `INTERVAL` (default `5`) : intervalle entre samples en secondes
- `TS_PEER` (**requis**) : adresse Tailscale d'un peer à pinger. Idéalement un peer always-up (VPS).
- `LOGDIR` (default `~/.local/share/net-watchdog/logs`) : dossier des logs

## Format des logs

Wifi :
```
2026-05-05T13:00:00+0200 iface=wlp2s0 link_type=wifi ssid=<MyWifi> bssid=02:00:00:00:00:00 sig=-36 rate=866.7 gw=192.168.1.1 gw_ms=2.4 inet_ms=10.6 dns_ms=4 ts=UP ts_peer_ms=42
```

Ethernet :
```
2026-05-05T13:00:00+0200 iface=enp0s25 link_type=eth link=up speed=1000 gw=192.168.1.1 gw_ms=1.2 inet_ms=8.5 dns_ms=3 ts=UP ts_peer_ms=42
```

Les valeurs `TIMEOUT`, `FAIL`, `NA`, `NO_ROUTE`, `UNREACHABLE`, `DOWN`, `-` indiquent un échec sur cette mesure.

## Performance

Le dashboard utilise une lecture incrémentale du log (tail-follow) et un cache des agrégations lourdes recalculées tous les 10s par défaut. Consommation typique sur Core M de 2015 : <1% CPU.

## Composante web

En complément du dashboard terminal, net-watchdog ship une composante web (`web/`) qui sert :

- une **page dashboard live** à un sous-domaine au choix (tailnet-only dans le déploiement de référence), avec layouts dense + tuiles togglables et switcher de fenêtre 1h / 6h / 24h / 7d
- un **widget HTML intégrable** (`widget.html`) consommable par n'importe quel portail
- une **API JSON** (`status.json`) canonique, alimente le poll JS de la page et tout intégrateur externe (Home Assistant, dashboard maison, etc.)

Cf. [`web/README.md`](web/README.md) pour l'install + intégration.

```
net-watchdog.sh               (watcher, écrit le log)
       ↓
~/.local/share/net-watchdog/logs/watchdog.log + *.gz
       ↑                                   ↑
net-watchdog-dash.py                  web/build.py    (systemd timer 30s)
(TUI sur SSH)                              ↓
                          /srv/static-apps/_netwatch/{index.html, widget.html, status.json}
                                ↓
                          Caddy → netwatch.<domain>  (tailnet-only)
                                  ↓
                          browser polls /status.json toutes 30s
```

## Logs

Le dossier `logs/` n'est pas tracké par git. Pense à le sauvegarder selon ta stratégie de backup (restic, borgbackup, etc.).

## Licence

MIT — cf. `LICENSE`.
