# Yggdrasil NG Android

Fork d'[yggdrasil-android](https://github.com/yggdrasil-network/yggdrasil-android)
dont le cœur a été remplacé par le crate Rust **yggdrasil-ng** : le réseau
Yggdrasil est implanté dans `rust/mobile` (crate JNI `yggdrasil_mobile`), qui
s'appuie sur le sous-module `rust/yggdrasil-ng` (`rust/Cargo.toml`).

- Identifiant de l'application : `eu.neilalexander.yggdrasilng` (`app/build.gradle`).
- Espace de noms Android : `eu.neilalexander.yggdrasil` (`app/build.gradle`).
- L'interface graphique et les services Android restent en Kotlin dans
  `app/src/main/java/eu/neilalexander/yggdrasil/`.

## Construction

```sh
git submodule update --init
./scripts/build_ndk.sh                  # libyggdrasil_mobile.so, release, 4 ABI
./scripts/fetch_dhtdns.sh               # libdhtdns.so (arm64-v8a, x86_64)
./gradlew assembleDebug
```

- `./scripts/build_ndk.sh` (`scripts/build_ndk.sh`) compile
  `yggdrasil_mobile` en release pour `arm64-v8a`, `armeabi-v7a`, `x86` et
  `x86_64` via `cargo ndk`. `PROFILE=dev ./scripts/build_ndk.sh` fait un build
  plus rapide (sans `--release`), utile en validation.
- `./scripts/fetch_dhtdns.sh` (`scripts/fetch_dhtdns.sh`) construit le
  binaire dhtdns avec nix (`nix build "$DHTDNS#static-aarch64"` et
  `nix build "$DHTDNS#static"`) et l'installe sous le nom `libdhtdns.so` dans
  `app/src/main/jniLibs/`. Il exige nix et le dépôt dhtdns ; celui-ci est
  cherché par défaut dans `~/programmes/net/dhtdns` (surchargeable via la
  variable d'environnement `DHTDNS`), doit être sur la branche `main` et
  exposer les cibles `static` et `static-aarch64` (`flake.nix`).
- `./gradlew assembleDebug` assemble l'APK de débogage ; les bibliothèques
  natives des étapes précédentes sont empaquetées depuis `jniLibs`.

## Tests

```sh
cd rust && cargo test -p yggdrasil_mobile
```

Les tests unitaires (analyse d'adresses, parse/build UDP/IPv6, extraction de
QNAME, correspondance de zone, SOCKS, passerelle UDP, etc.) sont dans les
modules de `rust/mobile/src/`.

## Mode VPN

Le mode VPN installe un TUN et un relais DNS local
(`rust/mobile/src/dns_relay.rs`). Android ne pouvant pas se lier au port 53,
le relais s'annonce comme serveur DNS du VPN à l'adresse `<sous-réseau>::53`
(segment `/64` du nœud, donc dans `200::/7` et routé par le TUN) :

- les noms de la zone configurée sont envoyés à dhtdns (`[::1]:8053`) ;
- les autres noms sont envoyés aux serveurs DNS configurés dans
  l'application, ou à ceux du réseau sous-jacent (`DhtdnsManager.kt`,
  `upstreamServers`).

L'écran dhtdns (`app/src/main/java/eu/neilalexander/yggdrasil/DhtdnsActivity.kt`)
affiche cette adresse de relais. Pour les outils qui n'utilisent pas le
résolveur d'Android (par exemple `dig` dans Termux), il faut ajouter
`nameserver <adresse>` dans `$PREFIX/etc/resolv.conf`.

Pour tester, `ping6` est nécessaire : le `ping` fourni par Android est limité à
IPv4 et ne peut pas joindre les adresses `200::/7`.

## Mode SOCKS

En mode SOCKS, l'application n'installe pas de VPN et sert de proxy SOCKS5
local (`rust/mobile/src/socks.rs`, `netstack.rs`, `udpgw.rs`) :

- proxy SOCKS5 sur `127.0.0.1:<port>` (port par défaut `1080`,
  `SocksProxyService.kt`), avec `CONNECT` et `UDP ASSOCIATE` ;
- destination `200::/7` → maillage via le netstack, tout le reste → sortie
  Internet directe ;
- les noms de la zone (par défaut `y`) sont résolus par dhtdns, y compris pour
  `CONNECT` par nom ;
- passerelle UDP dhtdns sur `[::1]:5355` (`DhtdnsManager.DHTDNS_GATEWAY`) ;
- écouteur DNS local sur `127.0.0.1:5553`, utilisé comme « DNS Proxy » par le
  VPN qui héberge l'application (`DhtdnsManager.SOCKS_DNS_LISTEN`). Le port
  `5553` est choisi volontairement à la place de `5353`, réservé au mDNS du
  système.

Configuration éprouvée avec RethinkDNS :

- Proxy SOCKS5 : `127.0.0.1:1080` ;
- DNS → Autres DNS → DNS Proxy : `127.0.0.1:5553`, **sans** application
  associée, plus « Ne jamais utiliser de proxy pour le DNS » ;
- exclure l'application Yggdrasil du tunnel de Rethink.

L'ICMP (donc `ping`/`ping6`) ne passe pas par SOCKS.

## dhtdns

dhtdns est un service DNS pair-à-pair qui résout les noms d'une zone dans le
maillage Yggdrasil. Il s'active dans **Paramètres → dhtdns** (interrupteur, nom
d'hôte, zone, PSK, pairs). Le binaire est empaqueté sous le nom
`libdhtdns.so` (seulement pour `arm64-v8a` et `x86_64` ; l'option est
indisponible sur les autres ABI). Il est lancé et arrêté comme sous-processus
de l'application par
`app/src/main/java/eu/neilalexander/yggdrasil/DhtdnsManager.kt` ; un fichier
`config.toml` lui est écrit à chaque démarrage.

## Licence

MIT (voir `LICENSE`), comme yggdrasil-android dont ce projet dérive.
Le sous-module `rust/yggdrasil-ng` reste sous MPL-2.0 ; ses sources
sont sur https://github.com/Revertron/Yggdrasil-ng.
