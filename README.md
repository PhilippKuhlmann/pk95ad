# PK95 AD

Ein Active-Directory-Domänencontroller (Samba 4.22) für Heimnetz und kleine Firmen: Windows-Rechner treten der
Domäne bei, Benutzer melden sich zentral an, Gruppenrichtlinien verteilen Einstellungen, Laufwerke, Drucker und
Verknüpfungen.

Teil von PK95 – läuft eigenständig oder unter [PK95 Core](https://github.com/PhilippKuhlmann/pk95core).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/users-dark.png">
  <img alt="PK95 AD: Benutzer der Domäne in PK95 Core" src="docs/screenshots/users-light.png">
</picture>

## Funktionen

- Eigene Windows-Domäne in wenigen Minuten: ein Assistent richtet Realm, Domänencontroller und Administrator ein.
- Benutzer anlegen, sperren, entsperren, Kennwörter setzen (auch „muss beim nächsten Anmelden ändern“), Ablaufdatum,
  Basisordner und Anmeldeskript.
- Gruppen (Sicherheit und Verteiler, global, lokal, universell) mit verschachtelten Mitgliedern; integrierte Gruppen
  sind geschützt.
- Organisationseinheiten als Baum, Objekte verschieben, Computer der Domäne verwalten.
- Gruppenrichtlinien wie in der Windows-GPMC: Bildschirmsperre, Firewall, Defender, Remotedesktop, Windows Update,
  Energie, Edge, OneDrive und mehr – dazu Netzlaufwerke, Drucker, Verknüpfungen und lokale Gruppen, gezielt für
  einzelne Sicherheitsgruppen.
- DNS der AD-Zone pflegen, Kennwortrichtlinie und Kontosperre einstellen, Datenbankprüfung auf Knopfdruck.
- Zeit für die Domänenmitglieder (signiertes NTP) mit Warnung, wenn die Uhr des Hosts abweicht.
- Läuft im unprivilegierten Proxmox-LXC; Benachrichtigungen bei Kontosperren und Ausfällen über PK95 Core.

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/gpo-dark.png">
  <img alt="PK95 AD: Gruppenrichtlinien mit Verknüpfungen" src="docs/screenshots/gpo-light.png">
</picture>

Gruppenrichtlinien mit ihren Verknüpfungen (Domäne oder Organisationseinheit) und Einstellungen.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/groups-dark.png">
  <img alt="PK95 AD: Gruppen der Domäne" src="docs/screenshots/groups-light.png">
</picture>

Gruppen der Domäne mit Typ, Bereich und Mitgliederzahl; integrierte Gruppen sind markiert.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/domain-dark.png">
  <img alt="PK95 AD: Domäne mit Diensten und Uhrzeit" src="docs/screenshots/domain-light.png">
</picture>

Die Domäne auf einen Blick: Domänencontroller, Dienste, Uhrzeit und Abgleich mit den Zeitservern.

## Installation über PK95 Core (empfohlen)

1. PK95 Core installieren: ein Befehl auf dem Proxmox-Host, siehe
   [PK95 Core → Installation](https://github.com/PhilippKuhlmann/pk95core#installation).
2. In Core links auf **Apps** gehen, unter **Verfügbar** bei „PK95 AD“ auf **Installieren** klicken.
   Für die DNS-Namen der Domäne sollte auch **PK95 DNS** installiert sein (es beantwortet Port 53 im LXC).
3. Links unter **PK95 AD → Domäne** erscheint der Assistent **Domäne einrichten**:
   - **Domäne (Realm)**: z. B. `ad.muster.example` – eine Subdomain einer eigenen Domain, nicht `.local`.
   - **NetBIOS-Name**: kurzer Domänenname, z. B. `MUSTER`.
   - **Name des Domänencontrollers**: z. B. `dc1`.
   - **IP-Adresse des DC**: eine der festen Adressen des LXC (Core schlägt sie vor); unter ihr erreichen die
     Windows-Rechner den DC.
   - **DNS-Weiterleitung für alles außerhalb der AD**: Standard `127.0.0.1` (PK95 DNS im selben LXC).
   - **Kennwort für Administrator**: das Kennwort des Domänen-Administrators (mindestens 8 Zeichen, drei von vier
     Zeichenarten). PK95 AD speichert es nirgends; du brauchst es für den Domänenbeitritt der Rechner und für die
     Windows-Verwaltungstools. Gut aufbewahren.

   Mit **Domäne einrichten** startet die Einrichtung (etwa eine Minute).
4. Danach zeigt dieselbe Seite **Weiterleitung in PK95 DNS**: auf **In PK95 DNS eintragen** klicken. Erst dann finden
   die Rechner, die PK95 DNS als DNS-Server nutzen, den Domänencontroller.
5. Optional unter **Domäne → Zeitserver (Referenz)** eigene NTP-Server eintragen oder **PK95 Time übernehmen**.

Windows-Rechner treten dann normal bei (Einstellungen → Konto → Auf Arbeit oder Schule zugreifen, oder
`Add-Computer`), mit PK95 DNS als DNS-Server und dem Konto `Administrator`.

Core zieht das Image, startet den Container im Core-LXC, spricht über die API mit ihm und zeigt die Seiten
**Domäne**, **Benutzer**, **Gruppen**, **Computer**, **Organisationseinheiten**, **Gruppenrichtlinien**, **DNS** und
**Anmeldeskripte** in der Seitenleiste. Updates laufen unter **Apps** oder automatisch nach der Update-Richtlinie;
Core sichert die Volumes und stoppt Samba dafür kurz. PK95 AD braucht das Host-Netz des LXC: Ein Domänencontroller
muss auf seiner echten Adresse mit den Standard-Ports erreichbar sein (Liste unten). Port 53 bleibt bei PK95 DNS;
Samba-DNS läuft auf Port 5300, PK95 DNS leitet die AD-Zone dorthin weiter.

## Eigenständig installieren (ohne Core)

PK95 AD hat **keine eigene Weboberfläche**. Ohne Core richtest du die Domäne über die JSON-API ein
([docs/api.md](docs/api.md)) und verwaltest sie danach über die API, mit den Windows-Verwaltungstools (RSAT:
„Active Directory-Benutzer und -Computer“, Gruppenrichtlinienverwaltung, DNS) von einem Domänenrechner aus oder
mit `samba-tool` im Container.

**Voraussetzungen**

- Linux mit Docker (auch ein unprivilegierter Proxmox-LXC mit Docker/nesting), `network_mode: host`.
- Eine feste IPv4-Adresse des Hosts für den Domänencontroller.
- Ein Dateisystem mit `user.*`-xattrs und POSIX-ACLs unter den Docker-Volumes (ext4, ZFS mit `acltype=posixacl`).
- Freie Ports auf der DC-Adresse: 88 (tcp/udp), 123/udp, 135, 137–138/udp, 139, 389 (tcp/udp), 445, 464 (tcp/udp),
  636, 3268, 3269, 49152–49200 sowie DNS (53 oder 5300, siehe unten) und die API auf 8389. Kein anderes Samba,
  Kerberos oder LDAP auf dem Host.

**DNS** – Windows-Rechner müssen die AD-Zone über DNS finden. Zwei Wege:

- Nichts anderes nutzt Port 53 auf dem Host: `PK95AD_DNS_PORT: "53"` setzen und den Rechnern die DC-Adresse als
  DNS-Server geben. Dann darf die DNS-Weiterleitung **nicht** `127.0.0.1` sein (das wäre Samba selbst), sondern z. B.
  der Router.
- Es läuft schon ein DNS-Server auf Port 53: Samba bleibt auf 5300 (Standard), und dein DNS-Server leitet die
  Domäne (`ad.muster.example`, deckt `_msdcs.ad.muster.example` mit ab) an `<DC-Adresse>:5300` weiter.

**compose.yaml**

```yaml
services:
  ad:
    image: ghcr.io/philippkuhlmann/pk95-ad:1.5.1
    container_name: pk95-ad
    restart: unless-stopped
    network_mode: host
    environment:
      PK95AD_TOKEN: "bitte-durch-mindestens-32-zufaellige-zeichen-ersetzen"   # z. B. openssl rand -hex 24
      PK95AD_DNS_PORT: "53"        # oder "5300" (Standard) mit Weiterleitung im eigenen DNS-Server
      TZ: Europe/Berlin
    volumes:
      - ad_samba:/var/lib/samba    # Domänendatenbank und SYSVOL
      - ad_config:/etc/samba       # smb.conf (wird bei jedem Start neu geschrieben)
      - ad_data:/var/lib/pk95ad    # Einstellungen der App
volumes:
  ad_samba:
  ad_config:
  ad_data:
```

**Erster Start** – `docker compose up -d`, dann die Domäne über die API einrichten. Jede Anfrage braucht den
Token aus `PK95AD_TOKEN` (mindestens 32 Zeichen; ohne Token antwortet nur `/core/health`):

```bash
TOKEN=bitte-durch-mindestens-32-zufaellige-zeichen-ersetzen
curl -s -H "Authorization: Bearer $TOKEN" http://192.0.2.10:8389/api/setup   # Vorschläge, u. a. host_ips
curl -s -X POST http://192.0.2.10:8389/api/setup \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"realm": "ad.muster.example", "netbios_domain": "MUSTER", "hostname": "dc1",
       "host_ip": "192.0.2.10", "dns_forwarder": "192.0.2.1", "admin_password": "…"}'
curl -s -H "Authorization: Bearer $TOKEN" http://192.0.2.10:8389/api/setup   # bis "state": "ready"
```

`host_ip` muss eine der unter `host_ips` vorgeschlagenen Adressen sein. Danach verwaltest du die Domäne über die
Endpunkte in [docs/api.md](docs/api.md) (Benutzer, Gruppen, Gruppenrichtlinien, DNS …) oder mit RSAT bzw.
`docker exec pk95-ad samba-tool …` (bei Gruppenrichtlinien mit `-H ldap://127.0.0.1`).

**Daten, Update, Sicherung**

- Alle Daten liegen in den drei Volumes; der Container selbst ist austauschbar.
- Update: `docker compose pull && docker compose up -d`.
- Sicherung: `docker compose stop`, die drei Volumes sichern (z. B. mit
  `docker run --rm -v ad_samba:/v -v "$PWD":/b debian tar czf /b/ad_samba.tgz -C /v .`, ebenso `ad_config` und
  `ad_data`), dann `docker compose start`. Nur bei gestopptem Container ist die Datenbank sicher konsistent.

## Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `PK95AD_TOKEN` | – | Bearer-Token der API im eigenständigen Betrieb (mindestens 32 Zeichen) |
| `PK95AD_LISTEN` | `0.0.0.0:8389` | Adresse und Port der API |
| `PK95AD_DNS_PORT` | `5300` | Port von Samba-DNS |
| `PK95AD_RPC_PORTS` | `49152-49200` | Bereich der dynamischen RPC-Ports |
| `PK95AD_NTP` | `1` | `0` schaltet den Zeitdienst (chrony) ab |
| `PK95AD_DATA_DIR` | `/var/lib/pk95ad` | Daten der App |
| `PK95AD_SAMBA_DIR` | `/var/lib/samba` | Samba-Daten (Volume) |
| `TZ` | – | Zeitzone, z. B. für die tägliche Datenbankprüfung um 03:30 |
| `PK95_CORE_MODE`, `PK95_CORE_URL`, `PK95_CORE_TOKEN` | – | setzt PK95 Core; im eigenständigen Betrieb weglassen |

## Gut zu wissen

- **Zeit:** chrony liefert den Domänenmitgliedern signiertes NTP (Port 123/udp) und stellt die Uhr nie – im LXC
  gehört sie dem Host. Es lauscht nur auf der Adresse des DC und auf `::1`, nie auf allen Adressen; so kann eine
  eigene NTP-App wie PK95 Time im selben LXC Port 123 auf ihrer eigenen Adresse nutzen. Den Kommando-Port 323
  öffnet chrony nicht (`cmdport 0`), `chronyc` spricht über den Unix-Socket im Container. Ist Port 123 belegt,
  läuft Samba trotzdem; Core zeigt dann „NTP nicht verfügbar“.
- **DNS-Updates der Clients:** Windows-Rechner schicken ihre dynamischen DNS-Updates an Port 53, also an PK95 DNS,
  das `UPDATE` nicht weiterleitet. Ihre A-/PTR-Einträge registrieren sich deshalb nicht selbst. Für die Anmeldung
  ist das unkritisch; braucht man Einträge, legt man sie unter **DNS** an (`/api/dns/…`).
- **Mitgliedsserver** wie PK95 File treten per Offline-Beitritt bei (`POST /api/computers/odj`), ohne
  Administrator-Kennwort.
- Aufbau, Netz, LXC-Annahmen, Unix-IDs und Backup im Detail: [docs/design.md](docs/design.md).
  Katalog-Eintrag für PK95 Core: [catalog/ad.yaml](catalog/ad.yaml). Image: `ghcr.io/philippkuhlmann/pk95-ad`
  (amd64, arm64).

## Entwicklung

Reines Python 3 (nur Standardbibliothek) plus die Samba-Bindings aus Debian (`python3-samba`).

```bash
python3 -m unittest discover -s tests -t .
```

Die Unit-Tests laufen ohne Samba. Der Ende-zu-Ende-Test `tests/integration/run.py` läuft in GitHub Actions gegen
das gebaute Image unter `userns-remap` (wie im unprivilegierten LXC): Er richtet eine Domäne ein und prüft alle
API-Bereiche, die NT-ACLs, Backup und Neustart.
