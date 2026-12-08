# Certificate & Trust Architecture

Dieses Dokument beschreibt die Public Key Infrastructure (PKI) und die Vertrauensketten zwischen den drei Kernkomponenten des Systems: **ChatApp Backend**, **Praeco API-Gateway** und dem **Praeco SNI Relay Server**.

---

## a) Welche Zertifikate sind abhängig und müssen übereinstimmen?

Das System ist in drei voneinander unabhängige Vertrauensbereiche (Trust Zones) unterteilt. Jeder Bereich nutzt eine eigene Certificate Authority (CA) für einen spezifischen Zweck.

### 1. Die mTLS-Brücke (Identitäts-Prüfung)
Verbindet die iOS-App, das Praeco Gateway und das ChatApp Backend über striktes Mutual TLS.
- **Root of Trust:** `ca.pem` (ChatApp) — strikt isolierter Root-Store ohne Vermischung mit öffentlichen Mozilla-WebPKI-Wurzeln (`build_root_store`).
- **Abhängigkeiten:**
  - **ChatApp (`Config.toml`):** Nutzt `ca.key`, um Zertifikate für iOS-Geräte auszustellen (Onboarding).
  - **Praeco (`01_chatapp.toml`):** Nutzt `ca.pem` (`ssl_client_ca`), um eingehende iOS-Requests zu verifizieren, sowie optional `ssl_client_crl` (standardmäßig im Strict-Modus `strict_crl = true` inkl. fail-closed `nextUpdate`-Prüfung beim Start/Hot-Reload und `enforce_revocation_expiration()` beim TLS-Handshake). Die Custom-OID-Auswertung (`pki_base_oid`) wird dabei pro `[[Server]]`-Block konfiguriert (mit optionalem globalen Fallback in `Config.toml`).
  - **Praeco Intern:** Praeco leitet Traffic an die ChatApp weiter und authentifiziert sich dabei selbst per mTLS mit `proxy-client.pem`.
  - **ChatApp Server:** Der gRPC-Server der ChatApp vertraut eingehenden Praeco-Verbindungen, da auch `proxy-client.pem` von `ca.pem` signiert wurde.

### 2. Das IdP JWT Puzzle (Token-Signierung)
Regelt, wie administrative JWT-Ausweise signiert und verifiziert werden.
- **Root of Trust:** JWKS (Dynamischer Public Key Abruf)
- **Abhängigkeiten:**
  - **Praeco IdP:** Signiert JWTs mit `idp_private.pem`.
  - **ChatApp Backend:** Verifiziert diese JWTs, indem es den öffentlichen Schlüssel über die Route `/.well-known/jwks.json` abruft (`idp_jwks_url`).
  - **TLS-Abhängigkeit:** Damit die ChatApp den IdP-Endpoint sicher per HTTPS erreichen kann, muss sie dem TLS-Zertifikat des IdPs vertrauen. (Bisher über die intern mitgelieferte `public_ca.pem` gelöst).
  - **Praeco IdP Webhook & Revocation:** Der IdP ruft das ChatApp Backend unter `/internal/claims` erst **nach** erfolgreicher Constant-Time-Prüfung des 6-stelligen Quishing-Schutzcodes (`user_code`, max. 3 Versuche) auf, um tagesaktuelle Rollen für das JWT zu holen. Dabei authentifiziert er sich via mTLS mit dem internen `proxy-client.pem` (genau wie das Gateway), welches von der ChatApp über `ca.pem` validiert wird. Ebenso erfordert der explizite Token-Widerruf (`POST /auth/revoke?jti=...`) am IdP ein gültiges mTLS-Clientzertifikat.

### 3. Das Relay-Tunnel Puzzle (Control Plane / Firewall-Bypass)
Sichert den Tunnel zwischen dem lokalen Praeco-Netzwerk und dem Cloud-Relay.
- **Root of Trust:** `relay_ca.pem`
- **Abhängigkeiten:**
  - **Praeco Tunnel-Client:** Nutzt `praeco_client.pem` als Ausweis (dessen X.509 SANs/CN die zu registrierende `sni_domain` abdecken müssen) und prüft den Server gegen `relay_ca.pem`.
  - **Relay Server (`RelayConfig.toml`):** Nutzt `relay_server.pem` als Ausweis, prüft eingehende Praeco-Verbindungen gegen `relay_ca.pem` (sowie optional `crl_path` standardmäßig im Strict-Modus `strict_crl = true` inkl. `enforce_revocation_expiration()` und nicht-downgradendem Live-Reload) und autorisiert `REGISTER <sni> [PROXY_V2]` strikt anhand der Zertifikats-SANs.
  - Beide Endpunkt-Zertifikate **müssen** von der isolierten `relay_ca.pem` ausgestellt worden sein.

---

## b) Wie werden diese Zertifikate erzeugt?

Die Erstellung unterscheidet sich je nach Zertifikatstyp:

1. **Interne mTLS & Relay Zertifikate (`ca.pem`, `relay_ca.pem`):**
   Alle produktiven und lokalen PKI-Dateien liegen zentral (Nextcloud-synchronisiert) außerhalb der Git-Repositories unter `../certs/` (`mtls/`, `idp/`, `relay/`, `letsencrypt/`, `upstreams/`, `local/`), sodass Rechnerwechsel ohne Kopieraufwand funktionieren.
   - **ChatApp mTLS / IdP / Local:** `./generate_certs.sh` im ChatApp-Repository erzeugt bei Bedarf `mtls/`, `idp/` und `local/` (gehärtet mit `umask 077`, `chmod 600`).
   - **Relay Tunnel & Self-Signed PKI:** `./create_self_signed.sh` im Praeco-Repository erzeugt `relay/`.
   - **Client-OID-Zertifikate & Tests:** `./client_certs/generate_mtls_oid_certs.sh -s <ServerName> -o <OID-Suffixe> -d client_certs/<ServerName>`, gehärtet mit `umask 077`, `chmod 600` und Mehrdeutigkeitsprüfung bei unterschiedlichen `pki_base_oid`s; automatisierte Rust-Tests erzeugen ihre eigenen PKIs zur Laufzeit über `common::test_pki::TestPki` / `rcgen`. Da produktive Root-CAs das absolute Fundament der Zero-Trust Architektur bilden, sollten sie langläufig (z. B. 10 Jahre) und extrem sicher aufbewahrt werden.
2. **iOS Client-Zertifikate:**
   Diese werden **automatisch und dynamisch (on-the-fly)** vom ChatApp-Backend generiert. Die iOS-App erzeugt lokal einen privaten Schlüssel, schickt einen CSR (Certificate Signing Request) an die ChatApp, und diese signiert den CSR mit der `ca.key`.
3. **Öffentliche TLS Zertifikate (Data Plane):**
   Für die Produktion werden diese via **Let's Encrypt (ACME)** über `./renew_certs.sh` im Praeco-Repository erneuert und direkt unter `../certs/letsencrypt/{fullchain,privkey}.pem` abgelegt.

---

## c) Was geschieht bei einem Wechsel der IP/Domain oder Umstieg auf Let's Encrypt (z. B. via Fritzbox)?

Wenn die Domäne `*.aweirich.eu` mit offiziellen Let's Encrypt Zertifikaten betrieben wird und der Traffic z.B. über eine Portfreigabe in der Fritzbox (Port 443 -> Praeco) geroutet wird, passieren wunderbare Dinge:

1. **Die internen Zertifikate bleiben unberührt!**
   Der Wechsel auf Let's Encrypt betrifft **ausschließlich** die öffentlichen Endpunkte (Data Plane im Praeco). Das komplette mTLS-System (`ca.pem`), die Client-Ausweise der iOS-App und der JWT-Key (`idp_private.pem`) bleiben absolut unangetastet. Let's Encrypt ist nur dafür zuständig, die Verbindung vom Webbrowser (z.B. Admin Dashboard) oder Smartphone zum Server vor Mitlesern zu **verschlüsseln**. Für die eigentliche **Identitätsprüfung** (Wer bist du?) ist Let's Encrypt nicht zuständig. Das macht bei der iOS-App weiterhin die mTLS-Infrastruktur (`ca.pem`) und beim Admin Dashboard weiterhin das JWT (signiert durch `idp_private.pem`).

2. **Wegfall der `public_ca.pem` Bundles:**
   Da Let's Encrypt von Haus aus als vertrauenswürdig eingestuft wird, kann im ChatApp Backend (`Config.toml`) die Eigenschaft `idp_ca_cert_path` einfach geleert werden. Der Rust `reqwest` Client vertraut Let's Encrypt nativ, sodass der JWKS-Abruf dann out-of-the-box ohne eigenes Root-Zertifikat klappt. Auch auf der iOS-Seite (`AppConfig.swift`) muss für den Let's Encrypt Betrieb kein Self-Signed Root-Zertifikat mehr manuell in den Client geladen werden (`useLocalSelfSignedCerts = false`).

3. **Dynamische IP (Fritzbox):**
   Wenn sich die öffentliche IP deiner Fritzbox ändert, muss lediglich der DynDNS-Eintrag für `aweirich.eu` aktualisiert werden. Praeco selbst ist die IP-Adresse egal (es bindet sich an `0.0.0.0`). 

4. **Wo werden die Zertifikate eingetragen? (Automatisierte Generierung)**
   Im ChatApp-Stack wird die Datei `conf.d/01_chatapp.toml` automatisiert aus Templates (`01_chatapp.toml.template` für Remote bzw. `01_chatapp.toml.local.template` für Lokal) durch das Skript `./switch_env.sh` im ChatApp-Verzeichnis erzeugt.
   - **Interne Zertifikate (`mtls/`, `idp/`, `relay/`):** Werden im Template über den Platzhalter `{{CERTS_DIR}}` referenziert und beim Umschalten automatisch auf das zentrale Zertifikatsverzeichnis (Standard: `../certs`) aufgelöst.
   - **Öffentliche Server-Zertifikate (Data Plane):** Werden über `{{CERT_*}}` substituiert (im Remote-Modus zentral unter `../certs/letsencrypt/{fullchain,privkey}.pem`, im Local-Modus unter `../certs/local/{fullchain12,privkey12}.pem`).
   - **Tunnel-Modus vs. Lokal:** Im Remote-Modus (`01_chatapp.toml.template`) ist pro Server ein `[Server.tunnel]` konfiguriert; Praeco benötigt hier keine lokalen `ip`- und `port`-Angaben. Im lokalen Modus (`01_chatapp.toml.local.template`) lauscht Praeco direkt auf den lokalen Ports (1336–1339).
   
   **Wichtig:** Weder der Relay-Server (`RelayConfig.toml`) noch das ChatApp Backend (`Config.toml`) bekommen diese Let's Encrypt Zertifikate! Sie werden **ausschließlich** im Praeco Gateway für den Kontakt nach außen (die "Data Plane") konfiguriert.

---

## d) Architektur-Diagramm (Datenfluss & Zertifikate)

Dieses Diagramm visualisiert, wie der Traffic vom öffentlichen Internet durch den Relay-Server in dein lokales Netzwerk fließt und wie die Zertifikate jeden Schritt absichern.

```mermaid
graph TD
    %% Define Styles
    classDef client fill:#3b82f6,stroke:#1e3a8a,color:#fff;
    classDef relay fill:#10b981,stroke:#065f46,color:#fff;
    classDef praeco fill:#f59e0b,stroke:#b45309,color:#000;
    classDef chatapp fill:#8b5cf6,stroke:#4c1d95,color:#fff;

    subgraph Internet ["Public Internet"]
        iOS["📱 iOS App"]:::client
        AdminWeb["💻 Web Browser"]:::client
        
        subgraph Cloud ["Cloud Server"]
            Relay["🟢 Praeco SNI Relay Server<br/>Data Plane: Port 443<br/>Control Plane: Port 7001"]:::relay
        end
    end

    subgraph LocalNet ["Local Secure Network (Behind NAT/Fritzbox)"]
        subgraph Praeco ["🟠 Praeco API-Gateway (01_chatapp.toml)"]
            Gateway["wurzelwerk (:1336)<br/>Requires iOS mTLS"]:::praeco
            Onboarding["wurzelwerk_onboarding (:1337)<br/>Standard TLS"]:::praeco
            Admin["wurzelwerk_admin (:1338)<br/>Requires JWT"]:::praeco
            IdP["wurzelwerk_idp (:1339)<br/>Issues JWTs"]:::praeco
        end

        subgraph ChatApp ["🟣 ChatApp Backend (Config.toml)"]
            ChatService["Chat Service (:50051)<br/>Strict mTLS"]:::chatapp
            OnboardingService["Onboarding Service (:50052)<br/>Standard TLS"]:::chatapp
            AdminService["Admin Service (:50053)<br/>Strict mTLS"]:::chatapp
        end
    end

    %% Data Plane (Inbound)
    iOS -- "1a. TLS ClientHello (SNI: api.aweirich.eu)<br/>No decryption here" --> Relay
    iOS -- "1b. TLS ClientHello (SNI: onboarding.aweirich...)" --> Relay
    AdminWeb -- "1c. TLS ClientHello (SNI: admin.aweirich...)" --> Relay

    %% Control Plane Tunnel (Outbound)
    Gateway -- "2. Multiplexed Yamux Tunnel (mTLS Port 7001)<br/>Auth: praeco_client.pem<br/>Verified by: relay_ca.pem" --> Relay

    %% Tunnel Routing (Inbound TCP)
    Relay -. "3. Raw TCP Streams (Routed by SNI)" .-> Gateway
    Relay -. "3. Raw TCP Streams" .-> Onboarding
    Relay -. "3. Raw TCP Streams" .-> Admin
    Relay -. "3. Raw TCP Streams" .-> IdP

    %% Internal Proxying
    Gateway -- "4a. mTLS Proxying<br/>Auth: proxy-client.pem<br/>Verified by: ca.pem" --> ChatService
    Onboarding -- "4b. TLS Proxying<br/>Verified by: ca.pem" --> OnboardingService
    Admin -- "4c. mTLS Proxying<br/>Auth: proxy-client.pem<br/>Verified by: ca.pem" --> AdminService

    %% IdP JWKS Flow & Webhook
    ChatApp -- "5. Fetch /.well-known/jwks.json<br/>Verified by: public_ca.pem" --> IdP
    IdP -- "6. Fetch /internal/claims (Webhook)<br/>Auth: proxy-client.pem<br/>Verified by: ca.pem" --> AdminService
```
Key Certificate Mappings (The "Glue")
relay_ca.pem: The exclusive CA for the Zero-Trust Tunnel. It links the Relay Server (Port 7001) and the Praeco Gateway tunnel configurations.
ca.pem: The master internal CA. It links the iOS App (Client Certs), Praeco Gateway (Incoming mTLS + Outgoing Proxy mTLS), Praeco IdP (Outgoing Claims Webhook mTLS), and the ChatApp Backend (gRPC mTLS).
public_ca.pem: The CA used for public TLS endpoints (Port 443). The ChatApp currently uses this to trust the Praeco IdP when fetching the JWKS keys. (Will become obsolete with Let's Encrypt).
idp_private.pem & JWKS: The IdP uses the private key to sign JWTs. The ChatApp fetches the public key via JWKS to verify those JWTs.