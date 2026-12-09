# Certificate & Trust Architecture

Dieses Dokument beschreibt die Public Key Infrastructure (PKI) und die Vertrauensketten zwischen den drei Kernkomponenten des Systems: **Praeco API-Gateway**, **Praeco SNI Relay Server** und **Upstream Application Backends**.

---

## a) Vertrauensbereiche & Zertifikats-Abhängigkeiten

Das System ist in drei voneinander unabhängige Vertrauensbereiche (Trust Zones) unterteilt. Jeder Bereich nutzt eine eigene Certificate Authority (CA) für einen klar abgegrenzten Zweck.

### 1. Die mTLS-Brücke (Client- & Service-to-Service-Identität)
Verbindet mobile/mTLS-Clients, das Praeco Gateway und die Upstream Application Backends über striktes Mutual TLS.
- **Root of Trust:** `ca.pem` — strikt isolierter Root-Store ohne Vermischung mit öffentlichen WebPKI-Wurzeln (`build_root_store`).
- **Abhängigkeiten:**
  - **Praeco (`conf.d/01_example_gateway.toml`):** Nutzt `ca.pem` (`ssl_client_ca`), um eingehende Client-Requests zu verifizieren, sowie optional `ssl_client_crl` (standardmäßig im Strict-Modus `strict_crl = true` inkl. fail-closed `nextUpdate`-Prüfung beim Start/Hot-Reload und `enforce_revocation_expiration()` beim TLS-Handshake). Die Custom-OID-Auswertung (`pki_base_oid`, z. B. `"1.3.6.1.4.1.32473"`) wird pro `[[Server]]`-Block konfiguriert (mit optionalem globalen Fallback in `Config.toml`).
  - **Praeco → Upstream:** Praeco leitet Traffic an die Upstream Application Backends weiter und authentifiziert sich dabei per mTLS mit `proxy-client.pem`.
  - **Upstream Backend:** Vertraut eingehenden Praeco-Verbindungen über `ca.pem`, da auch `proxy-client.pem` von derselben internen CA signiert wurde.

### 2. Das IdP JWT Puzzle (Token-Signierung)
Regelt, wie administrative JWT-Ausweise signiert und verifiziert werden.
- **Root of Trust:** JWKS (Dynamischer Public Key Abruf) + konfigurierte `jwt_public_keys`.
- **Abhängigkeiten:**
  - **Praeco IdP:** Signiert JWTs mit `idp_private.pem`.
  - **Upstream / Admin Backends:** Verifizieren diese JWTs über den Public Key bzw. `/.well-known/jwks.json`.
  - **Praeco IdP Webhook & Revocation:** Der IdP ruft den optionalen `claims_webhook_url` erst **nach** erfolgreicher Constant-Time-Prüfung des 6-stelligen Quishing-Schutzcodes (`user_code`, max. 3 Versuche) auf, um dynamische Rollen für das JWT zu holen. Dabei authentifiziert er sich via mTLS mit `proxy-client.pem`. Ebenso erfordert der explizite Token-Widerruf (`POST /auth/revoke?jti=...`) am IdP ein gültiges mTLS-Clientzertifikat.

### 3. Das Relay-Tunnel Puzzle (Control Plane / NAT-Traversal)
Sichert den ausgehenden Multiplex-Tunnel zwischen dem lokalen Praeco-Netzwerk und dem Cloud-Relay.
- **Root of Trust:** `relay_ca.pem`
- **Abhängigkeiten:**
  - **Praeco Tunnel-Client:** Nutzt `praeco_client.pem` als Ausweis (dessen X.509 SANs/CN die zu registrierende `sni_domain` abdecken müssen) und prüft den Server gegen `relay_ca.pem`.
  - **Relay Server (`RelayConfig.toml`):** Nutzt `relay_server.pem` als Ausweis, prüft eingehende Praeco-Verbindungen gegen `relay_ca.pem` (sowie optional `crl_path` im Strict-Modus `strict_crl = true` inkl. `enforce_revocation_expiration()` und nicht-downgradendem Live-Reload) und autorisiert `REGISTER <sni> [PROXY_V2]` strikt anhand der Zertifikats-SANs.
  - Beide Endpunkt-Zertifikate **müssen** von der isolierten `relay_ca.pem` ausgestellt worden sein.

---

## b) Wie werden diese Zertifikate erzeugt?

Die Erstellung unterscheidet sich je nach Zertifikatstyp:

1. **Interne mTLS- & Relay-Zertifikate (`ca.pem`, `relay_ca.pem`):**
   Alle produktiven und lokalen PKI-Dateien liegen zentral (z. B. außerhalb des Git-Repositories unter `../certs/` bzw. `/etc/praeco/certs/` mit Unterordnern `mtls/`, `idp/`, `relay/`, `letsencrypt/`, `upstreams/`).
   - **Relay Tunnel & Self-Signed PKI:** `./create_self_signed.sh -d api.example.test -d admin.example.test` erzeugt die Tunnel- und Test-PKI unter `$CERTS_DIR/relay/`.
   - **Client-OID-Zertifikate & Tests:** `./client_certs/generate_mtls_oid_certs.sh -s <ServerName> -o <OID-Suffixe> -d client_certs/<ServerName>`, gehärtet mit `umask 077`, `chmod 600` und Mehrdeutigkeitsprüfung bei unterschiedlichen `pki_base_oid`s; automatisierte Rust-Tests erzeugen ihre eigenen PKIs zur Laufzeit über `common::test_pki::TestPki` / `rcgen`. Da produktive Root-CAs das Fundament der Zero-Trust-Architektur bilden, sollten sie langläufig (z. B. 10 Jahre) und extrem sicher aufbewahrt werden.
2. **Öffentliche TLS Zertifikate (Data Plane):**
   Für die Produktion werden diese via ACME (z. B. Let's Encrypt) erneuert und unter `$CERTS_DIR/letsencrypt/{fullchain,privkey}.pem` bereitgestellt.

---

## c) Domain-, IP- und Zertifikatswechsel (z. B. hinter NAT-Router / Firewall)

1. **Die internen Zertifikate bleiben unberührt!**
   Ein Wechsel auf eine öffentliche Domain `*.example.test` / ACME-Zertifikate betrifft **ausschließlich** die öffentlichen Endpunkte (Data Plane im Praeco). Das mTLS-System (`ca.pem`), die Client-Zertifikate und der JWT-Key (`idp_private.pem`) bleiben unverändert.
2. **Dynamische IP & Outbound-Tunnel:**
   Ändert sich die öffentliche IP hinter einem **NAT-Router / einer Firewall** oder bei Port-Forwarding, genügt ein DynDNS-Update für `example.test`. Praeco bindet sich an `0.0.0.0` (oder baut im Tunnel-Modus eine ausgehende Verbindung zum Relay auf).
3. **Wo werden die Zertifikate eingetragen?**
   - **Data Plane (Praeco Gateway):** Konfiguriert unter `[Server.server_certs]` (im Produktivbetrieb z. B. `../certs/letsencrypt/{fullchain,privkey}.pem`, im lokalen Test z. B. `../certs/relay/praeco_public.{pem,key}`).
   - **Control Plane (Relay Server):** Weder der Relay Server (`RelayConfig.toml`) noch die Upstream Application Backends erhalten öffentliche ACME-Zertifikate; der Relay Server leitet den TLS-Datenstrom per SNI unverändert Ende-zu-Ende durch.

---

## d) Architektur-Diagramm (Datenfluss & Zertifikate)

```mermaid
graph TD
    classDef client fill:#3b82f6,stroke:#1e3a8a,color:#fff;
    classDef relay fill:#10b981,stroke:#065f46,color:#fff;
    classDef praeco fill:#f59e0b,stroke:#b45309,color:#000;
    classDef upstream fill:#8b5cf6,stroke:#4c1d95,color:#fff;

    subgraph Internet ["Public Internet"]
        Client["📱 Mobile / mTLS Client"]:::client
        AdminWeb["💻 Web Browser"]:::client

        subgraph Cloud ["Cloud Server"]
            Relay["🟢 Praeco SNI Relay Server<br/>Data Plane: Port 443<br/>Control Plane: Port 7001"]:::relay
        end
    end

    subgraph LocalNet ["Local Secure Network (Behind NAT-Router / Firewall)"]
        subgraph Praeco ["🟠 Praeco API-Gateway (conf.d/01_example_gateway.toml)"]
            Gateway["example_gateway (:1336)<br/>Requires Client mTLS"]:::praeco
            Onboarding["example_onboarding (:1337)<br/>Standard TLS"]:::praeco
            Admin["example_admin (:1338)<br/>Requires JWT"]:::praeco
            IdP["example_idp (:1339)<br/>Issues JWTs"]:::praeco
        end

        subgraph Backends ["🟣 Upstream Application Backends"]
            CoreService["Core API / gRPC (:50051)<br/>Strict mTLS"]:::upstream
            OnboardingService["Onboarding Service (:50052)<br/>Standard TLS"]:::upstream
            AdminService["Admin Service (:50053)<br/>Strict mTLS"]:::upstream
        end
    end

    %% Data Plane (Inbound)
    Client -- "1a. TLS ClientHello (SNI: api.example.test)<br/>No decryption here" --> Relay
    Client -- "1b. TLS ClientHello (SNI: onboarding.example.test)" --> Relay
    AdminWeb -- "1c. TLS ClientHello (SNI: admin.example.test)" --> Relay

    %% Control Plane Tunnel (Outbound)
    Gateway -- "2. Multiplexed Yamux Tunnel (mTLS Port 7001)<br/>Auth: praeco_client.pem<br/>Verified by: relay_ca.pem" --> Relay

    %% Tunnel Routing (Inbound TCP)
    Relay -. "3. Raw TCP Streams (Routed by SNI)" .-> Gateway
    Relay -. "3. Raw TCP Streams" .-> Onboarding
    Relay -. "3. Raw TCP Streams" .-> Admin
    Relay -. "3. Raw TCP Streams" .-> IdP

    %% Internal Proxying
    Gateway -- "4a. mTLS Proxying<br/>Auth: proxy-client.pem<br/>Verified by: ca.pem" --> CoreService
    Onboarding -- "4b. TLS Proxying<br/>Verified by: ca.pem" --> OnboardingService
    Admin -- "4c. mTLS Proxying<br/>Auth: proxy-client.pem<br/>Verified by: ca.pem" --> AdminService

    %% IdP JWKS Flow & Webhook
    CoreService -- "5. Fetch /.well-known/jwks.json" --> IdP
    IdP -- "6. Fetch /internal/claims (Webhook)<br/>Auth: proxy-client.pem<br/>Verified by: ca.pem" --> AdminService
```

### Key Certificate Mappings
- **`relay_ca.pem`:** Exklusive CA für den Zero-Trust-Tunnel (Control Plane Port 7001). Verbindet Relay Server und Praeco-Tunnelkonfigurationen.
- **`ca.pem`:** Interne Root-CA. Verbindet mTLS-Clients, Praeco Gateway (Inbound mTLS + Outbound Proxy mTLS), Praeco IdP (Webhook mTLS) und Upstream Backends.
- **`idp_private.pem` & JWKS:** Der IdP signiert JWTs mit dem privaten Schlüssel; Gateways und Backends prüfen Tokens mit den korrespondierenden Public Keys (`idp_public.pem` / JWKS).
