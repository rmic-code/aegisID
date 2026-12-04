# aegisID
Learning and Research Project for Passkey Authentication, Air-Gapped PKI and Offline Trust Verification

> 
    Research & Learning Prototyp: Nicht für den Produktivbetrieb vorgesehen.

    AegisID demonstriert, wie Passkeys, X.509-Zertifikate, manipulationssichere Audit-Logs und Offline-Verifikation zu einer geschlossenen Vertrauenskette kombiniert werden können (Webauthn, Passkeys, X.509 PKI, manipuliersicheres Auditing und Air-Gapped-Verifizierung) - konzipiert nach Vorgaben von **BSI IT-Grundschutz** und **NIST SP 800-53**.

    Anwendungsfälle:

    * Behörden
    * KRITIS
    * Produktionsnetze ohne Internet
    * Dokumentsignaturen in isolierten Umgebungen

---
## Demonstrierte Sicherheitskonzepte
* Passkey-based authentication (WebAuthn)
* X.509 certificate lifecycle
* Certificate revocation (CRL)
* Digital signatures
* Tamper-evident audit logging
* Air-gapped verification workflows
* Trust chain validation

## 1. Zielsetzung & Architektur-Überblick

In hochsensiblen und isolierten Infrastrukturen (Air-Gapped-Netzwerke, Defense, Kritische Infrastrukturen) müssen sowohl **menschliche Identitäten** (phishing-resistent) als auch die Integrität von Maschinen und Dokumenten ohne externe Cloud Abhängigkeiten abgesichert werden.

**AegisID** verbindet vier Kernkomponenten zu einer geschlossenen kryptografischen Vertrauenskette:

1. **`ca-cli` (Go PKI):**
    Offline-fähige Public Key Infrastruktur mit strikter Trennung zwischen **Offline-Root-CA** und **Intermediate-CA**, inklusive Zertifikatssperrlisten (CRL). <br>
2. **`passkey-idp` (Go + WebAuthN):**
    Passwortloser Identity Provider auf Basis von Passkeys zur Ausstellung von kurzlebiger X.509-Client-Zertifikate und kryptografischer Dokumentensignaturen.
3. **`audit-logger` (SIEM-Ready Hash-Chain):**
    Manipulationssicheres, strukturiertes JSON-Auditing ('log/slog' + UUDIv7) mit kryptografischer Hash-Verkettung der Log-Einträge.
4. **`offline-verifier` (Zero-Backend Web App):** 
    100 % clientseitige Verifizierungs-UI (ohne Serverkommunikation)

### Trust-Flow-Diagramm
```mermaid

flowchart TD

    U[User]

    P["Passkey IdP<br/>WebAuthn Authentication"]

    ICA["Intermediate CA<br/>Certificate Issuance"]

    S["Document Signing"]

    A["Audit Logger"]

    V["Offline Verifier"]

    F["Signed Document"]

    U -->|Passkey Login| P
    P -->|Verified Identity| ICA
    ICA -->|X.509 Certificate| S
    S -->|Signed Document| F
    S -->|Audit Event| A

    F --> V
    A --> V

    V -->|Signature Validation| R1[Trust Result]
    V -->|CRL Check| R1
    V -->|Certificate Path Validation| R1
```

### Trust Chain
```mermaid
flowchart TD

    U[User]

    P["Passkey IdP<br/>WebAuthn Authentication"]

    ICA["Intermediate CA<br/>Certificate Issuance"]

    S["Document Signing"]

    A["Audit Logger"]

    V["Offline Verifier"]

    F["Signed Document"]

    U -->|Passkey Login| P
    P -->|Verified Identity| ICA
    ICA -->|X.509 Certificate| S
    S -->|Signed Document| F
    S -->|Audit Event| A

    F --> V
    A --> V

    V -->|Signature Validation| R1[Trust Result]
    V -->|CRL Check| R1
    V -->|Certificate Path Validation| R1
```


## 2. Sicherheits- und Compliance Mapping

| Komponente / Mechanismus | BSI IT Grundschutz / TR | NIST SP 800-53 / 800-63 | Technische Umsetzung |
| :---                     | :---                    | :---                    | :---                 |
| Passkey-Auth         | ORP.4 (IAM) <br>BSI TR-03107-1 | IA-2 (1), (2), (6)   <br> SP 800-63B  | Potenziell geeignet als Baustein für höhere Authentifizierungsniveaus gemäß NIST SP 800-63B mit Sign-Counter-Prüfung (Relay-Schutz)|
| Root- & Intermediate-CA                         | CON.1 (Kryptokonzept)                           | SC-12, IA-5(2)                | Air-Gapped Root-CA MaxPathLen:1 <br>operative Ausstellung nur über Intermediate-CA MaxPathLen:0                                                                                                    |
| Kryptografische Verfahren                                                | BSI TR-02102-1                                                | SC-13                              | Ausschließlich Nutzung moderner Algorithmen <br>(ECDSA P-256/P-384, Ed25519, SHA-256/384)  <br>Verwendung der Go-StdLib                                                                                                                                                                                                  |
| Dokumentensignatur <br>Offline-Verifikation                                                                         | CON.1<br>ORP.4.A16                                                              | AU-10 (Non-Repudiation) <br>SI-7 (Integrity)                                   | Nachweisbare Urheberschaft durch Passkey-Freigabe<br>100% lokale Prüfung ohne Server Trust                                                                                                                                                                                                                                                                                                                          |
| SIEM-Audit-Logs (Hash-Chain)                                                                                                                    | OPS.1.1.5 (Protokollierung) <br> DER.1 (Detection)                                                                                | AU-2, AU-3, AU-9                                                                                | Strukturierte JSON Logs (UUIDv7), bei denen jeder Eintrag den SHA-256 Hash des Vorgängers enthält.                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Zertifikatssperrung (CRL)                                                                                                                                                | ORP.4.A8 (Entzug)                                                                                                                                  | AC-2 (3), IA-5 (2) (b)                                                                                                | Generierung standardkonformer X.509 Certificate Revocation List (x509.CreateRevocationList)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |

---

## 3. Zentrale Architektur-Entscheidungen

* **ADR-001 -- Minimale Abhängigkeiten (Supply-Chain-Security)**: **Alle kryptografischen Kernfunktionen (X.509, ECDSA, Ed25519, Hashing) basieren ausschließlich auf der Go-Standardbibliothek ('crypto/*'), um externe Angriffsflächen zu minimieren.**
* **ADR-002 -- Hybride ID-Generierung (RFC9562 & CSpring)**: **Verwendung von zeitlich sortierbaren **UUIDv7** für Audit-Logs und Entitäten (Index-Performance & Dezentralität) sowie **128/256-Bit CSPRING** ('crypto/rand') für X.509-Seriennummern und Webauth-Challenges (Unvorhersagbarkeit).**
* **ADR-003 -- Zero-Backend Offline-Verifizierung** : **Signature- und Zertifikatsprüfungen erfolgen rein clientseitig im Browser (via Web Crypto API / Go-WASM), sodass vertrauliche Dokumente den isolierten Arbeitsplatzrechner niemals verlassen.**
* **ADR-004 -- Abgrenzung zum Produktivbetrieb**:**Dieses Projekt dient zur tiefgehenden Analyse der zugrundeliegenden Protokolle. Für den produktiven Einsatz sind zertifizierte Enterprise-Lösungen (z. B. HSM-gestützte PKI, EJBCA, Keycloak) einzusetzen.**

---

## 4. Weitere Architekturentscheidungen
|Komponente|Dokument|
|:---|:---|
|Root-CA|/docs/CA.md|

## 4. Implementierung-Status & Roadmap 

- [] **Root-CA CLI (Go):**: Generierung selbstsignierter Root-Zertifikate und Schlüsselverwaltung
- [] **Passkey-IdP und Document Signer:** Webauthn-Registrierung, Login und kryptografisches Signieren von Dokumenten.
- [] **Intermediate-CA & CRL:** Erweiterung der GO-CA um zweistufige Hierarchie (`MaxPathLen`) und Sperrlisten-Export.
- [] **Hash-Chain Audit-Logger:** Integration von `log/slog` + `UUIDv7` mit SHA-256-Verkettung.
- [] **Offline-Verifier Web-App:** Drag & Drop-Oberfläche zur lokalen Prüfung von Dokumenten, Signaturen und CA-Ketten.
