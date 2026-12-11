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

[← Zurück zum Inhaltsverzeichnis](README.md)