## Implementierung-Status & Roadmap 

- [] **Root-CA CLI (Go):**: Generierung selbstsignierter Root-Zertifikate und Schlüsselverwaltung
- [] **Passkey-IdP und Document Signer:** Webauthn-Registrierung, Login und kryptografisches Signieren von Dokumenten.
- [] **Intermediate-CA & CRL:** Erweiterung der GO-CA um zweistufige Hierarchie (`MaxPathLen`) und Sperrlisten-Export.
- [] **Hash-Chain Audit-Logger:** Integration von `log/slog` + `UUIDv7` mit SHA-256-Verkettung.
- [] **Offline-Verifier Web-App:** Drag & Drop-Oberfläche zur lokalen Prüfung von Dokumenten, Signaturen und CA-Ketten.

## Dokumentationen
[Readme](docs/README.md)