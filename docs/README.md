# Aegis CA
Learning and Research Project for Passkey Authentication, Air-Gapped PKI and Offline Trust Verification
> 
    Research & Learning Prototyp: Nicht für den Produktivbetrieb vorgesehen.

    AegisID demonstriert, wie Passkeys, X.509-Zertifikate, manipulationssichere Audit-Logs und Offline-Verifikation zu einer geschlossenen Vertrauenskette kombiniert werden können (Webauthn, Passkeys, X.509 PKI, manipuliersicheres Auditing und Air-Gapped-Verifizierung) - konzipiert nach Vorgaben von **BSI IT-Grundschutz** und **NIST SP 800-53**.

    Anwendungsfälle:

    * Behörden
    * KRITIS
    * Produktionsnetze ohne Internet
    * Dokumentsignaturen in isolierten Umgebungen

## Inhaltsverzeichnis
### Grundlagen
1. [Demonstrierte Sicherheitskonzepte](Demonstrierte-Sicherheitskonzepte.md)
2. [Zielsetzungen](Zielsetzung.md)
3. [Trust Flow und Chain](Trust.md)
4. [Compliancemapping](Compliance.md)
5. [Schutzbedarf](CA-000-Schutzbedarf.md)
6. [Architekturprinzipien](Architekturprinzipien.md)

### UML Diagramme
#### CA
1. [CA Klassendiagramm](./uml/ca_klassendiagramm.md)

### Architekturentscheidungen
- [CA-001 Auswahl der Signaturverfahren](./adr/CA-001-Auswahl-der-Signaturverfahren.md)
- [CA-002 Strategie zur Generierung von X.509 Seriennummern](adr/CA-002-Strategie-zur-Generierung-von-X.509-Seriennummern.md)
- [CA-003 Export und Import privater Schlüssel](adr/CA-003-Export-Import-Privater-Schlüssel.md)


