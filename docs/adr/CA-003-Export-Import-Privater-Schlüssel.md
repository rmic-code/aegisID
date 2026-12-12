## CA-003: Schlüsselverwaltung über Windows CNG und TPM

### Richtlinien und Standards

- RFC 5280: Internet X.509 Public Key Infrastructure
- BSI TR-02102-1: Kryptographische Verfahren
- NIST SP 800-53 SC-12: Cryptographic Key Establishment and Management
- NIST SP 800-53 SC-13: Cryptographic Protection
- Microsoft Cryptography API: Next Generation (CNG)
- Microsoft Key Storage Provider (KSP)

### Status

Entschieden

### Entscheidung (zusammengefasst)

Die privaten Schlüssel der Root CA und Intermediate-CAs werden über eine abstrahierte Schlüsselverwaltung bereitgestellt.

Für die Schlüsselverwaltung unter Windows wird die native Cryptography API: Next Generation (CNG) verwendet.

Die Architektur unterstützt folgende Schlüsselanbieter:

- LocalKeyProvider für Entwicklung und Unit-Tests
- WindowsCNGKeyProvider mit Microsoft Software Key Storage Provider
- WindowsCNGKeyProvider mit Microsoft Platform Crypto Provider (TPM)

Der Microsoft Platform Crypto Provider wird für hardwaregeschützte CA-Schlüssel bevorzugt.

Die Auswahl des Schlüsselanbieters erfolgt über eine Konfiguration.

Private CA-Schlüssel sollen bei hardwaregestützter Schlüsselverwaltung innerhalb der geschützten Umgebung erzeugt und verwendet werden, ohne das private Schlüsselmaterial an die CA-Anwendung zu übergeben.

Die CA-Fachlogik verwendet ausschließlich die abstrahierte Schlüsselverwaltung und bleibt unabhängig von der konkreten Implementierung.

---

### Kontext

Private Schlüssel von Certification Authorities bilden die kryptographische Vertrauensbasis der gesamten PKI.

Gemäß der Schutzbedarfsanalyse von Aegis besitzen private Root-CA-Schlüssel einen sehr hohen Vertraulichkeits- und Integritätsbedarf.

Eine Kompromittierung des privaten Root-CA-Schlüssels gefährdet die Vertrauenswürdigkeit der gesamten Zertifikatskette.

Gleichzeitig verfolgt Aegis das Architekturprinzip minimaler externer Abhängigkeiten.

Die Anwendung soll unter Windows möglichst ohne zusätzliche Softwareinstallation erstellt und ausgeführt werden können.

Die Architektur soll folgende Anforderungen erfüllen:

- Schutz privater CA-Schlüssel vor unberechtigtem Zugriff
- Vermeidung unverschlüsselter Schlüsseldateien
- Keine reguläre Exportmöglichkeit für private CA-Schlüssel
- Nutzung nativer Windows-Sicherheitsfunktionen
- Unterstützung hardwaregeschützter Schlüsselverwaltung
- Konfigurierbare Auswahl des Schlüsselanbieters
- Minimierung externer Softwareabhängigkeiten
- Trennung kryptographischer Operationen von der Fachlogik
- Unterstützung unterschiedlicher Signaturverfahren
- Wiederverwendbarkeit bestehender CA-Komponenten
- Testbarkeit ohne zusätzliche Hardware
- Vorbereitung zukünftiger kryptographischer Verfahren

---

### Betrachtete Alternativen

#### Unverschlüsselter PKCS#8-Export

**Vorteile**

- Einfache Implementierung
- Unterstützung durch die Go-Standardbibliothek
- Hohe Interoperabilität

**Nachteile**

- Private Schlüssel liegen unverschlüsselt vor
- Erhöhtes Risiko einer Schlüsselkompromittierung
- Nicht angemessen für den sehr hohen Schutzbedarf der Root CA

#### Verschlüsselter PKCS#8-Export

**Vorteile**

- Standardisiertes Schlüsselformat
- Schutz privater Schlüssel bei der Speicherung
- Unterstützung unterschiedlicher Schlüsselalgorithmen
- Vergleichsweise einfache Sicherung und Wiederherstellung

**Nachteile**

- Schutz abhängig von der verwendeten Verschlüsselung und Schlüsselableitung
- Zusätzliche Anforderungen an Passwort- und Schlüsselverwaltung
- Private Schlüssel müssen für Signaturoperationen entschlüsselt werden
- Schlüsselmaterial befindet sich während der Verarbeitung im Anwendungsspeicher

#### PKCS#11-basierte Schlüsselverwaltung

**Vorteile**

- Standardisierte Schnittstelle für kryptographische Geräte
- Unterstützung unterschiedlicher HSM-Hersteller
- Möglichkeit zur Verwendung nicht exportierbarer Schlüssel
- Geeignet für hardwaregestützte Schlüsselverwaltung

**Nachteile**

- Zusätzliche PKCS#11-Bibliotheken erforderlich
- Abhängigkeit von herstellerspezifischen Treibern
- Zusätzlicher Integrationsaufwand
- Höhere Komplexität bei der Bereitstellung

#### Windows Cryptography API: Next Generation (CNG)

**Vorteile**

- Native Integration in Windows
- Keine zusätzliche HSM-Software für integrierte Windows-Key-Storage-Provider erforderlich
- Unterstützung softwarebasierter und hardwaregestützter Schlüsselverwaltung
- Einheitliche Schnittstelle für unterschiedliche Windows-Schlüsselanbieter
- Unterstützung persistenter Schlüssel
- Unterstützung kryptographischer Signaturoperationen
- Unterstützung von ECDSA P-384 durch geeignete Schlüsselanbieter

**Nachteile**

- Plattformabhängigkeit von Windows
- Unterschiedliche Fähigkeiten der Key Storage Provider
- Hardwaregestützte Schlüsselverwaltung abhängig von verfügbarer Hardware
- Zusätzlicher Implementierungsaufwand für die Integration in Go
- Keine automatische Unterstützung sämtlicher kryptographischer Verfahren

#### Trusted Platform Module (TPM)

**Vorteile**

- Hardwaregestützter Schutz kryptographischer Schlüssel
- Möglichkeit zur Verwendung nicht exportierbarer privater Schlüssel
- Signaturoperationen ohne regulären Export des privaten Schlüsselmaterials
- Integration über den Microsoft Platform Crypto Provider
- Keine zusätzliche physische HSM-Hardware erforderlich, sofern ein geeignetes TPM vorhanden ist

**Nachteile**

- Abhängigkeit von der verfügbaren TPM-Hardware
- Eingeschränkte Unterstützung kryptographischer Algorithmen je nach Hardware
- Zusätzliche Anforderungen an Schlüsselbackup und Wiederherstellung
- Hardwarewechsel kann Auswirkungen auf die Schlüsselverfügbarkeit haben
- Kein vollständiger Ersatz für ein dediziertes Enterprise-HSM

---

### Entscheidung

#### Native Windows-Schlüsselverwaltung

Aegis verwendet unter Windows die Cryptography API: Next Generation (CNG).

Die Kommunikation mit den Windows Key Storage Providern erfolgt über die native Windows-Bibliothek `ncrypt.dll`.

Die Implementierung verwendet insbesondere folgende Funktionen:

- `NCryptOpenStorageProvider`
- `NCryptCreatePersistedKey`
- `NCryptFinalizeKey`
- `NCryptOpenKey`
- `NCryptGetProperty`
- `NCryptSignHash`
- `NCryptFreeObject`
- `NCryptExportKey`
- `NCryptDeleteKey`

Die konkrete Schlüsselverwaltung wird durch einen konfigurierbaren Key Storage Provider bereitgestellt.

#### Unterstützte Schlüsselanbieter

Für die erste Version werden folgende Anbieter vorgesehen:

**Microsoft Software Key Storage Provider**

- Softwarebasierte Schlüsselverwaltung
- Persistente Speicherung privater Schlüssel
- Unterstützung von ECDSA P-384
- Keine hardwaregestützte Schlüsselisolierung durch ein TPM

**Microsoft Platform Crypto Provider**

- TPM-gestützte Schlüsselverwaltung
- Hardwaregeschützte private Schlüssel
- Kryptographische Signaturoperationen über das TPM
- Bevorzugter Anbieter für CA-Schlüssel mit hohem Schutzbedarf

Die tatsächliche Unterstützung eines Signaturverfahrens wird vor der Schlüsselgenerierung geprüft.

Eine automatische Umschaltung vom TPM-Provider auf den Software-Provider erfolgt nicht.

#### Abstraktion der Schlüsselverwaltung

Die Schlüsselverwaltung wird durch das bestehende `KeyProvider`-Interface von der CA-Fachlogik entkoppelt.

Die Schnittstelle stellt folgende Funktionen bereit:

- Generierung asymmetrischer Schlüsselpaare
- Zugriff auf vorhandene Schlüssel
- Bereitstellung des öffentlichen Schlüssels
- Bereitstellung kryptographischer Signaturfunktionen
- Freigabe verwendeter Ressourcen

Die CA-Fachlogik verwendet das Go-Interface `crypto.Signer`.

Dadurch bleibt die X.509-Zertifikatserzeugung unabhängig vom verwendeten Schlüsselanbieter.

Die Windows-spezifische Implementierung wird in einem separaten Package gekapselt.

#### Schlüsselgenerierung

Private CA-Schlüssel werden durch den konfigurierten Key Storage Provider erzeugt.

Für die erste Version wird ECDSA P-384 gemäß Architekturentscheidung CA-001 verwendet.

Bei Verwendung des Microsoft Platform Crypto Providers erfolgt die Schlüsselverwaltung über das TPM.

Die Schlüssel werden persistent gespeichert und sollen als nicht exportierbar konfiguriert werden.

Die tatsächlichen Schutzeigenschaften werden anhand des verwendeten Providers und seiner Konfiguration überprüft.

#### Schlüsselverwendung

Kryptographische Signaturen werden über den ausgewählten Key Storage Provider erstellt.

Die Anwendung erhält einen `crypto.Signer`, der die Signaturoperationen an Windows CNG weiterleitet.

Bei Verwendung des TPM-Providers soll das private Schlüsselmaterial die geschützte Umgebung nicht verlassen.

Die Anwendung erhält insbesondere:

- Öffentliche Schlüssel
- Kryptographische Signaturen
- Statusinformationen

Die Verwendung des Signers muss mit der X.509-Zertifikatserzeugung der Go-Standardbibliothek kompatibel sein. 

Der WindowsCNGSigner implementiert hierfür das Go-Interface crypto.Signer.
Für die erste Implementierung wird ECDSA P-384 mit SHA-384 gemäß CA-001 verwendet.
Die von Windows CNG erzeugten ECDSA-Signaturen werden von der Darstellung r || s in das ASN.1-DER-Format konvertiert.
Die korrekte Signaturerzeugung wurde durch Integrationstests mit dem Microsoft Platform Crypto Provider und anschließender kryptographischer Verifikation nachgewiesen.


#### Export und Import

Der reguläre Export privater CA-Schlüssel wird nicht unterstützt.

Öffentliche Schlüssel und X.509-Zertifikate können weiterhin exportiert werden.

Private Schlüssel werden über ihre persistente Schlüsselidentifikation erneut geöffnet.

Der Import privater CA-Schlüssel ist nicht Bestandteil des regulären CA-Lebenszyklus.

Backup, Wiederherstellung und Migration privater Schlüssel werden separat betrachtet.

#### Konfiguration

Die Auswahl des Key Storage Providers erfolgt über eine Konfiguration.

Folgende Parameter werden vorgesehen:

- Provider-Typ
- Schlüsselidentifikation
- Kryptographischer Algorithmus
- Erforderliche Sicherheitsoptionen

Der Microsoft Platform Crypto Provider wird für hardwaregeschützte Schlüssel bevorzugt.

Ist der konfigurierte Provider nicht verfügbar oder unterstützt er das gewünschte Verfahren nicht, wird die Operation mit einer entsprechenden Fehlermeldung abgebrochen.

Ein automatischer Rückfall auf einen weniger geschützten Provider ist ausgeschlossen.

#### Entwicklung und Test

Für die Entwicklung werden zunächst zwei Implementierungen verwendet:

**LocalKeyProvider**

- Implementierung mit der Go-Standardbibliothek
- Schlüsselverwaltung im Arbeitsspeicher
- Verwendung für Unit-Tests
- Keine hardwaregestützte Schlüsselisolierung

**WindowsCNGKeyProvider**

- Integration über Windows CNG
- Verwendung nativer Windows Key Storage Provider
- Integrationstests mit dem Microsoft Software Key Storage Provider
- Zusätzliche Integrationstests mit dem Microsoft Platform Crypto Provider bei verfügbarer TPM-Hardware

Die Root CA verwendet für beide Implementierungen dasselbe `KeyProvider`-Interface.

---

### Implementierungsstand und Verifikation

Die Windows-CNG-Integration wurde für die erste Entwicklungsphase umgesetzt.

Folgende Funktionen wurden implementiert und erfolgreich getestet:

- Öffnen und Schließen der Windows Key Storage Provider
- Erzeugung persistenter ECDSA-P384-Schlüssel
- Erneutes Öffnen vorhandener Schlüssel
- Auslesen und Validieren öffentlicher ECDSA-P384-Schlüssel
- Auslesen der Exportrichtlinie privater Schlüssel
- Prüfung der Nicht-Exportierbarkeit durch einen negativen Exporttest
- Erzeugung kryptographischer Signaturen über `NCryptSignHash`
- Konvertierung der ECDSA-Signaturen nach ASN.1-DER
- Kryptographische Verifikation der erzeugten Signaturen
- Kontrollierte Löschung persistenter Testschlüssel

Die Integrationstests wurden sowohl mit dem Microsoft Software Key Storage Provider als auch mit dem Microsoft Platform Crypto Provider durchgeführt.

Die Prüfung der Exportrichtlinie und der negative Exporttest bestätigen das Verhalten der verwendeten Windows-CNG-Schnittstelle. Eine unabhängige kryptographische TPM-Attestierung wurde nicht durchgeführt.

Die vollständige Integration des WindowsCNGKeyProvider in die Root CA steht noch aus.

Die Implementierung dient derzeit ausschließlich als Referenzprojekt.

---

### Begründung

Die Entscheidung für Windows CNG ergibt sich aus den Anforderungen an den Schutz privater CA-Schlüssel und dem Architekturprinzip minimaler externer Abhängigkeiten.

Windows stellt bereits eine native Infrastruktur zur kryptographischen Schlüsselverwaltung bereit.

Die Verwendung dieser Infrastruktur reduziert den Bedarf an zusätzlichen Softwareinstallationen.

Der Microsoft Platform Crypto Provider ermöglicht die Verwendung TPM-geschützter Schlüssel.

Dadurch kann der Schutz privater CA-Schlüssel gegenüber einer ausschließlich softwarebasierten Schlüsselverwaltung verbessert werden.

Die Trennung zwischen CA-Fachlogik und Schlüsselverwaltung ermöglicht die Verwendung unterschiedlicher Key Storage Provider ohne grundlegende Änderungen an der Zertifikatserzeugung.

Die Verwendung von `crypto.Signer` erlaubt die Integration in die bestehenden kryptographischen Funktionen der Go-Standardbibliothek.

Durch die Kapselung der Windows-spezifischen Implementierung bleibt eine spätere Erweiterung um weitere Schlüsselanbieter möglich.

Die tatsächliche Sicherheit hängt weiterhin von der verwendeten Hardware, dem Key Storage Provider und dessen Konfiguration ab.

---

### Konsequenzen

- Windows CNG wird als native Schnittstelle zur Schlüsselverwaltung eingesetzt.
- Der Microsoft Platform Crypto Provider wird für hardwaregeschützte CA-Schlüssel bevorzugt.
- Der Microsoft Software Key Storage Provider bleibt als ausdrücklich konfigurierbare Alternative verfügbar.
- Der LocalKeyProvider wird für Entwicklung und Unit-Tests beibehalten.
- Die CA-Fachlogik verwendet weiterhin `crypto.Signer`.
- Die Schlüsselverwaltung bleibt über das `KeyProvider`-Interface abstrahiert.
- Private CA-Schlüssel werden nicht regulär als PKCS#8- oder PEM-Dateien exportiert.
- Öffentliche Schlüssel und Zertifikate bleiben exportierbar.
- Persistente Schlüssel werden über ihre Schlüsselidentifikation wiedergefunden.
- Nicht unterstützte Algorithmen führen zu einem Fehler.
- Ein automatischer Fallback auf einen weniger geschützten Provider erfolgt nicht.
- Die Windows-spezifische Implementierung wird von der plattformunabhängigen PKI-Fachlogik getrennt.
- Für andere Betriebssysteme sind separate Implementierungen erforderlich.
- Die Nutzung eines TPM führt zu zusätzlichen Anforderungen an Backup und Wiederherstellung.

---

### Offene Architekturentscheidungen

Folgende Aspekte werden in weiteren Architekturentscheidungen konkretisiert:

#### Schlüsselbackup und Wiederherstellung

- Wiederherstellung nach Hardwareausfällen
- Umgang mit TPM-gebundenen Schlüsseln
- Migration auf neue Hardware
- Schutz und Verwaltung von Sicherungskopien
- Verfahren zur kontrollierten Schlüsselerneuerung

#### Authentifizierung und Zugriffsschutz

- Berechtigungskonzept für CA-Schlüssel
- Schutz vor unberechtigten Signaturoperationen
- Benutzer- und Maschinenkontext
- Administrative Freigabe von Schlüsseloperationen
- Trennung administrativer und operativer Funktionen

#### Hochverfügbarkeit

- Verhalten bei Ausfall des Schlüsselanbieters
- Wiederherstellung der Schlüsselverfügbarkeit
- Auswirkungen auf die Zertifikatsausstellung
- Redundante Ausstellungsinstanzen
- Anforderungen an gemeinsam verwendete CA-Schlüssel

#### Kryptographische Agilität

- Unterstützung weiterer Signaturverfahren
- Prüfung der vom Provider unterstützten Algorithmen
- Migration auf Post-Quanten-Verfahren
- Umgang mit Einschränkungen der TPM-Hardware
- Erweiterung um zusätzliche KeyProvider-Implementierungen

#### Plattformunabhängigkeit

- Unterstützung weiterer Betriebssysteme
- Alternative Schlüsselanbieter
- Optionale Integration externer HSMs
- Einheitliche Verwendung des KeyProvider-Interfaces

---

[← Zurück zum Inhaltsverzeichnis](../README.md)