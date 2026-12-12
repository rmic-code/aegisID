## CA-003: HSM-basierte Schlüsselverwaltung über PKCS#11

### Richtlinien und Standards

- PKCS#11: Cryptographic Token Interface
- RFC 5280: Internet X.509 Public Key Infrastructure
- BSI TR-02102-1: Kryptographische Verfahren
- NIST SP 800-53 SC-12: Cryptographic Key Establishment and Management
- NIST SP 800-53 SC-13: Cryptographic Protection

### Status

Entschieden

### Entscheidung (zusammengefasst)

Die privaten Schlüssel der Root CA und Intermediate-CAs werden über eine abstrahierte Schlüsselverwaltung bereitgestellt.

Als standardisierte Schnittstelle für die Kommunikation mit Hardware Security Modules (HSM) wird PKCS#11 verwendet.

Die Architektur unterstützt:

- SoftHSM2 für Entwicklungs- und Testzwecke
- Physische HSMs für einen späteren produktiven Einsatz
- Konfigurationsbasierte Auswahl des PKCS#11-Moduls
- Nicht exportierbare private CA-Schlüssel
- Kryptographische Signaturoperationen innerhalb des HSM

Private CA-Schlüssel werden grundsätzlich innerhalb des HSM erzeugt und verlassen dieses nicht im Klartext.

Die Root CA verwendet ausschließlich die abstrahierte Schlüsselverwaltung und ist unabhängig von der konkreten HSM-Implementierung.

---

### Kontext

Private Schlüssel von Certification Authorities bilden die kryptographische Vertrauensbasis der gesamten PKI.

Gemäß der Schutzbedarfsanalyse von Aegis besitzen private Root-CA-Schlüssel einen sehr hohen Vertraulichkeits- und Integritätsbedarf.

Eine Kompromittierung des privaten Root-CA-Schlüssels gefährdet die Vertrauenswürdigkeit der gesamten Zertifikatskette.

Die Architektur soll folgende Anforderungen erfüllen:

- Schutz privater CA-Schlüssel vor unberechtigtem Zugriff
- Vermeidung unverschlüsselter Schlüsseldateien
- Keine reguläre Exportmöglichkeit für private CA-Schlüssel
- Unterstützung hardwaregestützter Schlüsselverwaltung
- Austauschbarkeit der HSM-Implementierung
- Minimierung herstellerspezifischer Abhängigkeiten
- Trennung kryptographischer Operationen von der Fachlogik
- Unterstützung unterschiedlicher Signaturverfahren
- Wiederverwendbarkeit bestehender CA-Komponenten
- Testbarkeit ohne physische HSM-Hardware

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
- Einfache Sicherung und Wiederherstellung

**Nachteile**

- Schutz abhängig von der verwendeten Verschlüsselung und Schlüsselableitung
- Zusätzliche Anforderungen an Passwort- und Schlüsselverwaltung
- Private Schlüssel müssen für Signaturoperationen entschlüsselt werden
- Schlüsselmaterial befindet sich während der Verarbeitung im Anwendungsspeicher

#### Hardware Security Module

**Vorteile**

- Schlüsselgenerierung innerhalb einer geschützten Umgebung
- Möglichkeit zur Verwendung nicht exportierbarer Schlüssel
- Signaturoperationen ohne Offenlegung des privaten Schlüsselmaterials
- Unterstützung standardisierter Schnittstellen
- Geeignet für PKI-Systeme mit hohem Schutzbedarf

**Nachteile**

- Zusätzliche Infrastruktur
- Höherer Integrations- und Betriebsaufwand
- Anforderungen an Backup und Wiederherstellung
- Mögliche herstellerspezifische Einschränkungen
- Abhängigkeit von der Verfügbarkeit des HSM

#### Softwarebasiertes HSM

Beispielsweise SoftHSM2.

**Vorteile**

- Unterstützung der PKCS#11-Schnittstelle
- Keine physische Hardware erforderlich
- Geeignet für Entwicklung und automatisierte Integrationstests
- Ermöglicht die frühzeitige Entwicklung einer HSM-kompatiblen Architektur

**Nachteile**

- Kein gleichwertiger Schutz gegenüber einem physischen HSM
- Schlüsselmaterial wird softwarebasiert verarbeitet
- Sicherheit abhängig vom Betriebssystem und der Laufzeitumgebung
- Nicht als Ersatz für ein physisches HSM bei sehr hohem Schutzbedarf vorgesehen

---

### Entscheidung

#### Standardisierte HSM-Schnittstelle

Aegis verwendet PKCS#11 als Schnittstelle zur Schlüsselverwaltung und Durchführung kryptographischer Operationen.

Die konkrete HSM-Implementierung wird über eine Konfiguration ausgewählt.

Dabei werden insbesondere folgende Parameter konfigurierbar gestaltet:

- PKCS#11-Modulbibliothek
- Token-Identifikation
- Schlüsselidentifikation
- Authentifizierungsinformationen
- Unterstützte kryptographische Mechanismen

Die Authentifizierungsinformationen werden nicht unmittelbar in Konfigurationsdateien gespeichert.

#### Abstraktion der Schlüsselverwaltung

Die Schlüsselverwaltung wird durch eine eigene Schnittstelle von der CA-Fachlogik entkoppelt.

Die Schnittstelle stellt insbesondere folgende Funktionen bereit:

- Generierung asymmetrischer Schlüsselpaare
- Zugriff auf bereits vorhandene Schlüssel
- Bereitstellung des öffentlichen Schlüssels
- Bereitstellung kryptographischer Signaturfunktionen
- Verwaltung der HSM-Verbindung

Die CA-Fachlogik verwendet für Signaturoperationen das Go-Interface `crypto.Signer`.

Dadurch kann die bestehende X.509-Implementierung weitgehend unabhängig von der konkreten Schlüsselverwaltung bleiben.

#### Schlüsselgenerierung

Private CA-Schlüssel werden innerhalb des HSM erzeugt.

Für die erste Version wird ECDSA P-384 gemäß Architekturentscheidung CA-001 verwendet.

Private Schlüssel werden als nicht exportierbar konfiguriert.

Die tatsächliche Durchsetzung dieser Eigenschaft hängt von der jeweiligen HSM-Implementierung und deren Sicherheitsmechanismen ab.

#### Schlüsselverwendung

Kryptographische Signaturen werden durch das HSM erstellt.

Der private Schlüssel wird nicht an die CA-Anwendung übergeben.

Die Anwendung erhält ausschließlich die für die weitere Verarbeitung erforderlichen Ergebnisse, insbesondere:

- Öffentliche Schlüssel
- Kryptographische Signaturen
- Statusinformationen

#### Export und Import

Der reguläre Export privater CA-Schlüssel wird nicht unterstützt.

Öffentliche Schlüssel und X.509-Zertifikate können weiterhin exportiert werden.

Der Import privater Schlüssel ist nicht Bestandteil des regulären CA-Lebenszyklus.

Eine mögliche Schlüsselübertragung oder Wiederherstellung über herstellerspezifische HSM-Mechanismen wird separat betrachtet.

#### Entwicklung und Test

Für die Entwicklung wird zunächst SoftHSM2 verwendet.

Die Anbindung erfolgt über denselben PKCS#11-Adapter, der später auch für kompatible physische HSMs verwendet werden soll.

Dadurch können die grundlegenden Funktionen der Schlüsselverwaltung bereits ohne physische Hardware entwickelt und getestet werden.

Die erfolgreiche Integration mit SoftHSM2 stellt jedoch keinen Nachweis der Kompatibilität mit sämtlichen physischen HSMs dar.

---

### Begründung

Die Entscheidung für eine HSM-basierte Schlüsselverwaltung ergibt sich unmittelbar aus dem hohen bis sehr hohen Schutzbedarf der Certification Authorities.

Insbesondere der private Root-CA-Schlüssel stellt einen besonders schützenswerten Bestandteil der PKI dar.

Durch die Erzeugung und Verwendung privater Schlüssel innerhalb eines HSM wird die Offenlegung des Schlüsselmaterials gegenüber der CA-Anwendung vermieden.

Die Verwendung nicht exportierbarer Schlüssel reduziert das Risiko einer unbeabsichtigten oder unberechtigten Weitergabe.

PKCS#11 ermöglicht die Integration unterschiedlicher HSM-Implementierungen über eine standardisierte Schnittstelle.

Die zusätzliche Abstraktion durch eine eigene Schlüsselverwaltung verhindert eine unmittelbare Abhängigkeit der CA-Fachlogik von einer bestimmten PKCS#11-Bibliothek.

Die Verwendung von `crypto.Signer` ermöglicht die Integration in die bestehenden kryptographischen Funktionen der Go-Standardbibliothek.

SoftHSM2 erlaubt die Entwicklung und Prüfung der PKCS#11-Integration ohne zusätzliche Hardware.

Ein späterer Wechsel auf ein physisches HSM kann dadurch mit begrenzten Änderungen an der Fachlogik erfolgen.

Die konkrete Kompatibilität muss für das jeweilige HSM überprüft werden.

---

### Konsequenzen

- Private CA-Schlüssel werden grundsätzlich innerhalb eines HSM erzeugt.
- Private CA-Schlüssel werden als nicht exportierbar konfiguriert.
- Die reguläre Speicherung privater CA-Schlüssel als PKCS#8- oder PEM-Dateien entfällt.
- Öffentliche Schlüssel und Zertifikate bleiben exportierbar.
- Signaturoperationen werden durch das HSM ausgeführt.
- Die CA-Fachlogik verwendet `crypto.Signer`.
- Die Schlüsselverwaltung wird durch eine eigene Schnittstelle abstrahiert.
- PKCS#11 wird als standardisierte HSM-Schnittstelle eingesetzt.
- SoftHSM2 wird für Entwicklung und Tests verwendet.
- Physische HSMs können über eine entsprechende Konfiguration angebunden werden.
- Herstellerspezifische Besonderheiten werden innerhalb der HSM-Integration behandelt.
- Die Verwendung eines HSM führt zusätzliche Anforderungen an Betrieb, Verfügbarkeit und Wiederherstellung ein.

---

### Offene Architekturentscheidungen

Folgende Aspekte werden in weiteren Architekturentscheidungen konkretisiert:

#### Schlüsselbackup und Wiederherstellung

- HSM-gestützte Backup-Verfahren
- Wiederherstellung nach Hardwareausfällen
- Schutz und Verwaltung von Backup-Schlüsseln
- Vermeidung einer unkontrollierten Schlüsselreplikation

#### HSM-Authentifizierung

- Verwaltung von PINs und Zugangsdaten
- Rollen- und Berechtigungskonzept
- Schutz administrativer Zugriffe
- Trennung administrativer und operativer Funktionen

#### Hochverfügbarkeit

- Redundante HSM-Systeme
- Verhalten bei HSM-Ausfällen
- Wiederverbindung und Sitzungsverwaltung
- Auswirkungen auf die Zertifikatsausstellung

#### Kryptographische Agilität

- Unterstützung weiterer Signaturverfahren
- Prüfung unterstützter PKCS#11-Mechanismen
- Migration auf Post-Quanten-Verfahren
- Umgang mit herstellerspezifischen Einschränkungen

---

[← Zurück zum Inhaltsverzeichnis](../README.md)