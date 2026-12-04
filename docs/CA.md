# Architekturentscheidungen CA

## CA-001: Auswahl der Signaturverfahren für die RootCA und Intermediate-CAs

### Richtlinien 
BSI TR-02102-1 und SP 800-53 SC-13

### Status

Entschieden

### Entscheidung (zusammengefasst)
Für Root- und Intermediate-CAs werden folgende Signaturverfahren unterstützt:
- ECDSA P-384 (maximale Gültigkeit bis 31.12.2031)

### Kontext

Für die Root CA muss eine kryptographische Strategie festgelegt werden.

Dabei sind insbesondere folgende Anforderungen zu berücksichtigen:

- Eine Root CA stellt einen langfristigen Vertrauensanker dar.
- Die Lebensdauer einer Root CA übersteigt häufig den Zeithorizont aktueller kryptographischer Empfehlungen.
- Die BSI TR-02102-1 weist darauf hin, dass klassische asymmetrische Verfahren langfristig durch Quantencomputer bedroht werden können.
- NIST SP 800-53 SC-13 fordert den Einsatz geeigneter kryptographischer Schutzmechanismen entsprechend dem Schutzbedarf.

### Betrachtete Signaturverfahren

#### RSA-3072

**Vorteile**

- Hohe Interoperabilität
- Langjährig etabliert
- Breite Unterstützung in PKI-Produkten und Betriebssystemen

**Nachteile**

- Große Schlüsselgrößen
- Höherer Rechenaufwand als ECC-Verfahren
- Nicht quantenresistent

#### RSA-4096

**Vorteile**

- Höhere Sicherheitsreserve als RSA-3072
- Weit verbreitet

**Nachteile**

- Sehr große Schlüssel
- Hohe Rechenkosten
- Größere Zertifikate und Signaturen
- Nicht quantenresistent

#### ECDSA P-256

**Vorteile**

- Gute Performance
- Kleine Schlüsselgrößen
- Weite Unterstützung

**Nachteile**

- Geringere Sicherheitsreserve als P-384
- Nicht quantenresistent

#### ECDSA P-384

**Vorteile**

- Hohes Sicherheitsniveau
- Gute Interoperabilität
- Native Unterstützung durch die Go-Standardbibliothek
- Geeignet für Root-CAs mit hohem Schutzbedarf

**Nachteile**

- Nicht quantenresistent

#### ECDSA P-521

**Vorteile**

- Höhere Sicherheitsreserve als P-384

**Nachteile**

- Geringere Verbreitung
- Eingeschränktere Kompatibilität
- Zusätzliche Komplexität
- Nicht quantenresistent


### Entscheidung ausführlich.

Für die erste Version der CA werden die Signaturalgorithmen weiterhin klassisch umgesetzt.

Die Architektur wird jedoch von Beginn an so gestaltet, dass kryptographische Algorithmen austauschbar sind und zukünftig Post-Quanten- oder Hybridverfahren integriert werden können.

Für die Signierung von Root- und Intermediate-CA-Zertifikaten wird zunächst ECDSA P-384 verwendet.

### Begründung

Aktuelle X.509-PKI-Ökosysteme basieren überwiegend auf klassischen Signaturverfahren.

Die in der BSI TR-02102-1 beschriebenen Post-Quanten-Verfahren adressieren primär die Schlüsseleinigung und sind noch nicht allgemein als Ersatz für bestehende PKI-Infrastrukturen etabliert. 

Da klassische asymmetrische Verfahren gemäß BSI TR-02102-1 langfristig durch Quantencomputer bedroht werden können, wird die maximale Gültigkeit von mit ECDSA P-384 ausgestellten Root- und Intermediate-CA-Zertifikaten auf den aktuellen Empfehlungshorizont begrenzt.

Die Begrenzung bis zum 31.12.2031 ist eine Architekturentscheidung dieses Projekts und erzwingt eine erneute Bewertung der Kryptographie vor Ablauf der Vertrauenskette.

ECDSA P-384 bietet ein hohes Sicherheitsniveau, ist weit verbreitet und interoperabel mit bestehenden Werkzeugen und Clients.

Durch die Trennung der kryptographischen Implementierung von der Geschäftslogik bleibt eine spätere Migration auf hybride oder Post-Quanten-Verfahren möglich.

### Konsequenzen

- Root-CA-Zertifikate werden mit ECDSA P-384 erstellt.
- Intermediate-CA-Zertifikate werden mit ECDSA P-384 erstellt.
- Kryptographische Algorithmen werden nicht fest in der Fachlogik verankert.
- Hybridverfahren werden in einer separaten Architekturentscheidung betrachtet.

