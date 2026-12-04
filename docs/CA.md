# Architekturentscheidungen CA

## CA-001: Auswahl der Signaturverfahren für die RootCA und Intermediate-CAs

### Richtlinien 
BSI TR-02102-1 und SP 800-53 SC-13

### Status

Für Root- und Intermediate-CAs werden folgende Signaturverfahren unterstützt:
- ECDSA P-384 (maximale Gültigkeit bis 31.12.2031)
- ML-DSA

### Kontext

Für die Root CA muss eine kryptographische Strategie festgelegt werden.

Dabei sind insbesondere folgende Anforderungen zu berücksichtigen:

- Eine Root CA stellt einen langfristigen Vertrauensanker dar.
- Die Lebensdauer einer Root CA übersteigt häufig den Zeithorizont aktueller kryptographischer Empfehlungen.
- Die BSI TR-02102-1 weist darauf hin, dass klassische asymmetrische Verfahren langfristig durch Quantencomputer bedroht werden können.
- Für den langfristigen Schutz werden in Kapitel 2.4 verschiedene Post-Quanten-Verfahren zur Schlüsseleinigung betrachtet.
- NIST SP 800-53 SC-13 fordert den Einsatz geeigneter kryptographischer Schutzmechanismen entsprechend dem Schutzbedarf.

### Betrachtete klassische Signaturverfahren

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

### Betrachtete neue Verfahren

#### FrodoKEM

Gitterbasiertes Verfahren auf Basis des Learning-With-Errors-(LWE)-Problems.

**Vorteile**

- Konservativer Sicherheitsansatz
- Keine strukturierten Gitter
- Umfangreiche wissenschaftliche Analyse

**Nachteile**

- Große Schlüsselgrößen
- Hoher Speicherbedarf
- Geringere Performance als ML-KEM

---

#### Classic McEliece

Codebasiertes Verfahren auf Basis fehlerkorrigierender Codes.

**Vorteile**

- Sehr hohe kryptographische Reife
- Langjährige wissenschaftliche Analyse
- Konservative Sicherheitsannahmen

**Nachteile**

- Sehr große öffentliche Schlüssel
- Erhöhter Speicherbedarf

---

#### ML-KEM

Vom NIST standardisiertes Verfahren zur Post-Quanten-Schlüsseleinigung.

**Vorteile**

- Aktueller Industriestandard
- Gute Performance
- Effiziente Schlüsselgrößen
- Breite Unterstützung im PQC-Umfeld

**Nachteile**

- Kürzere Analysehistorie als Classic McEliece

---

#### HQC

Codebasiertes Verfahren als Alternative zu gitterbasierten Verfahren.

**Vorteile**

- Alternative Sicherheitsannahmen
- Diversifizierung kryptographischer Risiken

**Nachteile**

- Geringere Verbreitung
- Weniger praktische Implementierungserfahrung

### Entscheidung

Für die erste Version der CA werden die Signaturalgorithmen weiterhin klassisch umgesetzt.

Die Architektur wird jedoch von Beginn an so gestaltet, dass kryptographische Algorithmen austauschbar sind und zukünftig Post-Quanten- oder Hybridverfahren integriert werden können.

Für die Signierung von Root- und Intermediate-CA-Zertifikaten wird zunächst ECDSA P-384 verwendet.

### Begründung

Aktuelle X.509-PKI-Ökosysteme basieren überwiegend auf klassischen Signaturverfahren.

Die in der BSI TR-02102-1 beschriebenen Post-Quanten-Verfahren adressieren primär die Schlüsseleinigung und sind noch nicht allgemein als Ersatz für bestehende PKI-Infrastrukturen etabliert.

ECDSA P-384 bietet ein hohes Sicherheitsniveau, ist weit verbreitet und interoperabel mit bestehenden Werkzeugen und Clients.

Durch die Trennung der kryptographischen Implementierung von der Geschäftslogik bleibt eine spätere Migration auf hybride oder Post-Quanten-Verfahren möglich.

### Konsequenzen

- Root-CA-Zertifikate werden mit ECDSA P-384 erstellt.
- Intermediate-CA-Zertifikate werden mit ECDSA P-384 erstellt.
- Kryptographische Algorithmen werden nicht fest in der Fachlogik verankert.
- Eine spätere Unterstützung von ML-KEM, HQC, FrodoKEM oder Classic McEliece bleibt möglich.
- Hybridverfahren werden in einer separaten Architekturentscheidung betrachtet.

