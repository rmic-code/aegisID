### Schutzbedarf

Die Root CA und die Intermediate-CAs stellen die Vertrauensbasis der gesamten PKI dar. Der Schutzbedarf wird anhand der Schutzziele Vertraulichkeit, Integrität und Verfügbarkeit bewertet.

#### Root CA

| Schutzziel | Bewertung | Begründung |
|------------|------------|------------|
| Vertraulichkeit | Sehr hoch | Die Offenlegung des privaten Root-CA-Schlüssels ermöglicht die Erstellung beliebiger vertrauenswürdiger Zertifikate und kompromittiert die gesamte Vertrauenskette. |
| Integrität | Sehr hoch | Manipulationen an Root-Zertifikaten oder Signaturen gefährden die Vertrauenswürdigkeit der gesamten PKI. |
| Verfügbarkeit | Mittel | Die Root CA wird ausschließlich für administrative Aufgaben wie die Ausstellung oder Erneuerung von Intermediate-CAs benötigt. Eine temporäre Nichtverfügbarkeit beeinträchtigt nicht die Validierung bereits ausgestellter Zertifikate. |

#### Intermediate CA

| Schutzziel | Bewertung | Begründung |
|------------|------------|------------|
| Vertraulichkeit | Hoch | Die Offenlegung des privaten Intermediate-CA-Schlüssels ermöglicht die Ausstellung unberechtigter Endentitätszertifikate. |
| Integrität | Sehr hoch | Manipulationen an Intermediate-CA-Zertifikaten oder Signaturen gefährden die Vertrauenswürdigkeit aller durch diese CA ausgestellten Zertifikate. |
| Verfügbarkeit | Hoch | Die Intermediate CA wird für die laufende Ausstellung, Erneuerung und Sperrung von Zertifikaten benötigt und muss daher regelmäßig verfügbar sein. |

#### Auswirkungen auf die Architektur

Aus dem hohen bis sehr hohen Schutzbedarf ergeben sich folgende Anforderungen:

- Verwendung eines kryptographisch starken Signaturverfahrens.
- Trennung von Root CA und Intermediate CA.
- Möglichkeit zur zukünftigen Migration auf quantenresistente Verfahren.
- Begrenzung der Laufzeit klassischer Signaturverfahren entsprechend aktueller kryptographischer Empfehlungen.
- Entkopplung der kryptographischen Implementierung von der Fachlogik zur Unterstützung kryptographischer Agilität.

[← Zurück zum Inhaltsverzeichnis](README.md)