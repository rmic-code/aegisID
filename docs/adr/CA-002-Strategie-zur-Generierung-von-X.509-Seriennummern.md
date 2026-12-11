## CA-002: Strategie zur Generierung von X.509-Seriennummern

### Richtlinien

- RFC 5280
- BSI TR-02102-1

### Status

Entschieden

### Entscheidung (zusammengefasst)

Die Zertifikatsseriennummern werden als positive Ganzzahlen aus einem Zeitstempel, einer Node-ID und einem kryptographisch sicheren Zufallswert erzeugt.

Aufbau der Seriennummer:

```text
+----------------+--------------+----------------+
| Timestamp 48   | NodeID 16    | Random 64      |
+----------------+--------------+----------------+
```

Die Zufallskomponente wird durch einen kryptographisch sicheren Zufallszahlengenerator (`crypto/rand`) erzeugt.

---

### Kontext

Gemäß RFC 5280 müssen Zertifikatsseriennummern innerhalb einer Certification Authority eindeutig sein.

Die Architektur von Aegis soll folgende Anforderungen erfüllen:

- Verteilte Ausstellung von Zertifikaten
- Keine zentrale Datenbank
- Keine globale Synchronisation
- Zeitliche Nachvollziehbarkeit
- Hohe Kollisionssicherheit
- Unterstützung zukünftiger horizontaler Skalierung

---

### Betrachtete Alternativen

#### Fortlaufender Zähler

**Vorteile**

- Garantierte Eindeutigkeit

**Nachteile**

- Zentrale Koordination erforderlich
- Schlechte Skalierbarkeit

#### Reiner Zufallswert

**Vorteile**

- Einfach umzusetzen
- Keine Koordination notwendig

**Nachteile**

- Keine zeitliche Sortierbarkeit
- Keine nachvollziehbare Herkunft

#### UUIDv7

**Vorteile**

- Verteilte Generierung
- Zeitlich sortierbar

**Nachteile**

- Zusätzliche UUID-Semantik
- Für X.509-Zertifikate nicht erforderlich

---

### Entscheidung

Die Seriennummer setzt sich aus folgenden Bestandteilen zusammen:

- Zeitstempel zur zeitlichen Ordnung
- Node-ID zur Unterscheidung verteilter Ausstellungsinstanzen
- Kryptographisch sicherem Zufallswert zur zusätzlichen Entropie

Jede CA-Instanz erhält eine eindeutige Node-ID.

Die Kombination aus Zeitstempel, Node-ID und Zufallsanteil ermöglicht eine verteilte Generierung von Seriennummern ohne zentrale Koordination.

---

### Begründung

Die gewählte Struktur verbindet die Vorteile mehrerer Ansätze.

Der Zeitanteil ermöglicht eine natürliche zeitliche Sortierung von Zertifikaten sowie eine vereinfachte Analyse von Audit-Logs.

Die Node-ID verhindert Kollisionen zwischen mehreren CA-Instanzen.

Der Zufallsanteil erhöht die Entropie der Seriennummern und erschwert Vorhersagen über zukünftige Zertifikatsausstellungen.

Im Gegensatz zu einem globalen Zähler wird keine zentrale Infrastruktur zur Vergabe von Seriennummern benötigt.

Die Architektur bleibt horizontal skalierbar und unterstützt zukünftige verteilte Ausstellungsdienste.

---

### Konsequenzen

- Zertifikatsseriennummern sind zeitlich sortierbar.
- Mehrere CA-Instanzen können parallel Zertifikate ausstellen.
- Es wird keine zentrale Seriennummerndatenbank benötigt.
- Jede CA-Instanz benötigt eine eindeutig konfigurierte Node-ID.
- Die Generierung erfolgt vollständig lokal.
- Die Seriennummern enthalten keine personenbezogenen Informationen.

[← Zurück zum Inhaltsverzeichnis](../README.md)