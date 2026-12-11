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

[← Zurück zum Inhaltsverzeichnis](README.md)