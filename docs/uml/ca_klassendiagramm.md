```mermaid
classDiagram
    direction TB

    class RootCA {
        +string Name
        +Signer Signer
        +Certificate Certificate
        +SerialNumberGenerator SerialGen
        +KeyProvider KeyProvider
        +NewRootCA(name, nodeNumber, provider) RootCA
        +CreateECDSA_P384() error
        +CreateRootCACertificate() error
    }

    class KeyProvider {
        <<interface>>
        +GenerateKey(label, algorithm) Signer, error
        +GetSigner(label) Signer, error
        +Close() error
    }

    class LocalKeyProvider {
        -Mutex mu
        -Map keys
        -bool closed
        +NewLocalKeyProvider() LocalKeyProvider
        +GenerateKey(label, algorithm) Signer, error
        +GetSigner(label) Signer, error
        +Close() error
    }

    class PKCS11KeyProvider {
        <<geplant>>
        -PKCS11Config config
        +GenerateKey(label, algorithm) Signer, error
        +GetSigner(label) Signer, error
        +Close() error
    }

    class KeyAlgorithm {
        <<enumeration>>
        ECDSA_P384
        ML_DSA_65
        ML_DSA_87
    }

    class Signer {
        <<interface>>
        +Public() PublicKey
        +Sign(rand, digest, opts) signature, error
    }

    class Certificate {
        +SerialNumber
        +Subject
        +Issuer
        +NotBefore
        +NotAfter
        +SignatureAlgorithm
        +IsCA
        +KeyUsage
    }

    class SerialNumberGenerator {
        <<interface>>
        +GenerateSerialNumber() big.Int, error
    }

    class SerialGenerator {
        +uint16 NodeID
        -uint64 lastTimestamp
        -uint16 counter
        -Mutex mutex
        +NewSerialNumberGenerator(nodeID) SerialGenerator
        +GenerateSerialNumber() big.Int, error
        -nextCounter(timestamp) uint16, error
    }

    RootCA --> KeyProvider : verwendet
    RootCA --> Signer : signiert mit
    RootCA --> SerialNumberGenerator : erzeugt Seriennummer
    RootCA --> Certificate : erstellt

    LocalKeyProvider ..|> KeyProvider : implementiert
    PKCS11KeyProvider ..|> KeyProvider : implementiert

    SerialGenerator ..|> SerialNumberGenerator : implementiert

    KeyProvider ..> KeyAlgorithm : verwendet
    KeyProvider ..> Signer : liefert
```

[← Zurück zum Inhaltsverzeichnis](../README.md)