# Custom Advanced Encryption System Flowchart

This flowchart outlines the advanced encryption logic implemented to secure user passwords in the database.

```mermaid
graph TD
    A[User Password] --> B(Generate Key 1)
    A --> C(Generate Key 2)
    
    subgraph Key Generation Phase
        T[Current Timestamp] --> KR[PBKDF2 Key Stretching]
        S[Cryptographic Salt (os.urandom)] --> KR
        KR --> |600k Iterations| B
        KR --> |600k Iterations| C
    end

    subgraph Encryption Layer 1
        B --> |Encrypt + HMAC| D[Hash 1]
        A --> |Key 1| D
        D --> |Convert to Binary| E[Binary 1]
    end

    subgraph Encryption Layer 2
        C --> |Encrypt + HMAC| F[Hash 2]
        E --> |Key 2| F
    end

    subgraph Encryption Layer 3
        A --> |Convert to Binary| G[Binary Password]
        G --> |PBKDF2 Key Stretching| H[Derived BP Key]
        F --> |Encrypt + HMAC| I[Hash 3]
        H --> |Key| I
    end

    subgraph Final Encryption Layer 4
        F --> |PBKDF2 Key Stretching| J[Derived H2 Key]
        I --> |Encrypt + HMAC| K[Hash 4]
        J --> |Key| K
    end

    subgraph Database Storage
        K --> L[(SQLite Database)]
        S --> L
        T --> L
    end

    style A fill:#4CAF50,stroke:#fff,stroke-width:2px,color:#fff
    style K fill:#F44336,stroke:#fff,stroke-width:2px,color:#fff
    style L fill:#2196F3,stroke:#fff,stroke-width:2px,color:#fff
```

### Security Enhancements:
1. **PBKDF2 HMAC SHA-256 Key Stretching:** Generates keys with 600,000 algorithmic loops to effectively make brute-forcing impossible by tying up attackers' CPU/GPU.
2. **Cryptographic Salting:** Defeats all precomputed hash/rainbow table attacks because each user gets a unique 32-byte randomized salt.
3. **HMAC Integrity (MAC Check):** Every layer of encryption incorporates an HMAC-SHA256 signature to guarantee tampering/bypass manipulation is rejected immediately.
4. **Recursive Key Usage:** Key reuse relies on stretched PBKDF2 derivations to avoid weak predictable entropy bits.
