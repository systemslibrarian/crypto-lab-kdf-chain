# crypto-lab-kdf-chain

## What It Is

crypto-lab-kdf-chain is an interactive browser demo of four key derivation functions: HKDF (RFC 5869), PBKDF2 (RFC 8018), scrypt (RFC 7914), and Argon2id (RFC 9106). It shows what security problem each KDF solves, how their parameters affect cost, and why choosing the wrong one leads to real-world compromise. All four operate under a symmetric security model — they transform shared secrets or passwords into derived key material on top of a keyed hash. HKDF and PBKDF2 use HMAC-SHA-256 directly; scrypt wraps PBKDF2-HMAC-SHA-256 around a Salsa20/8-based mixing core; Argon2id is built on BLAKE2b (RFC 9106 §1), not HMAC-SHA-256. The demo is entirely client-side: HKDF and PBKDF2 use the WebCrypto API; scrypt and Argon2id use @noble/hashes.

## When to Use It

- **You need to teach or learn what KDFs actually do** — the demo derives real keys with real timing so you can see how iteration count, memory cost, and salt affect output and performance.
- **You are choosing between HKDF, PBKDF2, scrypt, and Argon2id** — the built-in decision tree walks through input entropy, multi-key derivation, and FIPS constraints to recommend the right KDF.
- **You want to demonstrate why salt matters** — the salt panel shows identical passwords producing identical output without salt and independent output with salt, making rainbow-table risk concrete.
- **You need to benchmark KDF cost in a specific browser** — PBKDF2 iteration benchmarks and scrypt N-value comparisons use real `performance.now()` timing on whatever hardware you run.
- Do not use this demo for production key derivation — it runs in a browser with no secure memory management, no constant-time guarantees, and user-supplied parameters that may be too weak.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-kdf-chain](https://systemslibrarian.github.io/crypto-lab-kdf-chain/)**

A **guided path** at the top walks newcomers through the demo in six ordered steps; experienced users can jump straight to any panel.

The demo has ten interactive panels. You can derive HKDF keys by entering IKM (the secret you start with), salt, info string, and output length — and watch a two-phase **extract→expand diagram** animate your real bytes flowing salt+IKM into an HMAC box that emits the PRK (a condensed random seed), then the PRK feeding a loop that concatenates T(i-1)‖info‖counter to build T(1), T(2), … so the mechanism is visible, not just the hex; derive PBKDF2 keys with configurable iterations and compare SHA-256 vs SHA-512 timing, with a live **iteration-chain visual** (U₁ → U₂ → … with a running XOR accumulator and a slider) that shows the U₁…Uₙ-XORed mechanism the standard defines — verified byte-for-byte against WebCrypto's own PBKDF2; tune scrypt N/r/p parameters and compare memory cost at different N values; derive Argon2id keys with adjustable time cost, memory cost, and parallelism; see a **memory-hardness visual** whose grid scales to the N (scrypt) / m (Argon2id) you choose and shows 48 GPU cores stalling on the single memory bus while the block fills; run the **KDF chain** (Argon2id → HKDF-Expand fan-out) that turns one password into one key per distinct purpose label — give two branches the same label and the panel flags that they received the same key; run a **cost comparison** that pushes one password through every KDF and renders both your derivation time and the attacker's projected offline crack time; run a decision tree that recommends a KDF based on your constraints; run salt and context-binding demonstrations that show rainbow-table vulnerability, salt protection, HKDF context binding, and domain separation; and run **RFC known-answer tests** that recompute published RFC 5869 and RFC 7914 vectors in your browser and check them byte-for-byte.

Every password-KDF panel also shows an **attacker-cost estimate**: pick a target password — from a reused/leaked-list password up to a strong random one — and see how long an offline search would take on one GPU, a 1,000-GPU farm, and a specialized ASIC. An expandable **"assumptions" note sits inline next to the numbers** (RTX 4090-class hardware, keyspace ÷ 2, ASIC ~5000× for compute-bound / ~5× for memory-bound), so the model's inputs are visible where the numbers are read. The figures use a simplified bandwidth model and illustrative ASIC multipliers. They are teaching estimates, not measured crack rates, universal hardware economics, or security proofs.

## What Can Go Wrong

- **Using HKDF for passwords** — HKDF assumes high-entropy input key material. Fed a low-entropy password, it provides no stretching, and an attacker can brute-force the output at near-hash speed.
- **Low PBKDF2 iteration count** — PBKDF2 is embarrassingly parallel; GPUs can test millions of passwords per second. Below 600,000 iterations (OWASP minimum for PBKDF2-HMAC-SHA-256), offline attacks become trivially cheap.
- **Password salts and HKDF salts serve different purposes.** Use a fresh random salt per password record and store it with the algorithm and work parameters. HKDF’s extract salt is optional, can be public and can be reused under the conditions described in [RFC 5869, §3.1](https://www.rfc-editor.org/rfc/rfc5869.html#section-3.1).
- **Under-provisioning scrypt memory (low N)** — scrypt's security depends on requiring large sequential memory reads. If N is too low, the memory-hardness guarantee disappears and GPU/ASIC attacks become practical.
- **Overstating Argon2id protection** — [RFC 9106 §§1 and 4](https://www.rfc-editor.org/rfc/rfc9106.html#section-1) specify a first half-pass with data-independent memory access followed by data-dependent access. This balances different attack considerations; it does not certify this browser code or all implementations against every side channel. [OWASP's t=2, m=19456 KiB (19 MiB), p=1](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) is a minimum configuration, not a guarantee that offline attack hardware becomes uneconomical. Select memory and time costs for the application and threat model.
- **Reusing HKDF info strings across contexts** — HKDF derives cryptographically independent keys only when the info string differs. Reusing the same info for encryption and MAC keys destroys domain separation and can enable key-reuse attacks.

## Real-World Usage

- **TLS 1.3** — uses HKDF-Expand and HKDF-Extract (RFC 5869) as the key schedule to derive handshake and application traffic keys from the shared secret.
- **Signal Protocol** — uses HKDF with distinct info strings to derive root keys, chain keys, and message keys in the Double Ratchet, providing forward secrecy and domain separation.
- **WireGuard** — uses HKDF in its Noise IK handshake to extract and expand chaining keys and transport data keys from each Diffie-Hellman output.
- **1Password / Bitwarden** — use PBKDF2-HMAC-SHA-256 (or Argon2id in newer configurations) to stretch the user's master password into an encryption key for the vault.
- **Linux libsodium (pwhash)** — uses Argon2id as the default password hashing algorithm, with tunable time and memory cost, to protect stored credentials against GPU and ASIC attacks.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-kdf-chain
cd crypto-lab-kdf-chain
npm install
npm run dev
```

## Further reading

The visible reading section sits outside `<main>`, before the footer. The page and
this list are generated from the same data, `src/reading.json`. DOI metadata, editor
roles and editions of the specifications and the HKDF paper were checked against
Crossref and the RFC Editor on **21 December 2026 UTC**; the research papers added on
**23 December 2026 UTC** were checked against OpenAlex.

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **HKDF design paper.** Hugo Krawczyk. Cryptographic Extraction and Key Derivation: The HKDF Scheme. Advances in Cryptology – CRYPTO 2010, pp. 631–648, 2010. [doi:10.1007/978-3-642-14623-7_34](https://doi.org/10.1007/978-3-642-14623-7_34). Explains the extract-then-expand design behind the HKDF panel and purpose-labelled derived keys.
- **HKDF panel and RFC vectors.** H. Krawczyk, P. Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, RFC Editor, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). Defines the extract and expand operations and supplies the HKDF test vectors.
- **PBKDF2 panel.** B. Kaliski, A. Rusch; K. Moriarty (ed.). PKCS #5: Password-Based Cryptography Specification Version 2.1. RFC 8018, RFC Editor, 2017. [doi:10.17487/RFC8018](https://doi.org/10.17487/RFC8018). Section 5.2 specifies PBKDF2 and its inputs.
- **Offline guessing of real passwords.** Joseph Bonneau. The Science of Guessing: Analyzing an Anonymized Corpus of 70 Million Passwords. 2012 IEEE Symposium on Security and Privacy, pp. 538–552, 2012. [doi:10.1109/sp.2012.49](https://doi.org/10.1109/sp.2012.49). Measures the guessing difficulty of almost 70 million real passwords and estimates only about 20 bits of security against an optimal offline dictionary attack: the offline search that the attacker-cost estimates model, and why HKDF, which adds no stretching, is the wrong KDF for a password.
- **Rainbow tables.** Philippe Oechslin. Making a Faster Cryptanalytic Time-Memory Trade-Off. Advances in Cryptology – CRYPTO 2003, pp. 617–630, 2003. [doi:10.1007/978-3-540-45146-4_36](https://doi.org/10.1007/978-3-540-45146-4_36). Introduces rainbow tables, precomputed hash chains that cracked 99.9% of alphanumeric Windows password hashes in 13.6 seconds from 1.4 GB of tables: the precomputation attack that the salt panel's no-salt demo warns about.
- **scrypt panel and RFC vectors.** C. Percival, S. Josefsson. The scrypt Password-Based Key Derivation Function. RFC 7914, RFC Editor, 2016. [doi:10.17487/RFC7914](https://doi.org/10.17487/RFC7914). Specifies scrypt and supplies the published derivation test vectors.
- **scrypt memory-hardness proof.** Joël Alwen, Binyi Chen, Krzysztof Pietrzak, Leonid Reyzin, Stefano Tessaro. Scrypt Is Maximally Memory-Hard. Advances in Cryptology – EUROCRYPT 2017, pp. 33–62, 2017. [doi:10.1007/978-3-319-56617-7_2](https://doi.org/10.1007/978-3-319-56617-7_2). Proves that scrypt is maximally memory-hard, so its cost is dominated by memory, which costs about the same on dedicated hardware such as ASICs: the property behind the scrypt panel, the memory-hardness visual and the small ASIC advantage in the attacker-cost estimates.
- **Argon2id panel.** A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson. Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications. RFC 9106, RFC Editor, 2021. [doi:10.17487/RFC9106](https://doi.org/10.17487/RFC9106). Defines the Argon2id inputs, output format and implementer test vectors.
- **Attacks on Argon2i.** Joël Alwen, Jeremiah Blocki. Towards Practical Attacks on Argon2i and Balloon Hashing. 2017 IEEE European Symposium on Security and Privacy (EuroS&P), pp. 142–157, 2017. [doi:10.1109/eurosp.2017.47](https://doi.org/10.1109/eurosp.2017.47). Extends memory-reducing attacks to Argon2i-B and Balloon Hashing and finds that Argon2i-B needs more than 10 passes over memory to resist them at practical sizes: the tradeoff weakness of data-independent memory access, which Argon2id uses only for its first half-pass, as the Argon2id panel explains.

<!-- END GENERATED FURTHER READING -->

RFC 7914's Master Catalog identity remains unresolved; its publisher DOI metadata
is verified. No catalog ID is invented. The [verification record](docs/doi-verification.json)
preserves the check scope. This citation update does not complete the full
literature/Accuracy rollout pass.

Long button labels wrap to fit narrow panels. A 320px browser regression checks
the visible DOI list and page reflow, alongside the production accessibility suite.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [KDF Arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/)
- [Bcrypt Forge](https://systemslibrarian.github.io/crypto-lab-bcrypt-forge/)
- [Shadow Vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/)
- [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)
- [MAC Race](https://systemslibrarian.github.io/crypto-lab-mac-race/)

<!-- END GENERATED RELATED DEMOS -->

## Building and Testing

For a production build:

```bash
npm run build
```

To run the test suite (RFC known-answer vectors, chain key-independence, and attacker-cost math) — requires Node ≥ 22.18 for native TypeScript:

```bash
npm test
```

For GitHub Pages deployment:

```bash
npm run deploy
```

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
