---
title: "Post-Quantum PCS: FRI Protocol"
---

*My bachelor's thesis in Computer Science at the University of Pisa (A.Y. 2025/2026), supervised by **Prof. Anna Bernasconi** (University of Pisa) and **Dott. Giorgio Dell'Immagine** (zkSecurity). The topic is a transparent, hash-based **polynomial commitment scheme built on the FRI protocol**: what it is, where it sits among the other commitment schemes, how it works, and why it's sound.*

_**Thesis & reference implementation:** [github.com/sofiascalzo/tesi-stark-verifier](https://github.com/sofiascalzo/tesi-stark-verifier) · full PDF: [`tesi/main.pdf`](https://github.com/sofiascalzo/tesi-stark-verifier/blob/main/tesi/main.pdf)._

## Tags

#cryptography #zk #fri #stark #pcs #reedsolomon #babybear #thesis

---

### TL;DR

- A **polynomial commitment scheme** (PCS) lets a prover publish a short fingerprint of a polynomial $f$ and later prove the value $f(z)$ at any point the verifier picks, without revealing $f$.
- The scheme in the thesis is **hash-based**: no trusted setup (*transparent*) and no elliptic curves (*plausibly post-quantum*).
- Its engine is **FRI**, a test that a committed vector is close to a low-degree polynomial. The **quotient technique** turns that test into a proof of a specific evaluation.
- It's proven sound in the **provable regime** (below the Johnson radius), following the 2025 round-by-round analysis of FRI.

```
   f(X) --encode--> Reed-Solomon codeword --Merkle--> commitment (root)
                                                          │
   claim f(z) = v  ──>  q(X) = (f(X) - v) / (X - z)  ──>  FRI(q)  ──>  proof
```

---

### What a Polynomial Commitment Scheme Is

A PCS is the cryptographic version of "seal a polynomial in an envelope, then answer questions about it honestly". It has four algorithms:

| Algorithm | Role |
|---|---|
| $\mathsf{Setup}(\lambda, d) \to pp$ | public parameters for polynomials of degree $\le d$ |
| $\mathsf{Commit}(pp, f) \to C$ | a short commitment $C$ that fixes $f$ |
| $\mathsf{Open}(pp, f, z) \to (v, \pi)$ | the value $v = f(z)$ plus a proof $\pi$ |
| $\mathsf{Verify}(pp, C, z, v, \pi) \to \{0,1\}$ | accept or reject the claim |

Two properties are required:

- **Correctness**: an honest opening always verifies.
- **Binding**: no efficient prover can open the same commitment to two different values at the same point.

**Why it's so central.** Modern proof systems (STARKs, PLONK-style SNARKs, zk-rollups) follow the same recipe: encode a computation as **polynomial identities**, then check those identities at a few **random points**. If two different low-degree polynomials can agree on only a few points, one random evaluation is enough to tell them apart. The PCS is the component that makes "evaluate the prover's polynomial at a random point" trustworthy, so its cost and assumptions largely become the cost and assumptions of the whole proof system.

---

### Where FRI Sits Among PCSs

PCSs are usually classified by the **cryptographic assumption** they rest on, and that choice determines almost everything else: setup, proof size, verifier cost, quantum resistance.

| Family | Example | Setup | Proof size | Verifier | Post-quantum | Homomorphic |
|---|---|---|---|---|---|---|
| **Pairing-based** | KZG | **trusted** (powers of tau) | **constant** (1 group element) | constant (2 pairings) | ✘ | ✔ |
| **Discrete log** | IPA / Bulletproofs (Halo 2) | transparent | $O(\log n)$ | **linear** $O(n)$ | ✘ | ✔ |
| **Groups of unknown order** | DARK | transparent (class groups) | $O(\log n)$ | $O(\log n)$ | ✘ | ✔ |
| **Hash-based (codes + Merkle)** | **FRI**, Ligero, Brakedown, STIR, WHIR | **transparent** | polylog: $O(\log^2 n)$ hashes for FRI | polylog | **✔ (plausibly)** | ✘ |
| **Lattice-based** | various recent schemes | transparent | (active research) | (active research) | ✔ | ✔ |

A second axis is the kind of polynomial: **univariate** (KZG, FRI) or **multilinear** (Brakedown, Basefold, WHIR, used in sumcheck-based systems).

**FRI's position.** FRI is a **univariate, hash-based** PCS. Compared with KZG:

- ✔ **no trusted setup**: the parameters are just public choices (field, domain, rate), and there's no secret "toxic waste" to destroy;
- ✔ **only hashing**: no pairings or discrete logs, so no known quantum attack. Its security reduces to the collision resistance of the hash and to coding theory;
- ✔ **fast prover**: field arithmetic and hashing over **small fields** (32-bit or smaller), with no expensive elliptic-curve operations;
- ✘ **bigger proofs**: tens to hundreds of KB versus a few dozen bytes for KZG;
- ✘ **not homomorphic**: commitments can't be added together, which complicates some aggregation and folding techniques.

That trade-off (transparent, post-quantum and fast to prove, in exchange for larger proofs) is why FRI powers StarkWare's STARKs, Plonky2/Plonky3, RISC Zero and other zkVMs. The same machinery also shows up outside proving computations, for example in **data availability sampling** (FRIDA).

---

### Goals and Features of the Scheme

The thesis develops the scheme from the foundations up to a working construction, with these goals:

- **Transparent**: the setup is only public parameters.
- **Plausibly post-quantum**: security relies only on a hash function.
- **Small-field arithmetic**: everything runs over **BabyBear**, $p = 2^{31} - 2^{27} + 1$. Every element fits in 32 bits.
- **Extension-field challenges**: the random challenges come from the quartic extension $\mathbb{F}_{p^4}$ (~$2^{124}$ elements), so security doesn't suffer from the small base field.
- **Rigorous soundness**: proven in the regime where the guarantees are **theorems** (below the Johnson radius), not conjectures.
- **Non-interactive**: compiled with Merkle trees and **duplex-sponge Fiat-Shamir** (Keccak).

---

### The Ingredients

#### BabyBear and roots of unity

$$
p = 2^{31} - 2^{27} + 1 = 15 \cdot 2^{27} + 1 = 2\,013\,265\,921
$$

Since $p - 1 = 15 \cdot 2^{27}$, the field has **two-adicity 27**: it contains multiplicative subgroups of order $2^k$ for every $k \le 27$, generated by $\omega = \gamma^{(p-1)/2^k}$. These power-of-two subgroups make the NTT (the finite-field FFT) and FRI's halving step possible.

#### Reed-Solomon codes

A polynomial of degree $< \rho|S|$, evaluated on a larger set $S$, is a **Reed-Solomon codeword**:

$$
\mathrm{RS}[\mathbb{F}, S, \rho] = \{ (f(x))_{x \in S} : \deg f < \rho|S| \}
$$

$\rho$ is the **rate** and $1/\rho$ the **blowup factor**. Two distinct low-degree polynomials agree on few points, so two codewords differ in **most positions**. That redundancy is what lets a verifier catch cheating by looking at very few positions.

Distance is the **relative Hamming distance** $\Delta(u, v) = |\{i : u_i \neq v_i\}| / n$, and two thresholds govern soundness:

| Radius | Value | Meaning |
|---|---|---|
| Unique decoding | $\frac{1-\rho}{2}$ | at most **one** codeword lies this close to any word |
| Johnson | $1 - \sqrt{\rho}$ | the list of close codewords is still **small** |
| Capacity | $1 - \rho$ | the theoretical limit (beyond it, lists explode) |

#### From oracle proofs to a single proof (BCS)

FRI is designed as an **Interactive Oracle Proof of Proximity** (IOPP). In each round the prover sends an *oracle* (a long vector) and the verifier replies with a random challenge. At the end the verifier reads only **a few positions** of each oracle. The **BCS transformation** compiles this into one non-interactive proof:

| IOP | Becomes |
|---|---|
| oracle | **Merkle root** of the vector |
| query at position $j$ | the value + its **authentication path** |
| random challenge | **Fiat-Shamir**: hash of the transcript so far |

![[fri-pcs-merkle_tree.png]]
*A Merkle opening: to prove $v_2$, the prover reveals the orange siblings and the verifier recomputes the dashed path up to the committed root. Position binding: one root, one value per position.*

For Fiat-Shamir the thesis uses a **duplex sponge** over Keccak-f[1600]. Data is *absorbed* into the public rate, challenges are *squeezed* out of it, and the hidden capacity carries the security. Chiesa and Orrù (2025) show this construction handles Fiat-Shamir natively, whereas Merkle-Damgård hashes like SHA-256 (used here only for the Merkle trees, where collision resistance is all that's needed) require extra care.

![[fri-pcs-sponge.png]]

---

### How FRI Works

**The problem.** Given a committed vector $f$ on a domain $D$, distinguish (with few queries) between $f$ being a Reed-Solomon codeword and $f$ being **far** from every codeword.

**The idea.** Don't test the degree, **reduce** it. Using the verifier's randomness, the prover halves the degree of the committed polynomial over and over, committing to every step. Once it's tiny, it's sent in the clear. The verifier spot-checks that consecutive steps are consistent. The prover's work is linear in $|D|$, and the verifier's is logarithmic.

> [!note] Proximity, not membership
> FRI proves the committed vector is **close** to a codeword, not that it **is** one: a single corrupted position is practically invisible to a verifier that reads only a few. That's enough, though. Within the unique decoding radius, a close vector determines a **unique** low-degree polynomial, and that's the polynomial the PCS talks about.

#### A domain that halves under squaring

Folding pairs each point $x$ with $-x$, so the domain must be closed under negation, and so must its square, and the square of that, and so on. The domain is a **coset of a power-of-two subgroup**:

$$
D = g \cdot \langle \omega \rangle = \{ g\omega^j \}_{j=0}^{N-1}, \qquad g^2 = \omega.
$$

- $\omega^{N/2} = -1$, so $-g\omega^j = g\omega^{j+N/2}$: the points $x$ and $-x$ sit **exactly half the list apart**.
- Squaring maps $D$ onto a coset of the same shape and **half the size**. Moving to the next round just means $g \leftarrow g^2,\ \omega \leftarrow \omega^2$.
- Using a *coset* rather than the subgroup keeps $D$ disjoint from the trace domain of a full STARK, where constraint polynomials have denominators that vanish.

#### Folding

Split $f$ into even and odd coefficients, $f(X) = f_e(X^2) + X f_o(X^2)$. Because $(-x)^2 = x^2$, one pair of values recovers both halves:

$$
f_e(x^2) = \frac{f(x) + f(-x)}{2}, \qquad f_o(x^2) = \frac{f(x) - f(-x)}{2x}.
$$

A random challenge $\alpha$ mixes them into the **fold**:

$$
f^{(\alpha)}(x^2) = \frac{f(x) + f(-x)}{2} + \alpha \cdot \frac{f(x) - f(-x)}{2x}.
$$

One round **halves the degree and halves the domain**, so the rate stays the same and the next round repeats the exact same step. There's no interpolation: each new value is a local combination of two old ones.

> [!example] One fold in $\mathbb{F}_{17}$
> Generator $3$, $N = 8$: $\omega = 9$, $g = 3$, $D = \{3, 10, 5, 11, 14, 7, 12, 6\}$ (pairs summing to 0 mod 17).
> $f(X) = 1 + 2X + 3X^2 + 4X^3$ gives the codeword $(6, 3, 8, 15, 16, 4, 8, 16)$, with $f_e = 1 + 3Y$, $f_o = 2 + 4Y$.
> With $\alpha = 5$: $f^{(5)} = 11 + 6Y$. The fold formula gives $(14, 16, 8, 6)$ on $D^{(2)} = \{9, 15, 8, 2\}$, which is exactly $11 + 6Y$ evaluated there. Degree $4 \to 2$, domain $8 \to 4$, rate still $1/2$.

#### The three phases

1. **Commit phase**: at each round, Merkle-commit the current codeword → derive $\alpha_r$ from the transcript → fold → square the domain. Stop at a short final layer and send it in the clear.
2. **Query phase**: the verifier samples random positions. For each one, the prover opens the pair $(f(x), f(-x))$ in every layer, i.e. indices $\mathrm{lo} = \mathrm{idx} \bmod \tfrac{n_r}{2}$ and $\mathrm{hi} = \mathrm{lo} + \tfrac{n_r}{2}$, then follows $\mathrm{idx} \leftarrow \mathrm{lo}$ down the layers.
3. **Verification**: rebuild the challenges, check the Merkle paths, and run the **colinearity check**: recompute the fold from the opened pair and compare it with the next layer. $(x, f(x))$, $(-x, f(-x))$ and the folded value at $\alpha$ must lie on one line.

---

### From FRI to an Evaluation Proof

FRI proves something **global** ("this is close to *some* low-degree polynomial"). A PCS needs something **specific** ("the committed $f$ satisfies $f(z) = v$"). One algebraic fact bridges the two.

$$
q(X) = \frac{f(X) - v}{X - z}
$$

> [!info] Proposition: the quotient technique
> $q$ is a polynomial of degree $< d - 1$ **if and only if** $f(z) = v$.
>
> *Proof.* By the factor theorem, $(X - z)$ divides $f(X) - v$ exactly when $f(z) = v$. Otherwise there's a non-zero remainder and $q$ has a pole at $z$.

So **an evaluation claim becomes a low-degree claim**. A true $v$ gives a low-degree $q$, and FRI accepts. A false $v$ gives a $q$ that's far from the code, and FRI rejects. A final **consistency check** ties $q$ to the committed $f$ at every queried point:

$$
q(x)\,(x - z) = f(x) - v
$$

Without it, a cheater could run FRI on some unrelated low-degree polynomial.

> [!warning] The opening point must be outside the domain
> If $z \in D$, then $X - z$ vanishes on a domain point and $q$ isn't defined there. In practice this is harmless: the points opened by an outer protocol are random challenges, which miss the small structured set $D$ with overwhelming probability. Membership is a one-line check, $z \in g\langle\omega\rangle \iff z^N = g^N$.

> [!example] A full opening in $\mathbb{F}_{17}$
> Same $f$ and $D$ as above, opening at $z = 2 \notin D$, where $v = f(2) = 15$.
> $q(X) = (f(X) - 15)/(X - 2) = 7 + 11X + 4X^2$, a genuine polynomial.
> Check at $x = 10$: $q(10)(10 - 2) = 7 \cdot 8 = 5$ and $f(10) - v = 3 - 15 = 5 \pmod{17}$ ✔.
> A false claim $v' = 16$ would need $5 = 3 - 16 = 4$ ✘, and its "quotient" isn't a polynomial at all.

---

### The Three Steps (pseudocode)

```text
COMMIT(f):
    c    <- evaluate f on the coset D            # Reed-Solomon encoding (LDE)
    root <- MerkleRoot(c)
    return root                                  # the commitment C

OPEN(f, z):                                      # requires z not in D
    v <- f(z)
    q <- (f - v) / (X - z)                       # quotient, degree < d-1
    # --- FRI on q ---
    layer <- evaluate q on D
    for each round r while |layer| > final_len:
        root_r  <- MerkleRoot(layer);  absorb root_r into the transcript
        alpha_r <- squeeze challenge from transcript     # in F_{p^4}
        layer   <- fold(layer, alpha_r)                  # half degree, half domain
    absorb final layer;  indices <- squeeze query positions
    for each idx in indices:
        open (lo, hi) pair + Merkle paths in every layer of q
        open f at the same (lo, hi) positions in the commitment C
    return v, proof = (roots, final layer, openings of q, openings of f)

VERIFY(C, z, v, proof):
    replay the transcript -> recompute every alpha_r and the indices
    for each idx in indices:
        check all Merkle paths (q layers against roots_r, f against C)
        for each round r:  colinearity check  fold(lo, hi, alpha_r) == next layer value
        check  q(x) * (x - z) == f(x) - v            # ties q to the committed f
    accept iff every check passes
```

---

### Why It Works: Soundness

Suppose the committed function is **$\delta$-far** from the code. Can a cheating prover still be accepted? The thesis follows the **round-by-round** proof of Garreta, Mohnblatt and Wagner (2025), the simplest known soundness proof for FRI in this form.

A cheater has exactly **two ways to win**:

1. **Folding rescues a far function**: a lucky $\alpha$ turns a far layer into a close one, and from then on everything looks honest.
2. **The queries all miss**: every layer stays far, but the random positions happen to avoid every inconsistency.

**Why folding can't rescue it.** The key tool is **mutual correlated agreement** (from the WHIR analysis, refining the *correlated agreement* of the proximity-gaps work). If a random combination $f_e + \alpha f_o$ is close to the code, then $f_e$ and $f_o$ must agree with codewords on the **same** set of positions, which would make $f$ itself close, a contradiction. Because the agreement set is the *same*, the argument passes cleanly from one round to the next. This is a **theorem**, not a conjecture, as long as $\delta$ stays below the Johnson radius $1 - \sqrt{\rho}$.

> [!info] Round-by-round soundness of FRI (informal, GMW25 Thm 5.2)
> If $f$ is $\delta$-far from $\mathrm{RS}[\mathbb{F}, D, \rho]$ with $\delta < 1 - \sqrt{\rho}$, a cheating prover is accepted with probability at most
> $$
> \varepsilon_{\mathrm{FRI}} = \underbrace{\frac{r}{|\mathbb{K}|} \cdot \mathrm{poly}(|D|)}_{\text{folding}} + \underbrace{(1 - \delta)^{s}}_{\text{queries}}
> $$
> where $\mathbb{K}$ is the challenge field, $r$ the number of rounds and $s$ the number of queries.

The proof follows one bit through the protocol: is the state still **doomed** (far)?

- **The start is doomed**: by assumption.
- **Folding keeps it doomed**, except for about a $1/|\mathbb{K}|$ fraction of unlucky challenges. A union bound over the rounds gives the folding term. This is the **only** place the field size matters, and the reason challenges come from $\mathbb{F}_{p^4}$: the term drops to about $2^{-122}$, negligible for free.
- **Queries catch a doomed final layer**: each query hits an inconsistency with probability at least $\delta$, so $s$ independent queries all miss with probability at most $(1-\delta)^s$.

So the **query term is what sets the security level**.

#### Security vs proof size

In the provable regime each query is worth $-\log_2(1 - \delta) = \tfrac{1}{2}\log_2(1/\rho)$ bits:

$$
\lambda = s \cdot \tfrac{1}{2}\log_2(1/\rho) \quad\Longrightarrow\quad s = \frac{\lambda}{\tfrac{1}{2}\log_2(1/\rho)}
$$

| Rate $\rho$ | Blowup | Bits / query | Queries for 100 bits |
|---|---|---|---|
| 1/2 | 2 | 0.5 | ≈ 200 |
| 1/4 | 4 | 1.0 | ≈ 100 |
| 1/8 | 8 | 1.5 | ≈ 67 |

A **smaller rate** makes each query worth more, so fewer queries are needed and the **proof shrinks**. But the encoded vector gets bigger, so the **prover does more work**. For a 256-coefficient polynomial at 100 bits, the proof goes from ~600 KB (blowup 2) to ~293 KB (blowup 8):

![[fri-pcs-blowup_size.png]]

This is why real systems typically use a blowup of 2 to 8 and add other tricks (below) instead of pushing the rate down further.

---

### Optimisations Used in the Thesis

- **Small field + extension-field challenges.** Arithmetic stays in a 32-bit field (cheap). Only the challenges, and the layers after the first fold, live in $\mathbb{F}_{p^4}$, which gives ~$2^{124}$ elements for the folding term without paying for a big field everywhere.
- **Self-similar coset domain.** Because $g^2 = \omega$, each round's domain is obtained by squaring two numbers. Nothing is recomputed, and the pair $(x, -x)$ is always at distance $N/2$ in memory.
- **Early stopping of the final layer.** Folding stops once the codeword reaches `final_poly_len` and the rest is sent in the clear. Each doubling of this length removes a whole round (one Merkle root and all its query openings) at the cost of a few more values in the final layer.
- **Shared query positions.** The commitment to $f$ is opened at **the same positions** FRI uses on $q$, re-derived from the transcript, so the consistency check costs no extra randomness or rounds.
- **Duplex-sponge Fiat-Shamir.** The transcript is absorbed and squeezed natively by a Keccak sponge, the construction proven sound for Fiat-Shamir by Chiesa and Orrù.
- **Batch openings via the quotient** (theory). Several points can be opened with **one** FRI proof by dividing $f - r$ by $\prod_j (X - z_j)$, where $r$ interpolates the claimed values.
- **Proof-of-work grinding** (prepared in the parameters). Before the queries are fixed, the prover must find a nonce whose hash starts with $g$ zero bits. An honest prover pays once, while a cheater pays on every retry, which adds $g$ bits: $\lambda = s \cdot \tfrac12\log_2(1/\rho) + g$.

### More Advanced Optimisations

These are standard in production systems and are natural next steps:

- **Higher folding arity**: fold by 4, 8 or 16 per round instead of 2, so there are fewer rounds and fewer Merkle trees to open.
- **Leaf bundling**: put $f(x)$ and $f(-x)$ (or a whole coset) in the **same Merkle leaf**, so one authentication path opens the full pair.
- **Merkle caps**: publish the top levels of the tree instead of just the root, so every path gets shorter.
- **Batched FRI**: to commit to many polynomials, run **one** FRI on a random linear combination of them instead of one FRI each.
- **DEEP-FRI / out-of-domain sampling**: open at a random point *outside* the domain to strengthen soundness and get by with fewer queries.
- **Conjectured security**: many deployed systems assume proximity gaps up to (near) **capacity** $1 - \rho$, giving about $\log_2(1/\rho)$ bits per query instead of half that, i.e. roughly half the queries. Proving this is an open problem (the Ethereum Foundation's *RS Proximity Gaps Prize*). The thesis deliberately stays in the proven Johnson regime.
- **STIR and WHIR**: successors to FRI that also **reduce the rate** at each round, cutting the number of queries significantly. WHIR also supports multilinear polynomials and has very fast verification.
- **Circle STARKs**: run FRI-style folding over the circle curve of the Mersenne-31 field, so even smaller, faster fields can be used.
- **Zero-knowledge**: add random masking to the committed polynomials so the openings reveal nothing beyond the claimed evaluations.

---

### Where It Leads

The PCS is the core ingredient of a full **STARK**. Adding an **AIR** (algebraic intermediate representation) that encodes a computation as polynomial constraints, plus the machinery to check them with the quotient technique over the vanishing polynomial $Z_H(X) = X^N - 1$, turns this into a proof system for general computations, the same pipeline that powers StarkNet and modern zkVMs.

---

### References

- Ben-Sasson, Bentov, Horesh, Riabzev, *Scalable, Transparent, and Post-Quantum Secure Computational Integrity* (2018), [eprint 2018/046](https://eprint.iacr.org/2018/046)
- Ben-Sasson, Chiesa, Spooner, *Interactive Oracle Proofs*, TCC 2016, [eprint 2016/116](https://eprint.iacr.org/2016/116)
- Ben-Sasson, Carmon, Ishai, Kopparty, Saraf, *Proximity Gaps for Reed-Solomon Codes*, FOCS 2020
- Garreta, Mohnblatt, Wagner, *A Simplified Round-by-round Soundness Proof of FRI* (2025), [eprint 2025/1993](https://eprint.iacr.org/2025/1993)
- Arnon, Chiesa, Fenzi, Yogev, *WHIR: Reed-Solomon Proximity Testing with Super-Fast Verification* (2024), [eprint 2024/1586](https://eprint.iacr.org/2024/1586)
- Chiesa, Orrù, *Fiat-Shamir via Sponges* (2025), [eprint 2025/536](https://eprint.iacr.org/2025/536)
- StarkWare, *ethSTARK Documentation* (2021), [eprint 2021/582](https://eprint.iacr.org/2021/582)
- Hall-Andersen, Simkin, Wagner, *FRIDA: Data Availability Sampling from FRI* (2024), [eprint 2024/248](https://eprint.iacr.org/2024/248)
- Thaler, [*Proofs, Arguments, and Zero-Knowledge*](https://people.cs.georgetown.edu/jthaler/ProofsArgsAndZK.html) (2022)
- Szepieniec, [*Anatomy of a STARK*](https://aszepieniec.github.io/stark-anatomy/) (2021)
- Ethereum Foundation, [*The RS Proximity Gaps Prize*](https://proximityprize.org)
