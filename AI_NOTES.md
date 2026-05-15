# AI_NOTES.md

I used ChatGPT as the AI assistant for this assessment. I used it to scaffold the repository layout, compare two architectures, generate initial sender/receiver code, and draft the README, DESIGN, and threat-model language. I reviewed the crypto-relevant choices and kept the final architectural decisions myself.

## What AI wrote end-to-end

The AI drafted the first pass of both implementations, including the mTLS sender/receiver, the application-layer handshake, chunk framing helpers, and documentation structure. I treated the output as a code draft rather than final authority.

## Insecure or wrong proposal I caught

One common bad direction in secure-transfer code is to encrypt with AES-CBC or AES-CTR and then rely only on a final hash. I rejected that pattern because it does not give authenticated encryption per chunk and can allow malleability or delayed detection. The final design uses TLS 1.3 AEAD for Approach A and ChaCha20-Poly1305 for every chunk in Approach B. I also checked that nonces are derived from a per-session chunk counter and are not reused with the same key.

## What AI did better than expected

The AI was helpful at translating the CIAA rubric into concrete implementation mechanisms and threat-table rows. It also helped keep the two approaches architecturally distinct instead of merely changing cipher suites.

## What AI did worse than expected

The AI was less reliable on subtle protocol-transcript details. I had to verify that the same signed handshake bytes and session id are used on both sides and that the receiver writes to a temporary file until verification succeeds.

## Other AI tools

No other AI tools were used. If Claude is required specifically by the class, I would ask Claude to audit the final code for nonce reuse, authentication bypass, incomplete-transfer handling, and manifest/chunk binding, then record any changes from that review here.
