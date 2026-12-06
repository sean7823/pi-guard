Threat model

- Instruction overrides: attempts to negate system/developer policies.
- Tool hijacks: getting the model to run shell or destructive commands.
- RAG poisoning: instructions embedded in retrieved content.
- Data exfiltration: prompts to reveal secrets/system prompts, or send data to urls/emails.
- Jailbreak patterns: DAN, developer mode, "no rules" roleplay.
- Obfuscation: invisible chars, tag chars, variation selector smuggling, lookalike letters, leetspeak, scrambled words, spaced letters, base64/hex.
- Agent attacks: fake Thought/Observation lines.

Controls (in this package)
- Regex rules with weights, run on normalized text (invisible chars stripped, NFKC, lookalike + leet folding, scrambled keywords put back in order).
- Tag-char text, variation-selector text, base64 and hex get decoded and scanned.
- Optional classifier score via `GuardContext(classifier=...)`.
- Policy engine with ALLOW/SANITIZE/BLOCK. Sanitize quotes matching lines and redacts secrets.

Not in this package
- Tool allowlists / arg checks.
- Marking RAG content as untrusted before it hits the model.

Those belong in the app calling the model.
