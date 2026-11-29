# Mystery Characters

## 1. Challenge Description

> What does it mean???
>
> note the flag format is flag{...}

## 2. TL;DR

The picture contains a message written with the Noita alphabet. Matching its symbols to the alphabet table produces `FLAGTHE_GREAT_WORK_OF_ALCHEMY`. `FLAG` is a label, so the flag body is `THE_GREAT_WORK_OF_ALCHEMY`.

```text
flag{THE_GREAT_WORK_OF_ALCHEMY}
```

## 3. Files and Initial Observations

The challenge supplies [`mystery_characters.png`](challenge-file-provide/mystery_characters.png). It contains several lines of geometric symbols. Some symbols repeat, and their shapes look like letters from a constructed alphabet rather than bytes, hexadecimal, or a standard text encoding.

<p align="center"><img src="challenge-file-provide/mystery_characters.png" alt="Provided mystery characters" width="1000"></p>

There is no source code, key, or ciphertext file to process. The useful evidence is the image itself. I checked whether the symbols belonged to a known alphabet before trying any general cipher analysis.

## 4. Detailed Problem Analysis

The symbols match the Noita alphabet used in the game *Noita*. That gives a direct substitution table: each glyph corresponds to a letter, and the order in the image supplies the message order. This challenge uses the alphabet, not the separate Noita eye-message puzzle.

I entered the glyphs into the [Noita Alphabet decoder on dCode](https://www.dcode.fr/noita-alphabet). The screenshot below shows the decoder result and mapping:

<p align="center"><img src="img/noita-decoder.png" alt="Noita decoder result" width="1000"></p>

The decoded string begins with `FLAG` and continues with `THE_GREAT_WORK_OF_ALCHEMY`. Since the challenge separately specifies the `flag{...}` format, the leading word is a label rather than part of the body. The underscores remain part of the decoded text.

This is why looking for a known alphabet is the right first step here. There is no key to recover and no cryptographic primitive to attack; the image changes how the message is represented.

## 6. Exploitation Walkthrough / Flag Recovery

1. Open the supplied PNG and compare the repeated glyph shapes.
2. Select the Noita alphabet in dCode.
3. Translate the symbols from left to right and top to bottom.
4. Read the result:

   ```text
   FLAGTHE_GREAT_WORK_OF_ALCHEMY
   ```

5. Drop the `FLAG` label and wrap the remaining text in the requested format:

   ```text
   flag{THE_GREAT_WORK_OF_ALCHEMY}
   ```

This is a visual transcription task: the meaningful work is identifying the symbol table and applying it to the image. A numeric solver would not perform that recognition step.

## 7. Final Solver Logic

The effective mapping is `Noita glyph → Latin character`. Preserve the glyph order, remove the decoded `FLAG` label at the start, and wrap the rest in `flag{...}`. The screenshot is included so another player can compare the mapping without relying on the final answer alone.

## 9. What We Learned

Unusual symbols do not automatically mean encryption. Repeated shapes, word lengths, and separators can point to a substitution alphabet. Checking for a known writing system can turn an apparent cipher into a straightforward transcription.

## 10. References and further reading

- [dCode Noita Alphabet](https://www.dcode.fr/noita-alphabet)
