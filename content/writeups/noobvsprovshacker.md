# AlphaCTF 2026 — noobvsprovshacker

**Category:** Reverse Engineering  
**Difficulty:** Easy  
**Points:** 500  
**Author:** nothoudaifa  
**Flag:** `Alphactf{0010100110011101}`

---

## Challenge description

> show off your redstone skills
>
> Note: This challenge runs on Minecraft 26.3. The given folder is a Minecraft world folder.

The handout was a 1 MB ZIP containing a complete Minecraft Java world. The only hint was that the flag was somehow tied to the redstone circuit inside the world.

---

## 1. First look at the world

After extracting the archive, the structure looked like a normal modern Minecraft world:

```text
The-Challenge/
├── level.dat
├── icon.png
├── data/
└── dimensions/minecraft/overworld/
    ├── region/
    └── entities/
```

`level.dat` told us the world was created with:

```text
Minecraft version : 26.3
DataVersion       : 5023
LevelName         : The Challenge
Spawn             : 0, -11, 0
Generator         : flat desert
```

The spawn point was underground, at `y = -11`. The world itself was a flat sandstone desert with a small built room and, somewhere near the negative coordinates, a redstone contraption.

I wrote a small NBT/Anvil parser in Python because the usual Python NBT libraries were not installed. Region files use the standard MCA layout:

- 8 KiB header: 1024 chunk offsets + timestamps
- each chunk is zlib-compressed NBT
- the root compound contains `sections[]`, each with a block-state palette and packed block indices

The most important part was decoding the modern block palette correctly. In 1.16+ the palette indices do not cross 64-bit boundaries:

```python
def unpack_indices(data, bits, count):
    per_long = 64 // bits
    mask = (1 << bits) - 1
    out = []

    for value in data:
        value &= (1 << 64) - 1
        for j in range(per_long):
            if len(out) >= count:
                break
            out.append((value >> (j * bits)) & mask)
        if len(out) >= count:
            break

    return out
```

That was enough to dump every block in the interesting chunks.

---

## 2. The in-game signs

The first useful discovery was the sign data in the chunk at `(0, 0)`.

Around spawn there were several signs:

```text
good luck
and have fun!

wrap them in the
flag format

the flag is the
concatenation of
the bits that
light the lamp

this is 0
this is 1
```

The last two signs were next to two levers:

- sign at `(5, -11, 2)` says `this is 0`
- lever at `(5, -10, 2)` is **on** (`powered=true`)
- sign at `(7, -11, 2)` says `this is 1`
- lever at `(7, -10, 2)` is **off** (`powered=false`)

That looked like a deliberate hint that the lever convention is inverted: a physically ON lever represents logical `0`, and an OFF lever represents logical `1`.

That detail became important later.

---

## 3. Finding the real circuit

Dumping the redstone blocks showed the main circuit at roughly:

```text
x = -17 .. -5
y = -12 .. -9
z = -20 .. 1
```

The important part was a wall of 16 levers:

```text
lever at (-5, -10, z)   for z = -16 .. -9 and z = -7 .. 0
```

There is a one-block gap at `z = -8`, so the levers are naturally split into two groups of 8:

```text
Group 1: z = -16, -15, -14, -13, -12, -11, -10, -9
Group 2: z =  -7,  -6,  -5,  -4,  -3,  -2,  -1,  0
```

Each group has:

- a vertical redstone dust bus at `x = -12, y = -10`
- one output redstone torch per bit at `x = -11, y = -10`
- a final output path leading to a single redstone lamp at `(-5, -10, -19)`

The initial state of the 16 output torches at `x = -11` was:

```text
z:      -16 -15 -14 -13 -12 -11 -10  -9 |  -7  -6  -5  -4  -3  -2  -1   0
state:    0   1   0   0   0   1   1   0 |   0   1   1   0   1   0   1   1
```

which is:

```text
01000110 01101011
```

In ASCII this happens to be `Fk`, but that was not the final flag.

The circuit is essentially a 16-bit equality lock. Each lever row compares one input bit against a hard-coded bit, and all rows must match before the lamp turns on.

---

## 4. The problem with the levers

The levers are wall-mounted on the chiseled stone brick blocks at `x = -6`.

In my Minecraft 26.3 server test, toggling the levers normally did **not** change any wire or torch state in the circuit. The reason is that a wall lever on the side of a block does not strongly power that block, so the redstone dust on top of / next to the support block does not get powered.

In other words: the levers in the handout are a bit broken as physical inputs.

To still analyse the circuit, I simulated the input electrically:

- replace the support block at `(-6, -10, z)` with `minecraft:redstone_block` → input bit = 1
- replace it with `minecraft:chiseled_stone_bricks` → input bit = 0

This strongly powers the row’s input and produces the same effect the lever was supposed to have.

I then ran a local Minecraft 26.3 server with RCON and queried the circuit state directly:

```text
execute if block <x> <y> <z> minecraft:redstone_wire[power=N]
execute if block <x> <y> <z> minecraft:redstone_torch[lit=true]
execute if block -5 -10 -19 minecraft:redstone_lamp[lit=true]
```

Using a redstone block / chiseled stone brick as the input made it possible to test all 16 bits without relying on the buggy levers.

---

## 5. Finding the accepted 16-bit input

With the support-block trick, the initial torch pattern above lit the lamp:

```text
0100011001101011
```

I also checked whether every bit actually mattered.

Flipping each bit one at a time showed that five positions did not affect the lamp:

```text
z = -16, -14, -9, -4, -2
```

Those rows are not wired into the final output in a meaningful way. The remaining 11 bits are the actual lock:

```text
z:      -15 -13 -12 -11 -10  -7  -6  -5  -3  -1   0
value:    1   0   0   1   1   0   1   1   1   1   1
```

A brute force over the 11 relevant bits confirmed that exactly one combination lights the lamp. So the circuit code itself was not ambiguous; the only question left was how to turn it into the flag string.

At first I tried the obvious encodings:

- `Alphactf{0100011001101011}`
- `Alphactf{Fk}`
- `Alphactf{fk}`
- `Alphactf{466b}`
- `Alphactf{18027}`
- `Alphactf{0x466B}`
- the inverted bitstring `Alphactf{1011100110010100}`

None of them were correct. The missing pieces were the **lever inversion** and the **reading direction**.

---

## 6. Applying the signs’ hint and the physical order

The spawn signs say:

```text
lever ON  -> "this is 0"
lever OFF -> "this is 1"
```

So the logical bits are the inverse of the physical lever states.

Also, the player faces the lever wall from the east and looks west. In Minecraft, when facing west, north (negative Z) is to the right and south (positive Z) is to the left. Reading the levers left-to-right therefore means reading them from `z = 0` down to `z = -16`, not from `-16` up to `0`.

Starting from the physical torch pattern in the original challenge order:

```text
0100011001101011
```

Reverse it to get the left-to-right physical order:

```text
1101011001100010
```

Then invert the bits because ON = 0 and OFF = 1:

```text
0010100110011101
```

Wrapped in the AlphaCTF flag format:

```text
Alphactf{0010100110011101}
```

---

## 7. Final flag

```text
Alphactf{0010100110011101}
```

---

## What made this challenge interesting

- It was not a binary or a script; the “program” was a redstone circuit inside a Minecraft world.
- The world had to be parsed at the NBT/Anvil level.
- The visible levers were not usable in the normal way, so the circuit had to be driven electrically.
- The final twist was entirely in-game: the signs defined an inverted bit convention, and the physical reading order was right-to-left from the challenge’s original Z ordering.
- The obvious binary string and ASCII/hex guesses were all wrong, so reversing the circuit alone was not enough; the in-game formatting hints mattered.
