# Ghostline Revenge — Full Writeup

## 1. The challenge

The description was:

> You might enjoy my game before I migrate it to a new engine.

The download was a Google Drive link to `ghostline-revenge-linux.zip` (about 29 MB). The archive looked almost identical to the original Ghostline release:

```
ghostline-revenge        # Godot 4.5.1 export
ghostline-revenge.pck    # game data
libmeridian.so           # 830 KB GDExtension
licenses/
```

The obvious assumption was that this was the same game with a different route. That turned out to be mostly true, but the route logic had been moved out of GDScript and into the native extension.

## 2. Unpacking and diffing against the original

We recovered the PCK with GDRETools:

```bash
gdre_tools.x86_64 --headless \
  --recover=ghostline-revenge.pck \
  --output=recovered
```

Then we diffed the recovered project against the original Ghostline recovery.

Most files were identical. The interesting differences were:

1. `project.godot` renamed the project to `Ghostline Revenge`.
2. `atlas_view.gd` changed the displayed port name from “Port Meridian” to “Revenge”.
3. `route_book.gd` was reduced to a single line:

```gdscript
extends FreightRecorder
```

Everything else moved into `libmeridian.so`.

This was the point of the revenge version: the road list, the target roads, the stamping logic, and the checkpoint logic were no longer visible in GDScript. The native extension was also larger (830,328 bytes vs 826,232 bytes in the original).

The new extension still exported only `meridian_init`, and the endpoint path changed. The original client used `/v9/session`, `/v9/drive`, `/v9/finish`; the revenge client used a new base path:

```text
/dispatch/bd312c8513b26b9bfa11b0e796508be3
```

The default dispatch host was still the same event server. The protocol shape was unchanged: `READY`, `ACK`, and `FINISH` receipts.

## 3. Reversing the new native route logic

We loaded the new `libmeridian.so` into Ghidra headless and decompiled it. The registration function for `FreightRecorder` showed the available methods:

```text
advance
exit_name
start_session
beacon_offset
readout
gate_slot
exit_road_id
junction_plan
link_profile
link_knots
```

Compared with the original, `move_car`, `stamp_arrival`, and `correct` were gone. The whole route book was now inside `advance(inputs)`.

### 3.1 `exit_road_id` was still a table

The native `exit_road_id` still called the same kind of gate mapper:

```c
slot = adjust_gate(level, gate, entry);
road = table[level * 8 + slot];
```

The adjustment was unchanged: if the requested gate was the back gate `(level+4) % 8` and not the entry gate, the entry gate was used instead.

The new table lived at file offset `0xa6c60` and was 16 × 8 bytes:

```text
level  0: [17, 5, 0, 8, 13, 6, 27, 19]
level  1: [ 1, 0,17,24, 19,31, 11, 2]
level  2: [23,15, 2, 9, 11,16, 20,13]
level  3: [15,13, 6,22, 26,17,  2,18]
level  4: [21,27,18,12, 31,14, 10, 0]
level  5: [16,24, 3, 2,  8,20, 18,27]
level  6: [16,14, 0, 1,  6,30,  9,29]
level  7: [23,17, 0,10,  4,14, 31,22]
level  8: [18,17, 1, 3, 21, 0, 14,20]
level  9: [ 8,27,20,30, 23,16, 18, 6]
level 10: [14, 7,20, 2,  1,16,  3,22]
level 11: [17,29,13,21,  6, 7, 22, 2]
level 12: [28,17,10, 4,  7, 5, 29, 9]
level 13: [24, 7,17,12,  9,13, 22,21]
level 14: [28,27,15, 3, 12,25,  6,18]
level 15: [ 6,15, 9,18,  2,30, 16,13]
```

This was the same table as the original. The difference was in what the game did with the selected road.

### 3.2 The target check moved into `advance`

The native `advance` function is large. The relevant part happens when the car crosses a junction:

```c
stamp = FUN_0011a820(level, table[level * 8 + slot]);
state[STAMP] = stamp;
correct = FUN_0011ac90(level, stamp);
mistakes += (correct == 0);
```

`FUN_0011a820` is a per-road stamp encoder. It starts from a per-level 16-bit seed and then applies a road-dependent rotation, addition, and XOR. The exact switch had 32 cases, one per road ID.

`FUN_0011ac90` is the target check:

```c
return (((level * 0x1f + seed0[level] + stamp * 0xc5) & 0xffff) ^ 0x5ba7)
       == seed1[level];
```

The per-level seeds were stored as 4-byte entries at file offset `0xa6960`:

```text
level  0: seed0=0xa7fd  seed1=0x5024
level  1: seed0=0x9ccd  seed1=0x5150
level  2: seed0=0x6bbf  seed1=0x6eb0
level  3: seed0=0xfeca  seed1=0x50d2
level  4: seed0=0xf186  seed1=0x7df1
level  5: seed0=0xd66c  seed1=0x654d
level  6: seed0=0x2e1f  seed1=0xe892
level  7: seed0=0x1764  seed1=0xbc67
level  8: seed0=0x5811  seed1=0x058e
level  9: seed0=0xbf4e  seed1=0x8071
level 10: seed0=0x59c1  seed1=0x76ab
level 11: seed0=0x4310  seed1=0x4e51
level 12: seed0=0xc26f  seed1=0x0576
level 13: seed0=0xcbea  seed1=0x0a31
level 14: seed0=0xadff  seed1=0x72a3
level 15: seed0=0xba0d  seed1=0x7a88
```

To find the correct exit for each level, we reimplemented both functions in Python and tried all 32 possible road IDs. For every level exactly one road ID matched. Then we mapped that road ID back to the gate via the 16×8 table.

This was effectively the same “find the gate whose road is the target” problem as the original, just with a new target set and a native encoding layer.

### 3.3 Checkpoint auditing

The native `advance` also handles the four-level checkpoint audits. We saw logic equivalent to:

```c
mistakes += wrong;
if (new_level % 4 == 0) {
    if (mistakes == 0)
        event = (new_level == 16) ? 4 : 2;   // accepted
    else {
        event = 3;                            // rejected
        level = block_start;                  // repeat this four-level block
    }
    mistakes = 0;
}
```

In other words, the game checks a block of four junctions at a time. If any junction in the block used the wrong road, the checkpoint is rejected and the game makes you repeat that block. With the correct gates, `mistakes` stays zero and the run proceeds normally.

## 4. The new route

The new target roads and gates were:

| Level | Target road ID | Target road | Gate (0-based) | In-game exit |
| ---: | ---: | --- | ---: | ---: |
| 1 | 0 | Anchor Way | 2 | 03 |
| 2 | 2 | Beacon Road | 7 | 08 |
| 3 | 11 | Customs Road | 4 | 05 |
| 4 | 22 | Keel Street | 3 | 04 |
| 5 | 18 | Gantry Lane | 2 | 03 |
| 6 | 27 | Pilot Street | 7 | 08 |
| 7 | 6 | Capstan Way | 4 | 05 |
| 8 | 22 | Keel Street | 7 | 08 |
| 9 | 18 | Gantry Lane | 0 | 01 |
| 10 | 30 | Union Wharf | 3 | 04 |
| 11 | 2 | Beacon Road | 3 | 04 |
| 12 | 7 | Chandler Row | 5 | 06 |
| 13 | 5 | Cable Street | 5 | 06 |
| 14 | 17 | Foundry Row | 2 | 03 |
| 15 | 12 | Derrick Row | 4 | 05 |
| 16 | 16 | Ferry Road | 6 | 07 |

The compact 0-based gate sequence was:

```text
[2, 7, 4, 3, 2, 7, 4, 7, 0, 3, 3, 5, 5, 2, 4, 6]
```

Again, none of the required gates was the “back” gate for its level, so the gate adjustment did not change the route. That meant the sequence was independent of which direction the car entered the junction from.

## 5. Reusing the autopilot

The great thing about the original solve was that the autopilot only depended on:

- `Course` and the native simulation;
- the `state` readout;
- the junction graph;
- the target gate sequence.

It did not depend on where the route data lived. So the revenge version only needed one change: replace the old gate sequence with the new one.

We rebuilt the offline test project with the new `libmeridian.so` and the new (empty) `route_book.gd`, then ran the controller at:

- link speed 24
- junction speed 8
- lookahead 24 m
- slow-down on large steering error

The offline simulation completed all 16 levels and ended at level 16 with `EVENT = 4` in 33,582 ticks. The stamps matched the native target logic, including the checkpoint events at levels 4, 8, and 12.

This was a good sanity check before spending half an hour on a real run.

## 6. Patch and real run

We applied the same `port.gd` modifications as in the original:

1. Autopilot path built from the entry road, the junction A* graph, and the exit road.
2. Pure-pursuit lookahead.
3. Speed control based on heading error and distance to the hub.
4. Stuck detection with a short reverse and cooldown.
5. Automatic session start.
6. Automatic retry on non-expired dispatch failures.
7. Logging of level changes, ticks, and receipts.

Then we patched the revenge PCK:

```bash
gdre_tools.x86_64 --headless \
  --pck-patch=ghostline-revenge.pck \
  --patch-file=port.gd=res://port.gd \
  --output=ghostline-revenge-patched.pck
```

and ran:

```bash
./ghostline-revenge --headless \
  --main-pack ghostline-revenge-patched.pck
```

The run connected to the dispatch service, started a session, and drove itself through all 16 junctions. The checkpoint receipts were accepted at levels 4, 8, and 12. The whole run took about 30 minutes of wall-clock time because the server enforces the real-time race clock.

At the end:

```text
AUTO RECEIPT audit=4 flag=Alphactf{night_dispatch_bb038ff552e561c2a6895d5f}
```

## 7. Flag

```text
Alphactf{night_dispatch_bb038ff552e561c2a6895d5f}
```

## 8. What changed and what did not

### Changed

- The road list and target logic were removed from GDScript.
- `advance()` now performs the move, stamp, and checkpoint audit natively.
- The target roads were new.
- The dispatch endpoint path changed.
- The route was no longer recoverable by simply reading a script.

### Not changed

- The physics and car model.
- The 16×8 gate-to-road table.
- The junction graph generation.
- The protocol shape (`READY` / `ACK` / `FINISH`).
- The real-time pacing.
- The need to drive the actual client so that signal observations and crossing manifests are recorded correctly.

The revenge version was a good example of moving logic into native code without changing the overall system. Once the stamp encoder and target check were identified, the new route fell out quickly. The reusable autopilot did the rest.

## 9. Lessons from both versions

1. **Recover the project first.** Godot PCKs are often much more readable than they look. GDRETools turned both challenges from “black box” into a normal code-review problem.
2. **Understand the data flow before automating.** The game is not just a car simulation; it is a client that records signals and manifests for a remote audit. Driving the real client avoided a lot of protocol work.
3. **A waypoint follower is not enough for this car.** The junction graph and link centerlines matter.
4. **Failures are informative.** The orbiting car, the curb wedges, and the speed-tuning failures all pointed at specific controller problems.
5. **Native code is still code.** The revenge version hid the route in a larger binary, but the table, stamp encoder, and target check were all recoverable with strings, xrefs, and decompilation.
6. **Checkpoint audits are block-based.** Four levels at a time. A wrong exit does not necessarily end the run immediately; it causes a rollback and repeat.

## 10. Final flags

```text
Ghostline:         Alphactf{s1xt33n_b34r1ngs_0n3_s4f3_h4rb0ur}
Ghostline Revenge: Alphactf{night_dispatch_bb038ff552e561c2a6895d5f}
```
