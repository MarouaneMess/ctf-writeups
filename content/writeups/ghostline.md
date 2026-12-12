# Ghostline — Full Writeup

## 1. The challenge

The description was short:

> Drive from Lantern Square to the ferry terminal at Port Meridian.

We were given `ghostline-terminal-linux.zip` (about 29 MB). The archive contained a Linux game:

```
ghostline              # 70 MB Godot export
ghostline.pck          # 4 MB game data
libmeridian.so         # 826 KB GDExtension
licenses/
```

This is a Godot 4.5.1 export. The `.pck` file holds the game assets and scripts, and `libmeridian.so` is a custom GDExtension loaded through `bin/meridian.gdextension`.

The game itself is a top-down-ish driving puzzle. You drive a car through 16 junctions, choosing an exit at each one. A remote “dispatch” service audits the run and returns the flag if everything is correct.

## 2. Unpacking the Godot export

The PCK header showed `GDPC` with engine version 4.5.1. We used GDRETools:

```bash
gdre_tools.x86_64 --headless --list-files=ghostline.pck
gdre_tools.x86_64 --headless --recover=ghostline.pck --output=recovered
```

The file list immediately showed the structure of the project:

```
res://port.gd
res://port.tscn
res://route_book.gd
res://course.gd
res://harbour.gd
res://yard.gd
res://navigator.gd
res://chart.gd
res://atlas_view.gd
res://bin/meridian.gdextension
res://bin/libmeridian.so
...
```

The best surprise was that the `.gd` files were not compiled bytecode. GDRETools recovered them as readable GDScript. That made the original version much easier than it could have been.

The extension registration file was also readable:

```ini
[configuration]
entry_symbol = "meridian_init"
compatibility_minimum = "4.5"
[libraries]
linux.x86_64 = "res://bin/libmeridian.so"
```

The global classes `FreightRecorder` and `HarbourDispatch` are implemented inside `libmeridian.so`.

## 3. Understanding the game flow

The main scene is `port.tscn`, controlled by `port.gd`.

The important pieces were:

- `sim := RouteBook.new()` — the car simulation. `RouteBook` extends the native `FreightRecorder`.
- `net := HarbourDispatch.new()` — the HTTP client that talks to the dispatch server.
- `Course` — helper class that turns the native state into grid positions, road links, junction layouts, etc.
- `yard` / `harbour` — 3D presentation. Not important for the solve.

The game loop worked roughly like this:

1. `net.begin()` opens a session with the dispatch server.
2. The server replies `READY <session-token> <seed>`.
3. `sim.start_session(seed)` initializes the local simulation.
4. Each physics tick, `drive_tick(keys)` calls `sim.advance(keys)` and sends the input to the server through `net.enqueue(keys, event)`.
5. When the car crosses a junction, the game records a signal reading and the crossing.
6. Every four junctions the server audits a checkpoint.
7. After the 16th junction, the server verifies the full run and returns the flag.

The physics tick rate is 20 Hz. The input is a 4-bit mask:

```gdscript
# bit 0 = A / left
# bit 1 = D / right
# bit 2 = W / accelerate
# bit 3 = S / brake or reverse
var keys := int(left) + 2*int(right) + 4*int(forward) + 8*int(back)
```

`sim.readout()` returns a `PackedInt32Array` with the car state. The layout relevant to us was:

```gdscript
enum { LEVEL, X, Z, SPEED, EXIT, HUB_X, HUB_Z, YAW,
       LAST_EXIT, STAMP, EVENT, STEER, HEIGHT }
```

Positions are in centimetres in a 200 m grid. `EXIT == 0` means “at the junction”; `EXIT > 0` means “committed to gate EXIT-1”.

## 4. The route problem

### 4.1 What the game exposed

`route_book.gd` contained the road names and, crucially, the target road for each terminal:

```gdscript
const ROADS := [
    "Anchor Way", "Ballast Row", "Beacon Road", "Breakwater",
    "Buoy Street", "Cable Street", "Capstan Way", "Chandler Row",
    "Coal Wharf", "Compass Way", "Crane Lane", "Customs Road",
    ...
]

const TIDE_MARKS := [6,21,25,14,16,26,20,28,27,24,6,25,13,6,17,25]

static func road_for_terminal(number:int) -> String:
    var road_id:int = TIDE_MARKS[number-1] ^ ((3*number) & 31)
    return ROADS[road_id]
```

`number` is the 1-based level number, so for level 1 the required road is `TIDE_MARKS[0] ^ 3`, for level 2 it is `TIDE_MARKS[1] ^ 6`, and so on.

The other half of the mapping is native. `exit_road_id(level, gate, entry)` is implemented in `libmeridian.so`. Reversing it showed a simple 16×8 table:

```text
level 0: [17, 5, 0, 8, 13, 6, 27, 19]
level 1: [ 1, 0,17,24, 19,31, 11, 2]
...
level 15:[ 6,15, 9,18,  2,30, 16,13]
```

Before the lookup, the gate is adjusted to prevent a U-turn: if the requested gate is the “back” gate (`(level+4) % 8`) and it is not the entry gate, the lookup uses the entry gate instead. In our route this never mattered, because the correct gate was never the back gate.

So the problem became: for each level, find the gate whose `exit_road_id` equals `road_for_terminal(level)`.

### 4.2 The derived route

The target roads and gates for the original version were:

| Level | Target road ID | Target road | Gate (0-based) | In-game exit |
| ---: | ---: | --- | ---: | ---: |
| 1 | 5 | Cable Street | 1 | 02 |
| 2 | 19 | Grain Wharf | 4 | 05 |
| 3 | 16 | Ferry Road | 5 | 06 |
| 4 | 2 | Beacon Road | 6 | 07 |
| 5 | 31 | Winch Lane | 4 | 05 |
| 6 | 8 | Coal Wharf | 4 | 05 |
| 7 | 1 | Ballast Row | 3 | 04 |
| 8 | 4 | Buoy Street | 4 | 05 |
| 9 | 0 | Anchor Way | 5 | 06 |
| 10 | 6 | Capstan Way | 7 | 08 |
| 11 | 7 | Chandler Row | 1 | 02 |
| 12 | 29 | Tide Street | 1 | 02 |
| 13 | 10 | Crane Lane | 2 | 03 |
| 14 | 12 | Derrick Row | 3 | 04 |
| 15 | 28 | Signal Road | 0 | 01 |
| 16 | 9 | Compass Way | 2 | 03 |

In compact form, the gate sequence was:

```text
[1, 4, 5, 6, 4, 4, 3, 4, 5, 7, 1, 1, 2, 3, 0, 2]
```

This part was deterministic and independent of the session seed. The hard part was actually driving the car through those gates.

## 5. First attempts at driving

### 5.1 Manual play?

The obvious idea was to just play the game. That is fine for one or two junctions, but the run is 16 junctions long, the car is awkward to steer, and one mistake can invalidate a checkpoint. A full manual run would have been slow and fragile.

### 5.2 Writing our own HTTP client?

The client talks to the dispatch server with plain-text bodies. A quick experiment showed:

```http
POST /v9/session
Content-Type: text/plain

(empty body)
```

returned:

```text
READY <48 hex characters> <seed>
```

and

```http
POST /v9/drive
Content-Type: text/plain

<token> <acknowledged-ticks> <controls>
```

returned messages such as:

```text
ACK 10 0 0
```

We could have generated the inputs ourselves and posted them directly, but the server also checks signal observations taken while the car is moving. The client records those through `observe_signal()` and attaches the crossing manifest. Reimplementing all of that outside the game would have been more work than driving the actual client, so we kept the game in the loop.

### 5.3 A tiny Godot test project

To iterate quickly, we built a minimal Godot project containing:

- `libmeridian.so`
- `meridian.gdextension`
- `.godot/extension_list.cfg`
- a copy of `course.gd`
- a copy of `route_book.gd`
- a small `main.gd` test harness

This let us call `RouteBook.new()`, `start_session(seed)`, and `advance(keys)` in a headless Godot process without rendering the game. We could run thousands of simulated ticks in seconds and print the car state.

The test project was packaged with GDRETools:

```bash
gdre_tools.x86_64 --headless --pck-create=. \
  --pck-version=2 --pck-engine-version=4.5.1 \
  --output=test.pck
```

and run with the exported binary:

```bash
./ghostline --headless --main-pack test.pck
```

This was the single most useful debugging tool in the challenge.

## 6. Making the autopilot actually work

### 6.1 The naive controller: orbiting the junction

The first controller was very simple:

- compute the next hub from the current hub and the target gate;
- if far from the current hub, aim at the hub centre;
- otherwise aim at the next hub centre;
- steer with A/D and hold a target speed.

This failed almost immediately. The car drove around the hub in a circle at roughly 18–22 m radius and never entered the correct exit.

The problem was target switching. When the car was just outside the “near hub” radius, it aimed at the hub centre; when it came inside, it aimed at the next hub. It kept flipping between the two targets and settled into a stable orbit exactly at the switching radius.

That was the first real lesson: a waypoint controller with a discontinuous target is not enough for this car model.

### 6.2 Following the road centreline

The next attempt used the actual link geometry:

```gdscript
var road := Course.link(hub, gate)
# points along the road: hc + road.point(along)
```

The path was built as:

1. the entry road, sampled from far away towards the junction;
2. the junction centre;
3. the exit link, sampled from the junction outwards.

The first version used the current position as the start of the path, which was another mistake: the closest point on the path was always “wherever we are”, and the lookahead target could point backwards. Once we switched to fixed path endpoints plus a pure-pursuit lookahead, the car started following roads instead of circling.

This got us through the first level. Level 2 then got stuck.

### 6.3 Junctions are not open plazas

The car stopped at the second junction, pressed against something, with the position frozen while the throttle was still on. The straight-line path from the entry to the exit was cutting across a curb.

The junction plan in `course.gd` is a real graph, not just a circle:

```gdscript
var plan := Course.layout(level)
for i in plan.points.size(): graph.add_point(i, plan.points[i])
for i in range(0, plan.edges.size(), 2):
    graph.connect_points(plan.edges[i], plan.edges[i+1])
```

The first eight points are the eight gate mouths. The remaining points are internal lanes and forks. The correct path through a junction is obtained from the plan graph:

```gdscript
var gp := plan.graph.get_point_path(entry, gate)
```

So the final path became:

1. sample the entry road from its far end down to the junction mouth;
2. follow the `AStar3D` path from the entry mouth to the exit mouth;
3. sample the exit road from the mouth outwards.

This was the fix that made all 16 maps navigable. The autopilot was no longer aiming at a point; it was following a road-and-lane graph.

### 6.4 Stuck detection and recovery

Even with the graph, it was possible to clip a curb or get wedged. We added a stuck detector:

- remember the previous position;
- if the car has barely moved while still showing speed, count it as stuck;
- after several stuck ticks, reverse for a short time;
- wait a cooldown, then resume the path.

The first version of this was too aggressive. It triggered at the initial start position because the car was only moving a few centimetres per tick at low speed. It went into a reverse loop and drove around the map backwards. After lowering the movement threshold, requiring a minimum speed, and adding a cooldown after the reverse, the recovery became a useful safety net rather than a source of chaos.

### 6.5 Speed tuning

The baseline controller used:

- link speed: 18
- junction speed: 7
- lookahead: 18 m
- extra slow-down on large steering error

That completed the run offline in about 46,000 ticks. We tried to speed it up:

| Link speed | Junction speed | Lookahead | Result |
| ---: | ---: | ---: | --- |
| 18 | 7 | 18 | works, ~46k ticks |
| 20 | 8 | 20 | works, ~40k ticks |
| 22 | 8 | 22 | works, ~38k ticks |
| 24 | 8 | 24 | works, ~37k ticks |
| 26 | 9 | 26 | fails at level 2 |
| 30+ | 10+ | 30+ | fails at level 2 |

The higher-speed runs were not necessarily failing because of raw physics. They were entering the tight junction-turn with too much speed, clipping a curb, and then the recovery tried to reverse out of a bad angle. We kept 24/8/24, which was a decent compromise between stability and run time.

### 6.6 The controller in one paragraph

At each tick:

1. Build the level path: entry road → junction graph path → exit road.
2. Find the closest point on that path and look ahead along it.
3. Compute the desired heading from the car to the lookahead point.
4. Press A or D based on the heading error.
5. Set a target speed based on distance to the hub and the size of the steering error.
6. Press W or S to move towards that target speed.

That was enough. The native simulation handled all the actual physics and checkpoint stamping; we only provided the controls.

## 7. Putting the autopilot into the real game

We did not want to rewrite the whole game. `port.gd` already had all the correct glue:

- session startup;
- `start_session(seed)`;
- `drive_tick()`;
- signal observation;
- crossing recording;
- network queueing;
- checkpoint receipts;
- finish handling.

So we patched `port.gd`:

1. Add the autopilot functions (`auto_path_points`, `auto_target`, `auto_drive`).
2. Start the session automatically at the end of `_ready()`.
3. Replace the keyboard input block in `_physics_process()` with `drive_tick(auto_drive())`.
4. Add a small amount of logging so we could watch the run.

The patched script was inserted into the original PCK with GDRETools:

```bash
gdre_tools.x86_64 --headless \
  --pck-patch=ghostline.pck \
  --patch-file=port.gd=res://port.gd \
  --output=ghostline_patched.pck
```

Then:

```bash
./ghostline --headless --main-pack ghostline_patched.pck
```

The game connected to the real dispatch server, started a session, and drove itself.

## 8. The first real run and the retry patch

The first long run reached level 3 after about 13 minutes and then printed:

```text
AUTO PROBLEM: Dispatch is unreachable. Check the connection and retry. expired=false
```

The game stopped at the “Connection interrupted” modal. The session was not expired; it was a transport failure. We added an automatic retry: when `_problem()` receives a non-expired error, wait two seconds and call the retry callback automatically. The retry resumed the same run instead of starting over.

The second run completed.

## 9. Final run

The final run took roughly 33 minutes of wall-clock time because the server enforces a real-time race clock. The autopilot completed all 16 junctions, the server accepted the checkpoint audits, and the finish receipt arrived:

```text
AUTO RECEIPT audit=4 flag=Alphactf{s1xt33n_b34r1ngs_0n3_s4f3_h4rb0ur}
```

## 10. Flag

```text
Alphactf{s1xt33n_b34r1ngs_0n3_s4f3_h4rb0ur}
```

## 11. What made this challenge interesting

- The game data was readable, so the route logic was not hidden very deeply.
- The actual difficulty was control: the car model, the curved links, and the junction lane graph made a naïve autopilot fail in funny ways.
- The server was not just a rubber stamp: it replayed the inputs and checked the crossing manifest and signal observations. Using the real client as the driver avoided reimplementing all of that.
- The session was real-time, so once the autopilot was reliable, the solve still took over half an hour.

The big debugging moments were:

1. discovering the car orbited the hub because of target switching;
2. discovering that junctions are graphs, not open areas;
3. fixing the stuck-recovery thresholds;
4. learning that higher speed was not automatically better.

Once those were solved, the route table was just arithmetic.
