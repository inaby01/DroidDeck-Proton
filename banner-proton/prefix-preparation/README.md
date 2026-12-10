# Prefix preparation

This tool prepares game prefixes for SoftDenchi games on DroidDeck. It places a dedicated
preparation Proton slot (`SoftDenchi-Prep-Proton <upstream>-softdenchi-r<N>`), creates a new
prefix for each registered game, puts the game's declared dependencies into it (prefix DLLs,
the SoftDenchi runtime), and assigns the game to the slot in DroidDeck's settings. It runs on
the device inside DroidDeck's Ubuntu runtime. Everything is read-only until the operator
confirms what was listed, with one exception: opening `recovery.sh` 7 or 10 first continues an
earlier, confirmed operation of that kind that stopped part way (asked first when it would be the
first write of a newer tool version). The confirmed steps write only their own new files, the
game's own entries in DroidDeck's three settings files (with backups), the removal of one game's
prefix (`recovery.sh` 7 only), and the removal or in-place replacement of a preparation Proton
(`recovery.sh` 10 only); existing prefixes are never adopted.

Current version: 1.4.3 (`VERSION` in `preparation_common.py`). The on-screen text is Japanese. Every
script shows the version and the bundle (payload archive name and the first 12 digits of its
SHA-512) first, and every result JSON carries them as `bundle_identity`.

## Contents

- [The four scripts](#the-four-scripts)
- [DroidDeck differences](#droiddeck-differences)
- [Before updating DroidDeck](#before-updating-droiddeck)
- [Running without proot (recovery.sh 11-13)](#running-without-proot-recoverysh-11-13)
- [Replacing an earlier tool version](#replacing-an-earlier-tool-version)
- [What a preparation does](#what-a-preparation-does)
- [Moving games to a new Proton and reverting](#moving-games-to-a-new-proton-and-reverting)
- [Repairing an assignment (recovery.sh 8)](#repairing-an-assignment-recoverysh-8)
- [Accepting a changed game (recovery.sh 9)](#accepting-a-changed-game-recoverysh-9)
- [Preparing a game again (recovery.sh 7)](#preparing-a-game-again-recoverysh-7)
- [Tidying up preparation Protons (recovery.sh 10)](#tidying-up-preparation-protons-recoverysh-10)
- [What the slot check accepts](#what-the-slot-check-accepts)
- [Records and private data](#records-and-private-data)
- [Diagnostic log of the SoftDenchi installer](#diagnostic-log-of-the-softdenchi-installer)
- [The bundle (bundle.json)](#the-bundle-bundlejson)
- [Building the scripts and measuring the runtime](#building-the-scripts-and-measuring-the-runtime)
- [Tests](#tests)
- [Limits](#limits)
- [Removed in 1.0.1](#removed-in-101)

## The four scripts

A bundle produces four scripts. Each embeds the same sources and the bundle, and runs on its
own (`bash prepare.sh`, no arguments). Assets (the payload archive, the SoftDenchi installer,
prefix DLLs) are read from the folder the script is in.

| Script | Use | Writes |
| --- | --- | --- |
| `prepare.sh` | Lists everything this bundle would do (placement, moves, new and resumed preparations), then one yes/no confirmation runs all of it. | yes |
| `status.sh` | DroidDeck differences, the placed preparation slots, unreadable records and the state of each game this tool initialized. | result JSON only |
| `diagnose.sh` | Measures DroidDeck's runtime (OS, DroidDeck's scripts, hook libraries, label, umask, environment presence) and lists each item next to the bundle's `runtime_reference`, marked as required (a write stops) or difference (confirmed, then written), with the verdict of the write check. Then the read-only check before DroidDeck is updated (see "Before updating DroidDeck"). | result JSON only |
| `recovery.sh` | Rare operations, see below. | per operation |

`recovery.sh` offers:

1. Prepare one game (a game the batch run does not prepare: a non-ASCII EXE path, a profile
   choice, resuming).
2. Move one game to the new Proton.
3. Revert a game to the previous slot.
4. Initialize a new prefix only (before 5; the game is not started).
5. Install SoftDenchi with its installer window (to read the licence on screen, or when the
   silent installation installed nothing).
6. Read the SoftDenchi state (Wine is not started; when a leftover SdProxy of the prefix still
   runs, it offers to send it SIGTERM after a separate confirmation).
7. Prepare a game again under the same registration (see below).
8. Bring an assignment back to one preparation slot (see below).
9. Accept a changed game EXE or registration name (see below).
10. Delete, replace or tidy up preparation Protons (see below).
11. Write the user SID value of a prepared game that has none (see "Running without proot").
12. Put links and the loader files' modes back from a backup made by `diagnose.sh`.
13. Put `user.wine.sd` and modes under `ProgramData` back from such a backup.

Operational notes:

- Guidance names these scripts. `menu_ref` / `one_pass_ref` in `preparation_selection.py` map
  the earlier menu numbers 8, 9, 10 and 12 to `recovery.sh` 5, 6, 4 and 1.
- The slot's `user_settings.py` sets only `PROTON_SOFTDENCHI_CLEANUP=1`. Proton's debug log is
  off; add `PROTON_LOG=1` to one game's environment in DroidDeck to collect it.
- Only `cleanup` is accepted as installation mode, and only archives named
  `DroidDeck-Proton-<upstream>-softdenchi-r<N>-aarch64.tar.gz`.
- When the bundle enables it (`diagnostics.installer_log`), the installer log of a preparation
  is always collected privately (a preparation cannot be repeated after a stop) and copied to
  the shared folder only after a stop and a confirmation.
- An interrupted placement of the bundle slot (an installation record left `running` or
  `needs-inspection`) is listed by `prepare.sh` as "finish the placement record". Under the
  slot lock the tree is verified again, then each record is finished on its own: a
  `publish-intent`, `published` or `post-verified` record becomes `installed-tree-verified`
  when its staging wrapper is gone or empty; a `publish-intent` record whose tree is still in
  staging, and an earlier running record, become `failed` (staging kept). A run that finishes
  only some records shows them as partly finished and goes on. The slot then counts as placed,
  so a later Proton update can move games from it. A matching slot with no record that this
  tool placed it is not finished; the list names it under "しないこと" (not done).
- While `recovery.sh` 10 has not finished a removal or replacement of the bundle slot, nothing
  of that slot is placed, completed, saved or assigned; the list and the other operations name 10.
  While `recovery.sh` 7 has not finished moving a game's records, that game is not prepared or
  assigned; they name 7.
- Removed in 1.0.1: the earlier numbered menus, the separate placement entry and the old
  command-line modes. See [Removed in 1.0.1](#removed-in-101).

### prepare.sh

- The list is read-only (no locks, no store creation, no Wine). It shows "to do" items (place
  the bundle slot, finish a placement record, save the slot's verification data, move or align
  games, resume, prepare new registrations) and "not done" items with their reason in words
  (the status check uses the same text).
- Registrations with a prefix but no record of this tool are grouped once; the tool never
  adopts an existing prefix. New registrations get `game_preparation.default_profile`, or the
  only profile without a pinned EXE hash; with two or more such profiles and no default they
  are listed as not done. Non-ASCII EXE paths are left to `recovery.sh` 1.
- When a SoftDenchi installation is listed, the installer name, hash, arguments and the
  licence sentence are shown; the one confirmation includes that consent and the SdProxy
  SIGTERM rule.
- A game whose settings already name the bundle slot but has no completed binding record (for
  example after it was prepared again) is listed to be bound, which writes the record without
  changing the settings. "Ready" needs a completed record.
- Without the bundle slot, only the placement is listed. It uses an automatically chosen
  confirmation registration (registrations assigned to a preparation slot first, then by
  number); the game is only read, never started. The list is then built again and confirmed a
  second time. The result keeps the differences of the placement screen in
  `placement.runtime_drift` (empty when there were none); the top-level `runtime_drift` is that
  of the latest confirmation screen. When no registration can confirm, the skipped ones and
  their reasons are shown with the advice to register one game first.
- Running: each step plans again under its own locks and compares what it would write with
  what was listed (the game's entries in `games.json`, `state.json` and `config.vdf`, the move
  decision, the one-pass fixed values). A game stopped before writing is skipped; a stop after
  a game started writing, or a failure not about that game (opening the private store, a lock
  held elsewhere), ends the run. Outcomes per game: done, not started, stopped before writing,
  partially applied (with the stage, and the binding backup when it exists).
- Progress (`batch-runs/`): before a step writes, the record ID it will use (`trial_id`, prefix
  DLL `record_id`, `install_id`, `binding_id`) is saved. The next `prepare.sh` reconciles an
  unfinished run from those IDs and the private records. A binding whose changed files all
  hold their new bytes, or whose own entries all assign its slot, is shown as "only the final
  check is missing".
- Do not start games from DroidDeck while `prepare.sh` runs.

### status.sh

No locks, no store creation, no Wine and no SdProxy stop. In this order it shows, and keeps in
the result; a failure of one part does not stop the others:

1. The tool version and bundle.
2. What differs from the bundle's `runtime_reference`, and a required item that is not met
   (see [DroidDeck differences](#droiddeck-differences)).
3. The bundle slot (payload verified once; unplaced or not matching).
4. Every `SoftDenchi-Prep-Proton ` folder in `compatibilitytools.d`: its placement record
   (recorded, unfinished, none), its saved verification data (usable, different, unreadable,
   other rules, none), whether its contents match that data, and what names it: every
   `CompatToolMapping` entry of `config.vdf` (the default included), every game in
   `games.json`, `games_applied`, `default`, `pending` and `auto` of `state.json` (not `tools`),
   and `dir` in `request.json`.
5. Names of unreadable records, unfinished asset copies and leftover hidden folders, and the
   number of records only 1.0.0 and earlier wrote (they are not read).
6. Per game: the initialization record, the profile, the names the three settings files hold,
   whether the registration and EXE are those measured at initialization or accepted since
   (`recovery.sh` 9), the state of the binding records (and `recovery.sh` 8 when it applies),
   the dependency states and the next step.

Unfinished operations of `recovery.sh` 7 and 10 are listed with the records.

Dependency states are judged with the bundle slot when it verifies, else with the saved data of
the preparation slot the game is assigned to (no payload or runtime check needed). The latter
needs all three settings files to name that slot and its contents to match the saved data; the
screen and the result (`dependencies_slot`) name it. Otherwise the reason is shown and the
states are not judged. The next step
needs the required items and a verified bundle slot; it comes from the same read-only evaluation
the one-pass run uses before its confirmation (`evaluate_resume`). "Ready" means every
dependency is verified and the game is bound. A running game, or a read that changed underneath,
is shown as not checkable. A process of the same owner whose environment cannot be read counts as
running. The result JSON keeps, per game, the counts of every such check `status.sh` made for it
(`process_observations`: which check (`next-step`, `dependencies` or `move`), running, unreadable,
inspected, and the reads that failed, without process IDs or contents; up to 32 per game, then only
their number as `omitted`; 1.4.2). When the
registration list cannot be read, parts 1-5 and the IDs that have records are still shown.

## DroidDeck differences

The runtime check separates what the tool uses from what it only compares
(`preparation_runtime_context.py`, `preparation_customization.py`).

| Item | Treatment |
| --- | --- |
| aarch64 CPU; umask 0022 or 0077 equal to the reference | required |
| The three hook libraries named by the wrapper template (see below) readable arm64 shared objects, with the program header table and every loadable segment inside the file (headers read, not loaded) | required |
| `steam-compatibility` readable, with wrapper templates that can be taken from it and that produce registration files the check after publication accepts | required |
| The bundle's reference names at most one library per role | required |
| A label, when present, that can go into a tool's display name | required |
| Inherited `LD_PRELOAD` / `LD_AUDIT` known, `PROTON_USE_PIPEWIRE` and passed values well formed | required |
| Hashes and execute bit of `steam-compatibility`, `droiddeck-proton-run`, `droiddeck-game-env` (the last two may be missing), library hashes compared by role | difference |
| OS version, label, presence of the five environment variables | difference |

- The templates are judged by shape (1.3.0, DroidDeck 0.7.1 and 0.7.11; 1.4.2, 0.8.0). The parts
  inserted into the wrapper and their order come from DroidDeck's `extra_wrapper_sh`, which is
  parsed, never run: exactly one module-level function of that name, no decorator, one positional
  argument, a single `return (EXTRA_WRAPPER_SH % arg).replace('here=$(dirname "$0")',
  'here=$(dirname "$0")\n' + A + B + ..., 1)` with at least one part and no part twice. `arg` may
  also be a non-empty tuple of only that argument, `(arg, arg)` in 0.8.0: the wrapper is filled with the entry
  in as many places. Each part, `EXTRA_WRAPPER_SH`,
  `EXTRA_WRAPPER`, `EXTRA_COMPAT_TOOL_VDF` and `EXTRA_MANIFEST_VDF` is bound exactly once in the
  whole module, by a plain assignment of a string literal (no augmented assignment, `global`,
  star import, annotation or other binding), plus the expected wrapper name, fillable placeholders
  and exactly one insertion point. A part DroidDeck adds is taken in as it is; a change to the
  wrapper made outside `extra_wrapper_sh` is not noticed.
- The hook libraries are named by two lines of `EXTRA_WRAPPER_SH`:
  `for fake in /usr/local/lib/<input>.so /usr/local/lib/<session>.so; do` and
  `audit=/usr/local/lib/<audit>.so`, each exactly once, three different names of the form
  `[A-Za-z0-9_-]+\.so`. `LD_PRELOAD` is session then input, `LD_AUDIT` the audit library, as
  before. They are compared with the bundle's reference by role: the reference's role comes from
  its name (`libfakeinput.so`, `lib(bl|dd)session.so`, `lib(bl|dd)audit.so`); another name is one the
  bundle does not have. A difference names both the measured and the bundle's library. A reference
  measured under 0.7.1 can be used under 0.7.11: the renamed libraries and the helper are differences.
- Without a required item, writes stop. Differences are listed in the confirmation of a write
  with the statement that the state has not been checked; no extra question is asked. The
  measured identity and differences of that screen are held through every writing step of the
  run; a change stops before writing. Results record them as `runtime_drift`.
- `recovery.sh` 3 and 7 do not use the runtime check.
- `recovery.sh` 6 reads the SoftDenchi state with only the initialization record, the game
  identity and the prefix; it offers the SdProxy stop only when the full recheck passes.
- What this gives up: a change in DroidDeck's scripts, libraries or label can be written over
  after one confirmation, and a change to the launch assumptions the tool copies by hand is not
  noticed when the shapes are unchanged.

## Before updating DroidDeck

`diagnose.sh` (1.3.0) also reads, without writing or changing any permission, what DroidDeck 0.7.11
would do on its own after the update (`preparation_update_check.py`). Each part runs on its own; a
part that cannot be read is "not decided", never "none", and stops the update.

- The runtime version (`/.version`, trimmed like DroidDeck's `String.trim()`), to be compared by hand
  with the published catalog.
- Interrupted package installs (`/.droiddeck-pkg-*.installing`), which the app resumes on open.
- Queued Windows component swaps: a Proton with a part in `queued` of `components/state.json` of the app's
  files folder (the parent of the session folder `DD_LAUNCH_DIR`/`BL_LAUNCH_DIR` names), or an
  unfinished save (`state.pending.json`). A broken `state.json` or a missing `components` folder
  (the app makes it whenever it touches components) is not decided. A Proton left with nothing
  queued (after a cancelled swap) is not a swap; the app only saves its state again on open, and the
  result counts such entries (`queued_empty_protons`).
- Per registered added game, for every `compatdata` folder `droiddeck-proton-run` could pick for it
  (a folder, or a link to one, whose decimal name equals the ID modulo 2^32, such as `-1` or `0007`;
  a `compatdata` that cannot be listed, or a name that cannot be told to be a folder or not, is not
  decided): the owners of the Wine
  security descriptors (`user.wine.sd`) under `pfx/drive_c/ProgramData`, in the range
  `droiddeck-game-env`'s `heal_shared_data` examines, and how many it would remove (owner
  `S-1-5-21-*-1000` other than the current user's SID, computed from `/etc/machine-id` and the
  user ID as it does; when `/etc/machine-id` cannot be read, DroidDeck's fallback SID, and the result
  says so as `machine_id: fallback`). What it would read but this check cannot (no read permission it would add
  itself) is not decided. Like the app, it enters a folder whose descriptor stays only when its
  owner can read and enter it. A `ProgramData` link or other file type is not examined by it either.
  DLLs moved aside as `*.dll.foreign-arch[.<n>]` in `system32` and `syswow64` are listed.
- The result names the reasons not to update yet (`stop_reasons`). When the Steam or settings
  folder does not pass the path checks (for example a link on its path), the rest is still measured and saved
  (never into where the folder really is), and the result lists it under `unchecked_folders`.

## Running without proot (recovery.sh 11-13)

DroidDeck 0.7.11 can run a game without proot ("proot なしで実行"; `DDNATV_ROOT` is set), and 0.8.0
always does when its runtime has the hook and the loader (the option was removed; 1.4.2 read 0.8.0
on a device, 2026-12-10). There
`getuid()` is 0, so the user SID Wine uses (`S-1-5-21-<machine-id>-<uid>-1000`) cannot be computed.
DroidDeck's hook there reports `stat` owners as 0 while `fstat` reports the real ones. Only when
`DDNATV_ROOT` is set, the scripts:

- make `fstat` report the owners `stat` reports (once, at the start, when `getresuid()` differs from
  `getuid()`), and compare `/proc` owners with the kernel's `fstat`, as before;
- take a process's program from the `exe` link's target (every `exe` stats as the loader; a loader
  itself is not known, and no program is known when no loader could be read);
- drop `DDNATV_ROOT` from the front of the script folder and the inherited `LD_PRELOAD`, in any
  spelling of it (1.4.2): as written, with its links resolved, or the shortest leading folders of
  the value that resolve where it does (at most 32 folders, all of them there, and no empty, `.` or
  `..` part in the value). The hook names the libraries it adds with the root as the
  kernel names it (`/data/data/…` for `/data/user/0/…`), what the app set keeps its own spelling, and
  `DDNATV_ROOT` itself is the kernel's where the hook added it to a program started without it.
  Leave the hook
  (`/usr/lib/libddnatv-hook.so`) and DroidDeck 0.8.0's LSE emulator
  (`/usr/local/lib/droiddeck-lse/liblse_emu.so`, on a CPU without the LSE atomics) out of the latter;
- read the added-games list under `/data/user/0` through `/data/data` when the former is that link;
- use glibc's `pidfd_open`/`pidfd_send_signal` when Python's answer `ENOSYS`.

- 1.4.2 writes without proot only what 1.4.1 could, as up to 1.4.1 the runtime check stopped the
  rest there (writing without proot is left to a later version). 1.4.3 opens moving to a new
  preparation Proton there, for DroidDeck 0.8.0, which always runs without proot: `prepare.sh`
  places the Proton and moves games to it (it lists new games and games to resume under what it
  does not do), and `recovery.sh` 2 moves one game, both with the SID conditions below. Without
  proot `prepare.sh` saves the slot data or finishes a placement record only together with a move
  (placing saves the data itself). As the slot check accepts DroidDeck's hook's rewrite of a static
  program (see "What the slot check accepts"), `recovery.sh` 3 and 8 can go back to a preparation
  Proton whose zenity the hook rewrote (r2), the way back of a move. `recovery.sh` 5 says so and
  changes nothing. `recovery.sh` 6 only reads the state (no lock, no stop signal),
  and 8 offers only the other placed preparation Protons, with the checks of 3, not this bundle's.
  `recovery.sh` 3 and 9 use no runtime check and are unchanged. `status.sh` and `diagnose.sh` (without
  the backup) read DroidDeck as above. The rest of this list is what the operations do under proot
  as user ID 0, and what the code keeps for running without proot later.
- `recovery.sh` 1 and 4 (preparing a game), the writes that need preparing again afterwards
  (`recovery.sh` 7 and 10), 11, 12 and 13 run only under proot as an ordinary user. Without proot,
  or as user ID 0, they say so and change nothing. `prepare.sh` still places the Proton and moves
  games there; it lists new games under what it does not do. Without proot 1.4.1 resumed a game
  only when the prefix has the value and the Proton reads it (as for `recovery.sh` 5); 1.4.3
  lists it under what it does not do (the code stays, `RESUME_WITHOUT_PROOT`); as user ID 0
  under proot it lists resumed games under what it does not do too (as `recovery.sh` 1 refuses).
  `status.sh` shows the same stop as the game's next step. Without proot it also says once, before
  the games, which operations this version does not do there: a next step it shows that is one of
  them is the one under proot (1.4.2, `run_mode.held_without_proot`).
- A preparation (one pass and `recovery.sh` 4) computes the SID before the initialization, keeps it
  in the initialization record (`user_sid`) and writes it to the prefix as `pfx/.softdenchi-user-sid`.
  A preparation Proton that ships `softdenchi_user_sid_support` uses that value when it runs
  without proot. `recovery.sh` 11 adds the value to a game prepared without one (1.3.0 and
  earlier); it does not rewrite the record, and it stops when the SID differs from the one the
  record keeps or the file is not absent. `prepare.sh` shows the value for each game it prepares
  or resumes, and a run stops for a game whose SID changed after that screen; a resumed record
  whose SID is no longer the current one, without the value in the prefix, is listed as not done.
- Moving or reverting a game (`prepare.sh`, `recovery.sh` 2 and 3) and repairing an assignment
  (8) refuse, without proot, a Proton that does not read the value; any of them refuse when the
  value the record keeps is not in the prefix. Under proot, moving to such a Proton when the
  prefix's value differs from the current SID is said before the confirmation (the game then
  starts with the current SID). `recovery.sh` 5 also needs the value
  without proot, since it starts the game's Wine.
- `status.sh` shows how it runs (under proot or not, user ID) and, per game, the value against the
  current SID and the record, the marker the Proton leaves in a prefix it created without proot
  (`pfx/.softdenchi-created-without-proot`), and whether the assigned Proton reads the value.

Turning the option on lets DroidDeck rewrite the runtime once (`NativeGuest.prepare`, 0.7.11): every
absolute link in the runtime becomes relative, except targets under `/proc /dev /sys /sdcard /storage
/data /system /vendor /apex /system_ext /product /odm /linkerconfig /mnt`, and `ld.so` and
`libc.so.6` are replaced by patched copies with wider modes. Nothing undoes this when it is turned
off. With the same runtime version, turning it on again rewrites almost nothing: the relinking
stops while `etc/droiddeck/native-symlinks` holds the installed version, the patch leaves patched
call sites alone and writes no file when nothing is left to patch, and the library folders' list
is written again only when its signature changed. A game start without proot also lets
`heal_shared_data` remove `user.wine.sd` whose owner is not the SID it computes there (user ID 0),
and widen modes, under `ProgramData`.

- `diagnose.sh` offers, at its end and only when `b` is typed (`backup` up to 1.4.0), a backup of
  what the option rewrites: those links, the loader files (copies, modes and modification times),
  `zenity` of each slot, `dosdevices` of every library, `user.wine.sd` with modes under
  `ProgramData` of the registered games, and DroidDeck's markers of the rewrite (`native-symlinks`,
  `native-runpath-signature`, `zz-droiddeck-native.conf`: absent, or their SHA-256, size and text;
  read without following a link, also for a folder on the way). The backup is the state to come back
  to, also when DroidDeck already prepared the runtime for the option (its markers present; a marker
  that cannot be read makes the backup incomplete). It is a new folder
  `native-backups/native-backup-<time>-<hex>` next to the script (shared storage), never
  overwritten, named on screen with the SHA-256 of its `manifest.json`. That digest is also kept
  below home (`.local/state/droiddeck-prefix-preparation/native-backups/`); 12 and 13 use a backup
  only when its manifest still has it. The descriptors of a prefix with a link on the way to
  `ProgramData` are not backed up, a library list with an entry it cannot use counts as
  unreadable, and so does a loader file that cannot be checked for another reason than its
  absence (no access to a folder on the way, a loop of links). What could not be read is listed, and such a backup is shown as incomplete (as is one
  whose runtime version could not be read). Do not turn the option on after an incomplete backup:
  nothing has been changed, and the backup is made again once what is listed can be read. It is
  refused without proot or as user ID 0; an answer that cannot be read makes no backup.
- `recovery.sh` 12 removes DroidDeck's marker `etc/droiddeck/native-symlinks` first (a link itself,
  not what it names) when the backup did not have it or could not read it, or had it with other
  content (stops, with nothing put back, when it cannot, also when a folder on the way is a link); a
  marker the backup had with the same content is left. It shows whether `zz-droiddeck-native.conf`
  is there and, when the backup read it, whether it has the same content; it never changes it. It
  then puts back each link whose current relative target names the same place as the backup's, and
  the modes of loader files whose content still equals the backup. With another runtime version it
  puts back only links under `root/`. 13 puts back each `user.wine.sd` that is missing (adding the
  owner's write bit for the write, as DroidDeck does when it removes one), and the mode; another
  value is left and named. It opens the prefix down to `ProgramData` one folder at a time without
  following a link. A game with any item not put back should not be started. When a backup is
  chosen, both check each copy under `copies/` against the SHA-256 its manifest keeps and name the
  ones that differ, are missing or cannot be read: only a copy shown as the same is used to put
  `ld.so`, `libc.so.6` or `zenity` back by hand (it can still change after the check). Both refuse
  without proot or as user ID 0, show what they would do, ask, and under the store lock check that
  no game prefix is in use (12: every library's `compatdata`, listed again there; 13: the backup's
  games, each `pfx` also locked as DroidDeck's `heal_shared_data` locks it) and write; an error in
  one item is named and the rest goes on. Links are replaced through a new link and a rename; no
  item is created. The result JSON keeps the counts and up to 1000 items that are not as expected
  (only the counts when even that would not fit); the screen lists them all.

## Replacing an earlier tool version

- Put the new folder next to the old one, with the same payload archive and assets (without them
  dependencies cannot be judged). Run the old `status.sh`, then the new one, and compare the
  initialization records, assignments, dependencies and next steps. `status.sh` writes nothing,
  so the old version still works until the new one writes.
- Before its first write a tool puts its version into `"writer"` of `store.json`. 1.0.x requires
  the old marker exactly, so after any later write it can neither write nor show the state. A tool
  older than the writer only reads, and it cannot read every record a newer one writes (1.1.0 does
  not read 1.2.0's initialization records with a prefix marker, or repair notes), so its status
  screen may be wrong. A confirmation that would be the first write of a newer version says so.
  1.3.0 writes the same records as 1.2.0; after its first write 1.2.0 only reads. 1.4.0 writes
  initialization records of version 2 (with `user_sid`), which 1.3.0 and earlier do not read.
  1.4.1 writes the same records as 1.4.0; after its first write 1.4.0 only reads. A backup made
  by `diagnose.sh` is not a write to the store, and neither is `recovery.sh` 12 or 13: they put
  back what the option rewrote from a backup and leave `"writer"` as it is, so 1.4.0 can still
  write after them. 1.4.0 does not read 1.4.1's backups (schema 2), and 1.4.1 does not use
  1.4.0's (schema 1): make the backup again with 1.4.1. 1.4.2 writes the same records and backups
  as 1.4.1; after its first write 1.4.1 only reads. 1.4.2 reads DroidDeck 0.8.0's runtime for
  `status.sh` and `diagnose.sh`; without proot it writes only what 1.4.1 could (see "Running
  without proot"). 1.4.3 writes the same records and backups as 1.4.2; after its first write 1.4.2
  only reads. Without proot it also places a Proton and moves games (`prepare.sh`, `recovery.sh` 2).

## What a preparation does

The one-pass preparation of one game (`preparation_one_pass.py`) is what `prepare.sh` runs per
game and what `recovery.sh` 1 runs for one. The order is: initialize the prefix, place prefix
DLLs, release the inherited VC++ record, install SoftDenchi, stop a lingering SdProxy, bind.

### Confirmation, fixed values and resume

- Before the confirmation (nothing written yet) it stops on: a profile dependency that is not
  `ready`, a missing or different installer or DLL asset (for a new prefix every asset is
  checked; when resuming, only a DLL still to place needs its file), an unreadable binding
  record, a profile changed since initialization (other than an accepted later revision), or a
  running game or Wine. It also stops before confirming when a later step would stop.
- The confirmation shows the registration, profile, prefix, preparation slot, each DLL, the
  SoftDenchi installer with its arguments, the licence statement, the SdProxy stop rule and the
  settings files the binding changes. It is taken for a digest of fixed values (registration
  and EXE, profile and recipe digests, assets and installer mode, private paths, payload /
  customization / runtime identity and runtime writes, binding plan). Each later step plans
  again and stops, without asking again, when its fixed values differ; a stop names the changed
  items.
- Locks: the private tool/prefix lock is held from the first write to the last step;
  DroidDeck's settings lock is held during initialization and installation, and the binding
  writer takes it itself.
- A stopped run is continued by running it again. Each step decides from its latest record and
  the current state. A stop caused by an input that changed while read records
  `reason: input-changed-during-read` and `changed_fields`.
- Not done by the tool: registering the game in DroidDeck, authentication and the first launch.

### 1. Placing the preparation slot

- The payload archive is hashed in full against the bundle's `sha512`. The slot is the archive
  tree plus six generated files (`compatibilitytool.vdf`, `user_settings.py`,
  `softdenchi-install.json`, `droiddeck-proton-wrap`, `toolmanifest.vdf`,
  `toolmanifest.vdf.droiddeck-orig`); the first three are rendered by `install-softdenchi.py`.
- The tree is written into a private staging directory under `compatibilitytools.d`, verified
  in full, and published with `renameat2(RENAME_NOREPLACE)`. There is no replacing fallback; an
  existing slot that does not match is never overwritten. Only umask 0022 or 0077 is accepted.
- The writer holds the private locks and DroidDeck's settings lock. Records in `installations`
  track staging, verification, publication intent and publication. Failed staging is kept;
  after publication any failure requires inspection and never deletes the tree.
- `placement_review` in the bundle ties the archive to a reviewed CI build (artifact ZIP and
  inner SHA-512). An ordinary registered game confirms the registration source and the
  executable DroidDeck records (`confirmation_registration`); its prefix and files are only
  read.
- Slot verification data (`slot-manifests/`, written once per slot name, never replaced): the
  payload inventory, the expected generated files and the rule versions. A different or
  unreadable record makes that slot unusable as a revert target; the same contents under other
  rule versions are reported as `rules-differ`. The three files DroidDeck rewrites are not
  compared.

### 2. Initializing a new prefix

- Only for a registered game with no compatdata of either ID form (unsigned, or signed for a
  large ID). Existing prefixes stay read-only. Registrations are read from the file named by
  `DD_ADDED_GAMES` (DroidDeck 0.7.11) or `BL_ADDED_GAMES` (0.7.1); both are read, and two
  different values stop. Signed 32-bit IDs are normalized to unsigned, and ambiguous registrations
  or prefix candidates stop instead of choosing.
- The fixed builtin initialization runs with the preparation slot in a guarded session.
  Records go to `game-prefixes` and bind the profile and the measured game EXE hash (an
  undeclared hash is recorded as an operator selection, not a verified edition).
- The record keeps the directory identity (device and inode) of the prefix root and of `pfx`,
  and digests of the registered EXE path and title. Right after creating the prefix folder the
  tool writes `.prefix-preparation-id` into it (the record's ID), because a folder deleted and
  made again can get the same inode. Later steps require the same directories and marker, the
  recorded prefix version, and the registration and EXE measured then or accepted since. Records
  of 1.0.x and 1.1.0 have no marker and are judged by the identities alone.
- The record also keeps `vc_runtime_fingerprint`, the inherited VC++ runtime values right after
  initialization (used in step 4).
- A non-ASCII EXE path is warned about: such a game has been seen to exit right after start
  (cause unknown). The registration path is fixed at initialization.

### 3. Profiles and dependency handlers

A profile lists dependency IDs; each refers to a recipe in `game_preparation.recipes`.

| Handler | Can be `ready` | What it does |
| --- | --- | --- |
| `softdenchi-interactive` | yes | Installs the SoftDenchi runtime (recipe in `preparation_softdenchi_recipe.py`: runtime 5.0.9.0, revision 1). |
| `prefix-dll` | yes | Places one x86 DLL into the prefix's `syswow64`. |
| `game-folder-file` | yes | Checks, read-only, that a declared DLL exists in the game folder. |
| `mfc-local` | no | Reserved; always `blocked`. |

- A profile may have no dependencies: the prefix is only initialized and bound; nothing is
  installed or placed and the VC++ record is left alone.
- A later revision of the profile bound at initialization is accepted when it has the same
  `profile_id`, a higher revision and a pinned EXE hash equal to the one measured at
  initialization or to one accepted since (`recovery.sh` 9). A profile without a pinned EXE hash
  cannot get a later revision for an initialized prefix; give a changed profile a new
  `profile_id`.
- Dependency states: `absent`, `partial`, `incompatible`, `present-unverified`,
  `present-verified`, `uninspected`. Only `present-verified` lets binding proceed.
  `present-verified` means a match with the declaration; whether the game loads a file is only
  observable at launch.

#### prefix-dll

- The recipe has an asset declaration (manifest format) and `"destination": "syswow64"`. A
  ready recipe needs an x86 PE, reviewed provenance, `personal-use-reviewed` terms, a known size
  and SHA-256. The name is a short ASCII basename ending in `.dll`, placed in lower case; two
  DLLs of one profile may not share a name. Asset limit 64 MiB.
- Refused: a name the payload ships under `files/lib/wine/` or `files/share/default_pfx*/`, and
  a `syswow64` whose x86 layout cannot be confirmed (`syswow64/kernel32.dll` must link to the
  verified payload's `i386-windows/kernel32.dll`, or be an x86 regular file). `system32` is not
  used.
- Copy: under the private and DroidDeck locks with a clear process view, relative to one opened
  `syswow64`. The name is created with `O_EXCL|O_NOFOLLOW` (never replaced), recorded as
  `created` at once, written and read back. Nothing is removed, renamed, truncated or written
  again later. Registry, DLL overrides, regsvr32 and the game folder are not touched; Wine is not
  started.
- Records: `prefix-dlls` (phases `planned`, `created`, `present-verified`, `failed`). A partial
  file left by an interrupted write is never written again; the run stops and the operator
  removes it.

#### game-folder-file

Declares a file by name, size, SHA-256 and PE architecture, with the EXE hash and import it was
derived from; the profile must pin that EXE hash. `present-verified` means exactly one
single-link regular file of that ASCII name (case-insensitive) directly in the EXE's folder,
matching the declaration and the EXE's architecture. Nothing is copied or moved.

### 4. Releasing the inherited VC++ runtime record

DroidDeck appends Steam redistributable flags and `Software\Microsoft\VisualStudio\14.0\VC\Runtimes`
values to a tool's template prefix at its first session with that tool. A prefix created
afterwards inherits them, and the SoftDenchi installer then skips its VC++ prerequisite and
stops part way. Right before every SoftDenchi installer run the tool checks the prefix:

- If the six keys hold only the template's own values (the original part of the slot's
  `default_pfx_arm64/system.reg`, hash-checked), nothing is written: `template-original`.
- Otherwise the values are released only when SoftDenchi is not installed, no `mfc140.dll` and
  no VC++ 14.x Uninstall entry exists, the values equal the template's appended tail and the
  initialization fingerprint, and the registry has the shape Wine writes. The template's own
  values are written back and the added ones deleted with one `reg.exe` run; the registry is then
  read again. Nothing is signalled.
- Any failure stops before the installer as `stopped-before-installer` with
  `inherited_vc_record` saying why and whether running again can clear it (for example
  `template-unreadable`). Final stops (`template-mismatch`, `investigation-required`, a missing
  fingerprint, ...) are shown as stops and skipped by the batch run.
- DroidDeck may append its block to a prefix between initialization and the installer (it does
  so without a lock). Such a prefix stops and has to be prepared again; run a preparation in one
  go.

### 5. Installing SoftDenchi

- One-pass runs use the pinned silent arguments `/s /v/qn /vREBOOT=ReallySuppress`
  (`SILENT_LAUNCH`, bound to the bootstrap hash). The record states `installer.mode = silent`,
  `gui_check.status = not-applicable` and `license_consent = one-pass-confirmation`.
- Interactive fallback: only when the silent run installs nothing (`cancelled-absent`), the run
  plans the interactive installer and asks for a separate confirmation.
- `recovery.sh` 5 runs the interactive installer: a Wine `winver` window is shown first, then
  the bootstrap from a private copy with no arguments. The licence is accepted, or not, by the
  operator in the installer window. It lists the game prefixes this tool initialized.
- Installation runs only when the live state is `absent`. A failed or completed installer
  record, or an unreadable one, blocks a new attempt for review; nothing is repaired, upgraded,
  removed or retried on another prefix.
- The result comes from an offline inspection after the process view is clear: product
  registration and version, recipe files (size, SHA-256, PE machine), the UCManSvc service and
  the MSI COM class entries. Only recipe-listed keys of `system.reg` are read; `user.reg` is not
  read. Other product traces prevent `absent`. Windows exit codes cannot be observed.
- Timeouts never kill a process. While the installer runs the tool waits without asking for the
  first 10 minutes, then asks every 30 s; `q` leaves the child running and records
  `needs-user`. Records live in `dependency-installs`.

### 6. Stopping a lingering SdProxy

The SoftDenchi service can keep Wine running after the bootstrap exits. The process inventory
records PID, start time, parent, a role (`wineserver`, `wine-infrastructure`, `proton-xalia`,
`softdenchi-service`, `softdenchi-proxy`, `other`) and the image basename; no environment values
or arguments.

- SIGTERM only, and only to SdProxy processes whose parent chain reaches UCManSvc under
  `services.exe`, or (right after this run's installer) a chain whose first SdProxy was observed
  as a descendant of the installer process (origin `installer-run`). The view must be read twice
  identically, with nothing unreadable, unclassified or belonging to another prefix.
- Targets are pinned with pidfds and checked again. After each SIGTERM the tool waits for the
  target to exit and for the view to settle; the next send is allowed only while the view has
  merely shrunk. Anything new or changed aborts (`not-shrinking`, `timeout`).
- There is no SIGKILL, no `wineserver -k`, and no other process, prefix or game is signalled. If
  the view does not clear, the state stays `needs-user`. In a one-pass run the stop is confirmed
  by the one-pass confirmation (`stop.confirmation = one-pass-preapproved`).

### 7. Binding the game to the slot

The binding writer (`preparation_binding.py`) changes only this game's entries:

- `games.json`: its custom-tool choice;
- `config/config.vdf`: its compatibility-tool mapping;
- `state.json`: its applied choice and selection history (`games_applied`, its part of `auto`,
  `picked`, `native_choices`).

Other games' choices, pending requests and the default are kept. The VDF edit keeps unrelated
bytes; JSON files keep unrelated values (formatting can change). Unknown formats stop.

- What the batch run and `recovery.sh` 1 do depends on the three files and the binding records.
  All three on the bundle slot: ready with a completed record; bound again (record only) without
  any record; stopped with only unfinished ones. Consistently on another slot with a completed
  record: stopped, naming the move. Anything else partial, or changed after a completed record, or
  with an unfinished record: stopped, naming `recovery.sh` 8. An unfinished record is one left
  running, or one that failed after writing a file.
- Binding requires every dependency `present-verified` and the target game and Wine seen stopped
  before and after the dependency checks. These checks, the registration, the slot tree and the
  prefix are checked again right before each file is replaced.
- The writer holds the private locks and takes DroidDeck's `settings/lock` (non-blocking). It
  saves backups (`backups/binding-<id>/{games,config,state}.backup`, private, do not share), a
  supplementary record in `binding-notes/` (before/after hashes) and a record in `bindings/`.
- Files are written atomically in the order games, config, state, skipping identical files. A
  partial failure records `binding-failed` and the files already replaced; there is no rollback.
  `binding-verified` means the target settings match. `preparation_complete` is never set; a
  normal launch must still be verified.
- A normal binding can only assign the bundle slot; a `revert` binding can only assign another
  slot.

### Safety rules

- Read-only until confirmed; each write step plans again under its locks and stops on any
  difference from what was confirmed.
- Existing prefixes are never adopted, overwritten or removed (except by `recovery.sh` 7 after
  its own confirmation). Existing files are never replaced, except DroidDeck's three settings
  files by the binding (atomically, after a backup), the `__pycache__` directories a revert or
  repair moves into the private store, and a preparation Proton `recovery.sh` 10 replaces by
  exchange. A preparation Proton is removed only by `recovery.sh` 10.
- No SIGKILL and no `wineserver -k`; timeouts never kill.
- Records are kept, never deleted; unreadable records stop instead of being guessed.
- No authentication is performed and no game is launched.
- Tool launches set `PYTHONDONTWRITEBYTECODE=1` and an absent `PYTHONPYCACHEPREFIX`, so they
  never run the slot's bytecode caches.
- Records of newer versions carry fields that earlier tools refuse: do not run an earlier
  `prepare.sh` after a newer one. From 1.1.0 the store marker enforces this (see
  [Replacing an earlier tool version](#replacing-an-earlier-tool-version)).

## Moving games to a new Proton and reverting

- Moving (`recovery.sh` 2, and the batch run for slots listed in the bundle's `supersedes`):
  only games consistently assigned (all three files) to another preparation slot this tool
  placed (an `installed-tree-verified` placement record). Dependencies must be verified, the
  prefix version must equal the bundle Proton's `CURRENT_PREFIX_VERSION`, and no game or Wine
  may run. A DroidDeck screen choice of the bundle slot whose other two files still name the old
  slot is aligned without rewriting `games.json`. Games returned from this slot, or with a
  missing supplementary record, are moved only one by one.
- The x86 layout check accepts a link into the old slot only for the move judgement
  (`previous-slot-link`); writing steps require a link into the bundle slot.
- Reverting (`recovery.sh` 3) assigns a game on the bundle slot to another slot whose saved
  verification data still verifies. It does not need the bundle slot intact and does not require
  dependencies. It checks the initialization record, the EXE, the prefix, the target slot and that
  no process uses it. The verified `__pycache__` directories of the slot are moved into the
  private store (`slot-caches/<binding_id>/`, never deleted) before the settings are written.

## Repairing an assignment (recovery.sh 8)

- Offered for an initialized, registered game that was assigned once or names a preparation slot,
  when the three files do not agree on one placed slot (or the bundle slot), a binding record is
  unfinished, or none completed.
- Destinations: the bundle slot (the checks of a move: required items, differences confirmed,
  every dependency verified), or, for a game with a binding record, another placed slot whose saved
  verification data verifies (the checks of a revert, including the cache move; dependencies are
  shown only). A game repaired to another slot counts as reverted.
- The unfinished records stay on disk. The new binding's supplementary record (`repair`) names
  them in `resolved_bindings`, and once it completes they no longer count. A repair that stops can
  be run again.
- A game whose EXE or registration differs is sent to 9 first.

## Accepting a changed game (recovery.sh 9)

- Offered for an initialized game whose registered path, title or EXE differs while the prefix is
  the initialized one. The screen shows what differs and asks to confirm that it is the same game.
- Writes one record in `game-identities` (`<app id>-<revision>.json`); the initialization record,
  prefix and authentication are not changed. Later checks use the newest accepted values. The
  shared result names only what differed.
- A broken acceptance record stops only its own game; 7 retires it with the game.
- A change that gives the registration a new ID is not covered.

## Preparing a game again (recovery.sh 7)

- Offered for a registration with a prefix (either ID form), tool records or a private work
  folder of its ID.
- A game with any binding record, or one this tool already prepared again that still names a
  preparation slot, may hold the SoftDenchi authentication: the screen says it will be lost and
  asks for the registration ID to be typed.
- Otherwise one yes/no, and not offered when DroidDeck's settings choose a SoftDenchi Proton for
  it, or the prefix holds a SoftDenchi folder (`SoftDenchi` under `Program Files (x86)` or
  `Program Files`, or `windows/ucharge`; links not followed) that no run of the tool's installer
  in this prefix explains. When only an initialization without a matching prefix marker explains
  it, the registration ID is asked instead.
- Never offered when a record that may belong to it cannot be read, DroidDeck's settings cannot
  be read, both prefix forms exist, the prefix or work folder is not our own directory, or a
  registered game's EXE lies inside what would be removed or renamed (checked again under the
  lock and when continuing).
- Before moving anything the redo records its targets: the prefix and work folders (identity and
  times) and every record with its hash. Under the lock it stops if any of them differs from what
  was confirmed or a game or Wine of the ID runs. It then renames the prefix out of DroidDeck's
  view, moves the records to `retired/<redo id>/` (never deleted), renames the work folder to
  `retired-<id>`, and removes the prefix without following links.
- An interrupted redo is continued when 7 is opened again, before the list: with nothing moved yet
  it is ended and nothing changes; otherwise what is still as recorded is moved, anything that
  changed is left and named, and the redo ends. A hidden folder left behind is removed when no game
  or Wine of that prefix runs and it is the folder the redo moved.
- The next `prepare.sh` lists the game as new. Saves in the game folder are not touched.

## Tidying up preparation Protons (recovery.sh 10)

- Delete: only a slot this tool placed that no DroidDeck setting names (every `config.vdf`
  mapping, `games.json`, `games_applied`, `default`, `pending` and `auto` of `state.json`, and
  `request.json`; by folder name, name-derived tool ID or registered tool ID), that no process
  uses, that no prefix links to (`syswow64/kernel32.dll`), and that holds no registered game. The
  bundle slot is not deleted while it matches the payload or cannot be judged. Its placement
  records and slot data move to `retired/<removal id>/`.
- Replace: only the bundle slot when it no longer matches the payload. The tool first tries an
  exchange on two empty hidden folders, stages and verifies the new tree while the old one stays,
  saves its verification data with the operation, and exchanges the two folders with one
  `renameat2(RENAME_EXCHANGE)`, so the slot name never goes away. There is no fallback to two
  renames. The old tree stays one level down in `.prefix-preparation-aside-<id>`. Games assigned
  to the slot and its processes must be stopped.
- Remove leftovers: the aside or staging folders of replacements.
- Each operation is recorded in `slot-removals` before it changes anything and continued when 10
  is opened again; how far it got is read from which folder holds the recorded identity. A
  replacement that published its tree can be finished without the payload.

## What the slot check accepts

A published slot is verified (`verify_published_tree`, `verify_fex_runtime_tree`) against the
archive plus the generated files; only a staged tree before publication must match every byte.

DroidDeck rewrites `compatibilitytool.vdf`, `toolmanifest.vdf` and `droiddeck-proton-wrap`, so
their contents are not compared. Each must be our own single-link regular file of at most 1 MiB
that others cannot write, and the folder must register exactly its own tool name with the wrapper
command and executable launchers. Their measured hashes are part of `tool_runtime_writes`.

The runtime-contract verifier has three further bounded exceptions:

- FEX's one empty, owned, 0700 `files/share/fex-emu/AppConfig` directory.
- DroidDeck's appended tail of `files/share/default_pfx_arm64/system.reg` (the original bytes
  stay a prefix; at most 8 KiB of CommonRedist and VC++ `Runtimes` sections) with its
  `.droiddeck-redists` / `.droiddeck-redists-checked` markers.
- CPython `__pycache__` directories next to reviewed `.py` sources, holding only matching
  `<stem>.cpython-3NN.pyc` files with the source's mtime and size.

The check of a published slot (1.4.3; not the check of a staged tree before publication) also
accepts, in place of an archive file, the one file DroidDeck's hook makes of it when it runs a static
AArch64 program without proot: `static_programs.c` (the same in
DroidDeck 0.7.11 and 0.8.0) turns some `svc #0` into `nop`, `mov x0, #0` or `mov x0, #-38` in place,
with the size, mode and inode kept, and the result depends on the file's bytes only.
`HOOK_REWRITES` in `preparation_payload.py` names that result per path and archive hash, computed
from the archive's file with the hook's rules: today `protonfixes/files/bin/zenity` of
11-12.8-softdenchi-r2 and r3. Nothing else of the file may differ, and the result lists it under
`hook_rewritten`.

In `status.sh` (1.4.3; every other check stops at the first difference) a failed comparison lists
every differing or unexpected object: the diagnostic keeps the first one as before and, when there
are more, objects are missing or a differing folder was not entered, adds `differing_objects`,
`missing_objects`, `directories_not_entered` and up to 31 more entries (`more`), without names of
unexpected objects, bytes or link text. A folder that differs is not entered: what is under it is
neither compared nor counted. `status.sh` shows the counts.

This weakens the check: cached bytecode is hashed but not compared with the source. The accepted
state is reported as `tool_runtime_writes`, is part of plan digests, and must be unchanged when a
step writes. Failures are located (`redist-registry-tail`, `redist-marker`, `python-cache`, ...).
To clear a `python-cache` stop, remove the reported `__pycache__` directory of the slot; the next
game launch recreates it.

## Records and private data

Private store: `~/.local/state/droiddeck-prefix-preparation/tool-store` (0700 directories, 0600
files). Per-game work folders: `~/.local/share/droiddeck-preparation-work/<id>`.

| Directory | Contents |
| --- | --- |
| `assets` | Private copies of the installer assets, with a receipt. |
| `installations` | Placement of a slot. |
| `slot-manifests` | Slot verification data. |
| `game-prefixes` | Prefix initialization (profile, EXE hash, identities, VC++ fingerprint). |
| `prefix-dlls` | Prefix DLL placement. |
| `dependency-installs` | SoftDenchi installation attempts. |
| `installer-logs` | Installer log state per attempt. |
| `bindings`, `binding-notes`, `backups` | Binding records, supplementary records, settings backups. |
| `slot-caches` | Caches moved out of a slot by a revert. |
| `batch-runs` | Progress of `prepare.sh` runs. |
| `game-identities` | Accepted changes of a game (`recovery.sh` 9). |
| `redos`, `retired` | `recovery.sh` 7 records and the records moved aside by 7 and 10. |
| `slot-removals`, `slot-removal-data` | `recovery.sh` 10 operations and the data of a replacement. |

Records of removed features may still exist from an earlier version: dedicated trials, rechecks,
launches and local runs in this store, and probe receipts in the sibling `probe-store`. The tool
no longer reads them. Backups
and logs contain private data and device paths; do not share them.

## Diagnostic log of the SoftDenchi installer

Off unless the bundle sets `"diagnostics": {"installer_log": true}`.

- Each installer run (silent and interactive) gets `WINEDEBUG=fixme-all,warn+msi` and the
  InstallShield option `/debuglog...` into the prefix's `windows\temp`. Standard error goes to a
  private append-only file `logs/<install_id>/live.log` in the game's work folder; other
  launches keep `WINEDEBUG=-all`.
- `installer-logs/<install_id>.json` stays `open` until the installer has exited and no process
  of the prefix is visible; then the log is fixed as `final.log`. The status check lists open
  attempts.
- Results carry only a summary of allowed forms (counts per channel and function, MSI return
  values, standard action names). No paths.
- When an installation did not end `present-verified`, the screen offers to copy the log (and the
  InstallShield log) next to the shared result, after saying the copy contains device paths and
  cannot be recalled once shared.
- The log has no size cap while written, and an empty log does not prove there was no error.

## The bundle (bundle.json)

`validate_selection_config` accepts `schema_version` (1), `payload` and `runtime_reference`
(required) and `probe_material`, `placement_review`, `initialization_trial`,
`dependency_installation`, `game_preparation`, `supersedes`, `diagnostics` (optional). Script
emission additionally requires an operational bundle (`operational_layout`): `probe_material`
true, `initialization_trial` true, and `placement_review`, `game_preparation` and
`dependency_installation` present. The two flags no longer enable any menu; they are kept
because the layout check still requires them.

```json
{
  "schema_version": 1,
  "payload": {
    "archive": "DroidDeck-Proton-<upstream>-softdenchi-r<N>-aarch64.tar.gz",
    "sha512": "<128 hex>",
    "root": "DroidDeck-Proton <upstream>-softdenchi-r<N>",
    "mode": "cleanup",
    "tool_slot": "preparation"
  },
  "runtime_reference": { "...": "output of the runtime audit on the device" },
  "probe_material": true,
  "initialization_trial": true,
  "placement_review": { "...": "see below" },
  "dependency_installation": { "handler": "softdenchi-interactive", "recipe_revision": 1, "asset": { "...": "manifest entry" } },
  "game_preparation": { "profiles": [], "recipes": [], "default_profile": "<profile_id>" },
  "supersedes": ["SoftDenchi-Prep-Proton <older>"],
  "diagnostics": { "installer_log": false }
}
```

- `payload`: `archive`, `sha512`, `root` (must match the archive name), `mode` (`cleanup` only);
  optional `alternate_relative_path` (a relative path ending in the archive name) and `tool_slot`
  (must be `preparation` when `placement_review` is present).
- `runtime_reference`: the JSON of a live runtime audit (`--emit-runtime-audit`). The runtime
  check and `diagnose.sh` compare against it; its umask is required, its hashes, OS fields and
  presence flags are reported as differences. A reference measured by 1.0.x can be used as is, and
  one measured under DroidDeck 0.7.1 also under 0.7.11 (libraries are compared by role).
- `placement_review`: `schema_version` 1, `basis: "github-artifact-zip-and-inner-sha512"`,
  `archive_sha512` (must equal `payload.sha512`), `source_commit`, `run_id`, `artifact_id`,
  `artifact_zip_sha256`, `build_info_sha256`, optional `private_xalia_files`.
- `dependency_installation`: `handler` (`softdenchi-interactive`), `recipe_revision`, and one
  `asset` in the asset manifest format. The asset must be the recipe's exact bootstrap.
- `game_preparation`: `profiles` and `recipes` (1-64 each) and optional `default_profile`.
  - Profile: `profile_id`, `revision`, `title`, `edition`, `edition_status`
    (`unconfirmed`/`confirmed`), `dependencies` (recipe IDs, may be empty), `exe_sha256` (or
    null).
  - Recipe: `dependency_id`, `revision`, `handler`, `status` (`ready`/`blocked`), `reason`;
    `prefix-dll` adds `asset` and `destination`; `game-folder-file` adds `file` (`name`, `size`,
    `sha256`, `pe_machine`) and `required_by` (`exe_sha256`, `import`).
  - `default_profile` must name a profile without an EXE hash.
- `supersedes`: earlier preparation slot names whose games the batch run moves (at most 64; not
  the bundle's own slot).
- `diagnostics`: only `installer_log`, a strict boolean.

Asset manifest entry fields: `asset_id`, `revision`, `version`, `purpose`, `filename`, `format`,
`pe_machine`, `expected_size`, `expected_sha256`, `hash_kind`, `hash_reference`, `source_kind`,
`source_reference`, `acquired_on`, `provenance_status`, `terms_status`.

## Building the scripts and measuring the runtime

`prepare_game.py` (or the wrapper `prepare-game.sh`, which runs it with `/usr/bin/python3 -I -B`)
is a build-time tool with three modes:

```bash
# Emit one script of a bundle (prepare is the default entry)
bash prepare-game.sh --emit-selection-script --selection-config bundle.json --script-entry prepare > prepare.sh
bash prepare-game.sh --emit-selection-script --selection-config bundle.json --script-entry status > status.sh
bash prepare-game.sh --emit-selection-script --selection-config bundle.json --script-entry diagnose > diagnose.sh
bash prepare-game.sh --emit-selection-script --selection-config bundle.json --script-entry recovery > recovery.sh

# Print a self-contained read-only audit command to paste into the device terminal
bash prepare-game.sh --emit-runtime-audit

# Read-only runtime inventory of a root (sources, libraries, label, sockets)
bash prepare-game.sh --inspect-runtime --runtime-root /
```

- Emission refuses a bundle that is not operational or does not validate. The script embeds the
  `preparation_*.py` modules, `install-softdenchi.py` from `banner-proton/` and the bundle; it
  takes input through FD 3 so the Python heredoc can use stdin.
- Inputs that fail validation are rejected with a fixed message, without echoing paths or input
  content. Unknown or malformed options are reported by `argparse` before that, and its usage
  error can repeat what was typed.
- Neither runtime mode connects to sockets or prints environment values.

## Tests

Primary validation is the Linux/arm64 container (Ubuntu 26.04, Python 3.14, the same family as
DroidDeck's runtime). From the repository root:

```bash
bash banner-proton/prefix-preparation/container/run-tests.sh
```

It builds a test image from an allowlisted snapshot and runs every suite as uid:gid `0:0` and
`10000:10000`, with no network, a read-only source tree and a tmpfs for fixtures. A new test file
must be added to both `run-tests.sh` (copy list) and `run-in-container.sh` (run list). See
[container/README.md](container/README.md). Host runs on macOS are supplementary.

The tests do not run Wine or a real installer and do not establish device equivalence; GUI,
Wine, authentication and game operation are outside them.

## Limits

- `present-verified` is a match with a declaration; whether a game loads a DLL is seen only at
  launch.
- A game whose EXE path has non-ASCII characters has been seen to exit right after start.
- DroidDeck can append its VC++ block to a new prefix at any time without a lock; a prefix hit
  between initialization and the installer has to be prepared again.
- The directory identities in records would also refuse after a device-number change across
  reboots; not measured on the device.
- Whether the exchange `recovery.sh` 10 uses works on the device (under proot) has not been tried;
  where it does not, only the replacement is unavailable.
- Whether a placed prefix DLL is kept when games move to a new Proton has not been checked on a
  device.
- DroidDeck 0.8.0 (1.4.2) was read on a device on 2026-12-10 with `status.sh` and `diagnose.sh`
  only: the LSE emulator was not there, and `status.sh` did not show the games as running with
  the game stopped. Moving games without proot (1.4.3) has not run on a device yet.
- `HOOK_REWRITES` is computed from the hook's source, not measured on the device yet; a static
  program the hook rewrote on another rule still shows as differing.

## Removed in 1.0.1

The last version containing these is commit `dfd3eb81` (tool 1.0.0); read them with
`git show dfd3eb81:banner-proton/prefix-preparation/<file>`.

- The earlier numbered screen (menus 1-12) and the plan-only selection screen.
- The dedicated registration probe: material creation, its recovery (`preparation_probe_recovery.py`),
  its verification and placement through it (`preparation_probe.py`), the probe initialization
  trial and its records, the post-trial audit (`preparation_trial_audit.py`), the recheck command
  and its records, and binding-only menu 11. A registration whose EXE is the probe file is now
  listed like any other registration.
- The full-readiness slot writer (`apply_installation`) and the launch records of the earlier
  ordinary launcher.
- The standalone placement entries.
- Measured dependency plans (`preparation_dependencies.py`) and the runtime preflight
  (`preparation_preflight.py`).
- The command-line modes `--inspect`, `--plan`, `--plan-dependency`, `--plan-preparation`,
  `--stage-local`, `--list-local`, `--inspect-preflight`, `--emit-preflight-script`,
  `--inspect-payload` and `--select-plan`, and the binding diagnostics.
