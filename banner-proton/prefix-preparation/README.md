# Prefix preparation

This tool prepares game prefixes for SoftDenchi games on DroidDeck 0.8.0 and later (DroidDeck runs
without proot). It does not start Wine itself: the preparation runs inside DroidDeck's ordinary
launch of the game, in the dedicated preparation Proton (`SoftDenchi-Prep-Proton
<upstream>-softdenchi-r<N>`, `softdenchi_prep.py`). The tool

- places that preparation Proton (without DroidDeck's wrapper; DroidDeck adopts it on its next Steam
  start),
- writes a launch preparation request for a game assigned to it on DroidDeck's screen,
- shows each game's state and the ways out, and
- removes a prefix to prepare it again, withdraws a request, removes unused preparation Protons, and keeps
  the Windows user SID a prefix was made with.

It never writes DroidDeck's settings (`config.vdf`, `games.json`, `state.json`): the assignment is
made on DroidDeck's screen. Placing and requesting wait for the operator to confirm what was listed.
Before the list, on opening `prepare.sh` or `recovery.sh` 1 or 3, an interrupted run of this tool is
continued, a request place it made and left right away is removed, and what runs that are over moved to
`retired/` is removed (2.0.3); these do not wait for a confirmation. A prefix an earlier redo hid but
could not remove is removed too; when an earlier version of the tool wrote the store last, this is asked
first (2.0.5).

Current version: 2.0.6 (`VERSION` in `preparation_common.py`). The on-screen text is Japanese. Every
script shows the version and the bundle (payload archive name and the first 12 digits of its
SHA-512) first, and every result JSON carries them as `bundle_identity`.

Assumption: a SoftDenchi game is not started inside DroidDeck's Steam session with its save state
saved and restored (the save state belongs to the Steam session only; games started without Steam,
as these are, are not affected).

## Contents

- [How a new game is prepared](#how-a-new-game-is-prepared)
- [The three scripts](#the-three-scripts)
- [Placing the preparation Proton](#placing-the-preparation-proton)
- [Requests](#requests)
- [status.sh](#statussh)
- [recovery.sh](#recoverysh)
- [The journal and what opening a script continues](#the-journal-and-what-opening-a-script-continues)
- [Records and private data](#records-and-private-data)
- [The bundle (bundle.json)](#the-bundle-bundlejson)
- [Building the scripts and measuring the runtime](#building-the-scripts-and-measuring-the-runtime)
- [Tests](#tests)
- [Limits](#limits)
- [Removed in 2.0.0](#removed-in-200)

## How a new game is prepared

1. On DroidDeck's screen: register the game, choose the preparation Proton under the game's
   Components (Proton), start Steam once and close it (DroidDeck adopts the folder and copies the
   choice to `config.vdf`).
2. `bash prepare.sh`: the game is listed with what goes into its prefix; one confirmation includes
   the three agreements (the SoftDenchi licence, SIGTERM to the SdProxy processes the preparation
   started, and removing an unfinished prefix to prepare again after a stop).
3. Start the game from DroidDeck. The preparation Proton takes the request before it makes the
   prefix, prepares it (assets, MFC42, the inherited VC++ record, the SoftDenchi installer, SdProxy,
   an offline check) and then starts the game (`after: game`) or ends the launch with status 0
   (`after: exit`; the game starts from the next launch).

A preparation that stopped is prepared again by the next launch (the preparation Proton removes only
its own unfinished prefix). `status.sh` names the reason and the way out when it keeps stopping.
Updating to a new preparation Proton: `prepare.sh` places it, then each game is chosen again on the
screen (and Steam started once); `recovery.sh` 2 removes an old one no game points to.

## The three scripts

A bundle produces three scripts. Each embeds the same sources and the bundle, and runs on its own
(`bash prepare.sh`, no arguments). The payload archive and the asset files (`sdrt5090_x64.exe`,
`mfc42.dll`) are read from the folder the script is in.

| Script | Use | Writes |
| --- | --- | --- |
| `prepare.sh` | Places the bundle's preparation Proton when it is not there, and requests the preparation of the games assigned to it; one confirmation. | the placement, request places, the tool's records |
| `status.sh` | The preparation Protons and each game's state, what a launch would do now and the ways out. | result JSON only |
| `recovery.sh` | 1 prepare again, 2 tidy up preparation Protons, 3 withdraw a request, 4 keep the SID. | per operation |

## Placing the preparation Proton

- The payload archive is checked against the bundle's SHA-512 and every member is hashed; it is
  unpacked into a private staging folder below `compatibilitytools.d`, the three files the tool adds
  are written, the whole tree is compared byte by byte and then published with one non-replacing
  rename (`preparation_tool_writer.py`). Payload files the build review names as writable
  (`private_xalia_files`) keep their mode only under a private (0700) `compatibilitytools.d`.
- The tool adds `compatibilitytool.vdf` (tool ID `SoftDenchi-Prep-Proton-<version>`, display name
  the folder name), `user_settings.py` (`PROTON_SOFTDENCHI_CLEANUP=1`) and `softdenchi-install.json`
  (the receipt). It writes neither `droiddeck-proton-wrap` nor DroidDeck's `toolmanifest.vdf`; the
  archive's manifest is placed as it is.
- DroidDeck's next Steam start adopts the folder (`steam-compatibility` `adopt_extras`): it copies the
  manifest to `toolmanifest.vdf.droiddeck-orig`, writes `droiddeck-proton-wrap` and rewrites
  `toolmanifest.vdf` and `compatibilitytool.vdf`. The check of a placed folder accepts both states:
  before adoption everything is as placed; after it the wrapper (this user's single-link executable
  file, at most 1 MiB) and the copy of the manifest (the archive's bytes) are there, and the two
  rewritten files are judged by their shape only. Rewritten files without the wrapper or the copy are
  differences. The checks for DroidDeck's redist markers, Python caches and hook rewrites still apply.
- Use 2.0.6 for 11-19.9. It ships FEX `AppConfig` (0755) with one or more regular `.json` files
  (0644) directly inside. Their names and bytes must match the verified archive exactly. Extra files
  and subdirectories are rejected. For older payloads without this directory the previous rule
  remains in effect. FEX may create an empty, user-owned 0700 directory at first launch. DroidDeck's
  redist step can run before that. Both forms of `AppConfig` require a private, user-owned 0700
  `compatibilitytools.d`. You can keep the older Proton alongside 11-19.9. After 2.0.6 updates
  the store's writer version, earlier scripts can no longer write to that store.
- "Placed" and "usable" are told apart: usable means adopted (the wrapper is there, the manifest names
  it, the catalog registers the folder's tool ID for windows, the entry points are executable). Only a
  usable preparation Proton can be chosen for a request. A game whose `config.vdf` entry names a folder
  that is placed but not adopted yet (after `recovery.sh` 2 replaced it) is still started by DroidDeck,
  but without its wrapper (DroidDeck's environment, DirectAudio and Windows components are left out):
  `status.sh` says to start Steam once before starting the game. For a folder DroidDeck cannot start,
  it starts another Proton.
- Nothing of DroidDeck is read for the placement (no helper templates, no label, no registered game).
- A placed bundle folder that no longer matches is shown by `prepare.sh` and `status.sh` (what differs)
  and `prepare.sh` goes on with the requests (design 4.3: DroidDeck's launch uses that folder either
  way). If the parent of a placed folder with shipped `AppConfig` no longer meets the ownership
  or 0700 requirement, the tool warns before asking for confirmation and leaves the contents
  unverified. Requests still use the usual eligibility checks. Neither placement nor replacement
  can proceed until the parent meets the requirement. A parent warning alone does not make the
  folder eligible for removal. For a content mismatch, use `recovery.sh` 2 to replace the folder.

## Requests

A request is written for a registration when (design 7.2):

1. `config.vdf` assigns it to this bundle's preparation Proton, which is usable;
2. its prefix is not there yet (no `pfx`, or only `drive_c/windows/...` with links only to regular
   files, which DroidDeck puts there for Windows components) and it has no mark, or its mark is
   `preparing` (an unfinished prefix of an earlier request) that is not prepared, no other runtime
   used it (`config_info`, `version` or `pfx/.droiddeck-bionic` against what the result recorded), its
   `pfx` is absent or a folder, and no registered EXE lies in its compatdata folder;
3. a request has to be written: there is none, or it is not valid for this bundle, its ID is not the
   mark's, another version of the preparation Proton made the unfinished prefix, or the asset copies
   are missing or differ.

A registration whose compatdata folder is a link, or that has both the unsigned and the signed folder
name, is never requested and nothing in it is read.

- Profile: the bundle's `default_profile`, unless the EXE's SHA-256 matches exactly one profile with
  an EXE hash and every game-folder file that profile needs is in the game's folder as declared.
  The profile's dependencies give the request's `steps` (`softdenchi-runtime`, `mfc42-prefix`). A
  profile without dependencies needs no request.
- `after` comes from the bundle's `launch_preparation.after` (`game` or `exit`; the question `ask` of 2.0.2
  and earlier went in 2.0.3).
- Before the list is shown, the asset files beside the scripts are checked against the preparation
  Proton's table (`preparation_launch.STEPS`) and the free space is checked.
- Under the game's lock and the place's lock (the one the preparation Proton takes, never waited
  for), the game is observed again and compared with what was confirmed; anything changed, a running
  game or Wine, or missing assets end the run before the journal is written, and a place this run made
  is removed again.
- The request place: `~/.local/state/droiddeck-prefix-preparation/launch/<ID>/` (0700, `<ID>` the
  registration ID modulo 2^32). The tool writes `request.json` (last), the asset copies and `lock`; the
  preparation Proton writes `result.json`, `attempts/`, `stopped.json` and its logs.

## status.sh

No locks, no store creation, no Wine. It shows DroidDeck's runtime differences (display only), the
bundle's payload check, every `SoftDenchi-Prep-Proton ` folder (placed by this tool or not, placed or
usable, the bundle's contents, the registrations pointing to it) and one row for every game that
points to or waits for a preparation Proton, or has a request place, a mark or this tool's request
record. Other registrations are only counted.

A row has the state, a reason (the preparation Proton's stop code from `stopped.json`, the failed
result, or why a request has to be written again), what a launch would do now and the exits in the
order of the exit rules (nothing to do / launch first, the exits that remove nothing next, the redo
last; an exit is shown only when its operation would accept the game). The states:

| State | When |
| --- | --- |
| Waiting for the assignment | `games.json` chose this bundle's Proton, `config.vdf` not yet (start Steam once). |
| Assigned to a preparation Proton that is not usable | not adopted yet, or not there. |
| Points to the previous version | another usable preparation Proton. |
| Not assigned to a preparation Proton | any other tool, or no entry. |
| The prefix folder is a link | the mark is not read. |
| Unknown | two folders of one ID, something unreadable, a running game (dependencies), an unfinished journal. |
| A place but a prefix from before | no mark, a place, and a prefix that is there or not takeable. |
| Can be requested / Stopped (request again) | a request candidate without / with a place or a mark. |
| Starts preparing at launch | a valid request with its assets, no mark, a takeable prefix. |
| Stopped (game in the prefix) / (redo) / (prepared again at launch) | an unfinished prefix by the case. |
| Ready / Dependencies not verified | prepared and its dependencies read while stopped. |
| Prepared but no prefix | the mark says prepared, `pfx/system.reg` is gone. |
| A prefix the tool did not prepare | no mark, no place, a prefix. |

A stop because the registration ID of the launch did not match (`launch-id`) hides "start the game"
and names the withdrawal or the redo. A prefix whose launch would stop at the SID (no valid SID
value and no marker of the current machine-id, or a value file that is not valid, whatever the marker) says so, in the state too, and offers `recovery.sh` 4 (2.0.5), or the
redo where the marker does not give the SID.

With the game and Wine stopped, `status.sh` checks dependencies for a prepared prefix assigned
to a usable preparation Proton. It uses the profile in the request record or names the default
profile if the record is missing. The dependency line can be absent, for example when the assignment
is pending, points to another kind of Proton, or cannot be read. There is no separate check for
an individual game in 2.0.5.

## recovery.sh

In 2.0.5 the menu numbers changed. Use `status.sh` to check dependencies with the game and Wine
stopped. The old read-only option 1 is gone. Options 2, 3 and 4 in 2.0.4 are now 1, 2 and 3.
Check the action by name before confirming.

1. Prepare a game again: its compatdata folder is renamed to a hidden name and removed (links are
   never followed); the tool's request record of the game and the place's history move to
   the private `retired` folder; the old request is withdrawn first. When the game is assigned to this
   bundle's usable preparation Proton and a request can be written (checked before anything is
   removed), the run continues with a new request; otherwise it stops after the removal and says why.
   The last question (yes/no) names the game and what cannot be brought back: the files in the prefix and,
   when the mark says prepared or cannot be read, another runtime used an unfinished prefix or `pfx` is
   not a folder, the authentication (until 2.0.4 the registration ID had to be typed then). A prefix
   without mark that holds SoftDenchi is refused (it may have been prepared by hand or by 1.x; to prepare such a
   game again, remove its prefix by hand), as is one with a registered EXE inside.
2. Tidy up preparation Protons: delete one this tool placed that no setting names, no process uses and
   no prefix links into; replace the bundle's when it does not match the payload (the new tree is
   staged and exchanged in one rename; DroidDeck adopts it again on its next Steam start); remove the
   folders an operation left. Runs without proot.
3. Withdraw a request: the request and the asset copies are removed, the history moves to `retired`
   and the place is removed. The prefix and its mark are not touched. Refused while the mark is
   `preparing` (prepare.sh or the redo handle an unfinished prefix). The place of a registration that is
   gone is listed too. A place that still holds something else afterwards is left and named.
4. Keep the SID (2.0.5): for every prepared game whose prefix has no SID value, write
   `pfx/.softdenchi-user-sid` (one confirmation for all of them; a game that runs is left out and named).
   The value is taken from the prefix's own marker (`.softdenchi-created-without-proot`): it holds the part
   of `/etc/machine-id` the prefix was made with, and the uid is 0 without proot, which is all Wine makes
   the SID from. A new Linux runtime has another `/etc/machine-id`, and the preparation Proton then stops a
   prefix without the value; since the marker stays as it was, this works before and after that. Nothing
   else stays in the prefix (the value is written as a temporary file first and renamed); outside it, the
   result JSON and the private store (made when there is none) with its lock files are written. An existing
   file is never replaced, and a prefix without a readable marker is refused. A prefix without the mark of a
   preparation is not offered: its marker may be left from a launch that stopped before the prefix was made.
   It runs only without proot as root (not in a desktop run as the app's own user). A game prepared later
   needs it once more; nothing has to be done until then, as `status.sh` names it when a launch would stop.

Where there is one game, one preparation Proton or one operation of the cleanup menu to choose from, it is named and no
number is asked (2.0.5); each operation still asks before it changes
anything (what opening a script continues or removes is described below).

## The journal and what opening a script continues

Each request, redo and withdrawal is recorded in the private store (`redos/redo-<32 hex>.json`, schema 2)
before anything outside the store changes: the request it will write, the confirmed state and whether
the run made the place. Its steps: withdraw the old request, remove the unfinished (or, for a redo,
the) prefix and retire the records, move the place's history, write the asset copies, record the
request (`launch-requests/<ID>.json`), write `request.json`. A run that stopped part way is continued
the next time `prepare.sh` or `recovery.sh` 1 or 3 opens; it is closed without a request when the state
changed since the confirmation, a game runs or the assets no longer match. Hidden prefixes an earlier
run could not remove are removed (only the folder its record pinned when it renamed it). When an earlier version wrote the store last, removing them would
shut that version out, so it is asked first (2.0.5); they stay when it is declined, and it is not
offered while an earlier run waits (one that was busy has not been judged yet). Records of another
schema (the redos of 1.x) are not read: what they name (a hidden prefix, `retired/<run ID>/`) is left
where it is. A run of 2.0.0 to 2.0.2 that names 1.x's records goes on without moving them.

Opening also removes a request place that a run made and left right away: no journal of its ID runs,
it holds nothing but `lock` and `stopped.json`, the compatdata folder is one folder that is not a link,
it has no mark, and its prefix is there or not takeable. Otherwise such a place would stop every
launch of a game that already has a prefix.

## Records and private data

The private store is `~/.local/state/droiddeck-prefix-preparation/tool-store` (folders 0700, files
0600). 2.0.0 writes `installations`, `slot-manifests`, `slot-removals`, `redos`, `retired` and
`launch-requests`. The records 1.x wrote (`game-prefixes`, `bindings`, `binding-notes`,
`dependency-installs`, `prefix-dlls`, `installer-logs`, `game-identities`, `batch-runs`, `assets`)
are not read since 2.0.3 and stay where they are, as does 1.x's private work folder
(`~/.local/share/droiddeck-preparation-work`; a redo no longer renames it, 2.0.5).
2.0.0 writes its version into the store's marker before its first write; 1.4.3 and earlier then no
longer write to that store. Opening `prepare.sh` or `recovery.sh` 1 or 3 (2 or 4 in 2.0.3–2.0.4) removes
`retired/<run ID>/` of every run whose record says it is over (nothing reads it then); a folder no
readable record names, or of a run still going on, stays.

## The bundle (bundle.json)

`validate_selection_config` accepts exactly:

```json
{
  "schema_version": 2,
  "payload": {"archive": "DroidDeck-Proton-<upstream>-softdenchi-r<N>-aarch64.tar.gz", "sha512": "<128 hex>",
              "root": "DroidDeck-Proton <upstream>-softdenchi-r<N>", "mode": "cleanup", "tool_slot": "preparation"},
  "placement_review": {"schema_version": 1, "basis": "github-artifact-zip-and-inner-sha512", "...": "..."},
  "game_preparation": {"default_profile": "<profile_id>", "profiles": [], "recipes": []},
  "launch_preparation": {"recipe": "softdenchi-5090-v1", "after": "game"},
  "runtime_reference": {"...": "output of the runtime audit on the device"}
}
```

- `payload`: `root` must match the archive name; optional `alternate_relative_path`.
- `placement_review`: `archive_sha512` (must equal `payload.sha512`), `source_commit`, `run_id`,
  `artifact_id`, `artifact_zip_sha256`, `build_info_sha256`, optional `private_xalia_files`.
- `game_preparation`: profiles and recipes as before (`softdenchi-interactive`, `prefix-dll`,
  `game-folder-file`, reserved `mfc-local`); `default_profile` is required and has no EXE hash. A ready
  `prefix-dll` recipe must declare the same file, size, SHA-256 and architecture as the preparation
  Proton's table.
- `launch_preparation`: `recipe` must be the preparation Proton's table (`preparation_launch.RECIPE`);
  `after` is `game` or `exit`.
- `runtime_reference`: what `status.sh` compares with (display only; `diagnose.sh`, which listed every item, was removed in 2.0.3); nothing in it is required.

## Building the scripts and measuring the runtime

`prepare_game.py` (or the wrapper `prepare-game.sh`, which runs it with `/usr/bin/python3 -I -B`) is a
build-time tool:

```bash
bash prepare-game.sh --emit-selection-script --selection-config bundle.json --script-entry prepare > prepare.sh
bash prepare-game.sh --emit-selection-script --selection-config bundle.json --script-entry status > status.sh
bash prepare-game.sh --emit-selection-script --selection-config bundle.json --script-entry recovery > recovery.sh
bash prepare-game.sh --emit-runtime-audit
bash prepare-game.sh --inspect-runtime --runtime-root /
```

The script embeds the modules listed in `EMBEDDED` (`preparation_selection.py`),
`install-softdenchi.py` from `banner-proton/` and the bundle; it takes input through FD 3.

## Tests

From the repository root:

```bash
bash banner-proton/prefix-preparation/container/run-tests.sh
```

It runs every suite in an Ubuntu 26.04/arm64 container as uid:gid `0:0` and `10000:10000`, with no
network, a read-only source tree and a tmpfs for fixtures, and the preparation Proton's tests in
`banner-proton/`. A new test file goes into both `run-tests.sh` and `run-in-container.sh`. The tests
use synthetic archives, games and assets; they do not run Wine, DroidDeck or a real installer.

## Limits

- The preparation itself (Wine, the installer, SdProxy, authentication) is seen only on the device.
- Whether a folder placed without the wrapper is offered on DroidDeck's screen and adopted by one
  Steam start under the name `SoftDenchi-Prep-Proton …` was seen in the earlier trial only under
  another name.
- A registration DroidDeck starts under a Steam App ID (its routes) uses another compatdata folder;
  a request written for it is not taken.
- `present-verified` is a match with a declaration; whether a game loads a DLL is seen only at launch.

## Removed in 2.0.0

The tool's own Wine runs and everything built on them: initialization, the installer run, the SID
computation and value file under proot (the value file is back since 2.0.5, from the marker), assigning games in DroidDeck's settings (moving, reverting, aligning,
repairing), accepting a changed game, the one-pass preparation, the installer's diagnostic log, the
backup before "run without proot" and putting it back (`recovery.sh` 12 and 13 of 1.x), and the check
before updating DroidDeck in `diagnose.sh`. The last version with them is 1.4.3 (commit `14c17aa1`).
