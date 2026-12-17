"""Pinned explicit registration and game identity; never writes or launches."""

import os

from preparation_common import app_id, require, safe_path, string


def registered_inside(games, folders):
    """Registered games whose executable lies below one of ``folders``, as "title [ID n]".

    Checked before a folder is removed or renamed: a game installed inside a prefix or a Proton
    would be lost with it (design: lifecycle 7.4). Both the path as registered and the path the
    links lead to are compared, so a folder already renamed still matches its earlier name when
    that name is given too."""
    roots = {spelling for folder in folders for spelling in (str(folder), os.path.realpath(folder))}
    found = []
    for key in sorted(games, key=int):
        exe = games[key]["exe"]
        paths = (str(exe), os.path.realpath(exe))
        if any(path.startswith(root.rstrip(os.sep) + os.sep) for path in paths for root in roots):
            found.append(games[key]["title"] + " [ID " + key + "]")
    return found


def registrations(document):
    """Read the added-games list consumed by DroidDeck 0.7.1's proton-run."""
    require(type(document) is list and len(document) <= 4096, "invalid added-games list")
    result = {}
    for entry in document:
        require(type(entry) is dict, "invalid game registration")
        key = app_id(entry.get("appid"))
        exe = safe_path(string(entry.get("exe")))
        title = string(entry.get("name") or entry.get("title") or exe.name)
        require(key not in result, "duplicate or signed/unsigned alias registration ID")
        result[key] = {"app_id": key, "title": title, "exe": str(exe)}
    return result
