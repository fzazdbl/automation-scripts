#!/usr/bin/env python3
"""
duplicate_finder.py — Détection et suppression de fichiers dupliqués par hash MD5
Auteur : Mohamed Chahid Echattioui (@fzazdbl)
"""

import argparse
import hashlib
import os
import sys
from collections import defaultdict
from pathlib import Path

# ── ANSI ──────────────────────────────────────────────────────────────────────
R = "\033[0m"
BOLD = "\033[1m"
RED = "\033[91m"
YEL = "\033[93m"
GRN = "\033[92m"
CYN = "\033[96m"
MAG = "\033[95m"
BLU = "\033[94m"
DIM = "\033[2m"


def c(text, code):
    return f"{code}{text}{R}"


def banner():
    print(f"""
{MAG}{BOLD}
  ██████╗ ██╗   ██╗██████╗ ██╗     ██╗ ██████╗ █████╗ ████████╗███████╗███████╗
  ██╔══██╗██║   ██║██╔══██╗██║     ██║██╔════╝██╔══██╗╚══██╔══╝██╔════╝██╔════╝
  ██║  ██║██║   ██║██████╔╝██║     ██║██║     ███████║   ██║   █████╗  ███████╗
  ██║  ██║██║   ██║██╔═══╝ ██║     ██║██║     ██╔══██║   ██║   ██╔══╝  ╚════██║
  ██████╔╝╚██████╔╝██║     ███████╗██║╚██████╗██║  ██║   ██║   ███████╗███████║
  ╚═════╝  ╚═════╝ ╚═╝     ╚══════╝╚═╝ ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚══════╝╚══════╝
{R}{CYN}  Détecteur de doublons  |  @fzazdbl{R}
""")


# ── Hash ───────────────────────────────────────────────────────────────────────
def file_hash(path: Path, algo: str = "md5", chunk_size: int = 65536) -> str | None:
    h = hashlib.new(algo)
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def human_size(n: int) -> str:
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} Po"


# ── Scan ───────────────────────────────────────────────────────────────────────
def scan_directory(
    root: str,
    recursive: bool,
    min_size: int,
    filter_glob: str,
    algo: str,
) -> dict[str, list[Path]]:
    base = Path(root)
    if recursive:
        all_files = list(base.rglob(filter_glob))
    else:
        all_files = list(base.glob(filter_glob))

    all_files = [f for f in all_files if f.is_file() and f.stat().st_size >= min_size]

    total = len(all_files)
    print(c(f"\n  Calcul des hashs {algo.upper()} pour {total} fichier(s)...\n", YEL))

    hash_map: dict[str, list[Path]] = defaultdict(list)
    for i, path in enumerate(all_files, 1):
        sys.stdout.write(f"\r  [{i}/{total}] {path.name[:60]:<60}")
        sys.stdout.flush()
        h = file_hash(path, algo)
        if h:
            hash_map[h].append(path)

    print()
    return {h: paths for h, paths in hash_map.items() if len(paths) > 1}


# ── Affichage ──────────────────────────────────────────────────────────────────
def display_duplicates(dupes: dict[str, list[Path]], keep: str) -> tuple[int, int]:
    total_groups = len(dupes)
    total_recoverable = 0
    total_files = 0

    if not dupes:
        print(c("\n  ✓ Aucun doublon trouvé.\n", GRN + BOLD))
        return 0, 0

    print(c(f"\n  {total_groups} groupe(s) de doublons trouvé(s)\n", CYN + BOLD))
    print(f"  {'─' * 70}")

    for h, paths in sorted(dupes.items(), key=lambda x: -x[1][0].stat().st_size):
        size = paths[0].stat().st_size
        recoverable = size * (len(paths) - 1)
        total_recoverable += recoverable
        total_files += len(paths) - 1

        print(f"\n  {c('Hash MD5', DIM)}: {c(h[:16] + '…', DIM)}  "
              f"{c(human_size(size), BLU)} × {len(paths)}")

        # Trier par date de modification pour déterminer l'original
        sorted_paths = sorted(paths, key=lambda p: p.stat().st_mtime)
        if keep == "newest":
            sorted_paths = list(reversed(sorted_paths))

        for j, p in enumerate(sorted_paths):
            mtime = os.path.getmtime(p)
            import datetime
            dt = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")
            if j == 0:
                tag = c("[GARDER]", GRN + BOLD)
            else:
                tag = c("[DOUBLON]", RED)
            print(f"    {tag}  {c(str(p), DIM)}  {c(dt, DIM)}")

    print(f"\n  {'─' * 70}")
    print(f"  Espace récupérable : {c(human_size(total_recoverable), YEL + BOLD)}")
    print(f"  Fichiers à supprimer : {c(str(total_files), RED + BOLD)}")
    return total_recoverable, total_files


def delete_duplicates(dupes: dict[str, list[Path]], keep: str, dry_run: bool) -> int:
    deleted = 0
    for h, paths in dupes.items():
        sorted_paths = sorted(paths, key=lambda p: p.stat().st_mtime)
        if keep == "newest":
            sorted_paths = list(reversed(sorted_paths))
        to_delete = sorted_paths[1:]  # garder le premier

        for p in to_delete:
            if dry_run:
                print(f"  {c('[DRY]', YEL)} Suppression : {c(str(p), DIM)}")
            else:
                try:
                    p.unlink()
                    print(f"  {c('✓', GRN)} Supprimé : {c(str(p), DIM)}")
                    deleted += 1
                except OSError as e:
                    print(c(f"  ✗ Erreur : {p} — {e}", RED))
    return deleted


# ── CLI ───────────────────────────────────────────────────────────────────────
def build_parser():
    p = argparse.ArgumentParser(
        prog="duplicate_finder",
        description="Détecte les fichiers dupliqués par hash et peut les supprimer",
    )
    p.add_argument("--dir", "-d", default=".", metavar="DOSSIER",
                   help="Dossier à analyser (défaut: répertoire courant)")
    p.add_argument("--recursive", "-r", action="store_true",
                   help="Analyser récursivement les sous-dossiers")
    p.add_argument("--filter", "-f", default="*", metavar="GLOB",
                   help="Filtre glob (ex: *.jpg, défaut: *)")
    p.add_argument("--algo", choices=["md5", "sha1", "sha256"], default="md5",
                   help="Algorithme de hash (défaut: md5)")
    p.add_argument("--min-size", type=int, default=1, metavar="OCTETS",
                   help="Taille minimale en octets pour être analysé (défaut: 1)")
    p.add_argument("--keep", choices=["oldest", "newest"], default="oldest",
                   help="Fichier à conserver : le plus ancien ou le plus récent (défaut: oldest)")
    p.add_argument("--delete", action="store_true",
                   help="Supprimer les doublons (conserve 1 exemplaire par groupe)")
    p.add_argument("--dry-run", "-n", action="store_true",
                   help="Prévisualiser sans supprimer")
    p.add_argument("--no-banner", action="store_true")
    return p


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.no_banner:
        banner()

    if not os.path.isdir(args.dir):
        print(c(f"  ✗ Dossier introuvable : {args.dir}", RED))
        sys.exit(1)

    dupes = scan_directory(args.dir, args.recursive, args.min_size, args.filter, args.algo)
    recoverable, count = display_duplicates(dupes, args.keep)

    if (args.delete or args.dry_run) and dupes:
        if args.dry_run:
            print(c("\n  [DRY RUN] Aucun fichier ne sera supprimé\n", YEL + BOLD))
        else:
            answer = input(c(f"\n  Supprimer {count} fichier(s) ? [o/N] ", RED + BOLD)).strip().lower()
            if answer not in ("o", "oui", "y", "yes"):
                print(c("  Annulé.\n", YEL))
                sys.exit(0)

        deleted = delete_duplicates(dupes, args.keep, args.dry_run)
        if not args.dry_run:
            print(c(f"\n  ✓ {deleted} fichier(s) supprimé(s) — {human_size(recoverable)} récupéré(s)\n", GRN + BOLD))
    elif not dupes:
        pass
    else:
        print(c("\n  Utilisez --delete pour supprimer les doublons.\n", DIM))


if __name__ == "__main__":
    main()
