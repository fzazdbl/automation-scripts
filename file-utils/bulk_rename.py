#!/usr/bin/env python3
"""
bulk_rename.py — Renommage en masse de fichiers avec patterns
Auteur : Mohamed Chahid Echattioui (@fzazdbl)
"""

import argparse
import os
import re
import sys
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
  ██████╗ ██╗   ██╗██╗     ██╗  ██╗    ██████╗ ███████╗███╗   ██╗ █████╗ ███╗   ███╗███████╗
  ██╔══██╗██║   ██║██║     ██║ ██╔╝    ██╔══██╗██╔════╝████╗  ██║██╔══██╗████╗ ████║██╔════╝
  ██████╔╝██║   ██║██║     █████╔╝     ██████╔╝█████╗  ██╔██╗ ██║███████║██╔████╔██║█████╗
  ██╔══██╗██║   ██║██║     ██╔═██╗     ██╔══██╗██╔══╝  ██║╚██╗██║██╔══██║██║╚██╔╝██║██╔══╝
  ██████╔╝╚██████╔╝███████╗██║  ██╗    ██║  ██║███████╗██║ ╚████║██║  ██║██║ ╚═╝ ██║███████╗
  ╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝     ╚═╝╚══════╝
{R}{CYN}  Renommage en masse  |  @fzazdbl{R}
""")


# ── Pattern engine ─────────────────────────────────────────────────────────────
def build_new_name(
    old_name: str,
    index: int,
    pattern: str | None,
    prefix: str,
    suffix: str,
    lowercase: bool,
    uppercase: bool,
    replace_spaces: str | None,
    regex_find: str | None,
    regex_replace: str | None,
    start: int,
    pad: int,
) -> str:
    stem = Path(old_name).stem
    ext = Path(old_name).suffix

    if pattern:
        # Remplace les tokens : {n}, {name}, {ext}
        new_stem = pattern
        new_stem = new_stem.replace("{n}", str(index + start).zfill(pad))
        new_stem = new_stem.replace("{name}", stem)
        new_stem = new_stem.replace("{ext}", ext.lstrip("."))
        # Si le pattern contient déjà l'extension, pas d'ajout
        if "." in Path(new_stem).suffix and Path(new_stem).suffix:
            return new_stem
        return new_stem + ext

    # Opérations sur le stem
    new_stem = stem
    if regex_find is not None:
        new_stem = re.sub(regex_find, regex_replace or "", new_stem)
    if replace_spaces:
        new_stem = new_stem.replace(" ", replace_spaces)
    if lowercase:
        new_stem = new_stem.lower()
    if uppercase:
        new_stem = new_stem.upper()
    new_stem = prefix + new_stem + suffix

    return new_stem + ext


def collect_files(directory: str, filter_glob: str, recursive: bool) -> list[Path]:
    base = Path(directory)
    if recursive:
        return sorted(base.rglob(filter_glob))
    return sorted(base.glob(filter_glob))


def do_rename(
    files: list[Path],
    pattern: str | None,
    prefix: str,
    suffix: str,
    lowercase: bool,
    uppercase: bool,
    replace_spaces: str | None,
    regex_find: str | None,
    regex_replace: str | None,
    start: int,
    pad: int,
    dry_run: bool,
) -> tuple[int, int]:
    renamed = 0
    skipped = 0

    for i, path in enumerate(files):
        new_name = build_new_name(
            path.name, i, pattern, prefix, suffix,
            lowercase, uppercase, replace_spaces,
            regex_find, regex_replace, start, pad
        )
        new_path = path.parent / new_name

        if new_path == path:
            skipped += 1
            continue

        if dry_run:
            print(
                f"  {c('[DRY]', YEL)} {c(path.name, DIM)}"
                f"  →  {c(new_name, GRN + BOLD)}"
            )
        else:
            if new_path.exists():
                print(c(f"  ✗ Conflit : {new_name} existe déjà, ignoré", RED))
                skipped += 1
                continue
            try:
                path.rename(new_path)
                print(
                    f"  {c('✓', GRN)} {c(path.name, DIM)}"
                    f"  →  {c(new_name, GRN + BOLD)}"
                )
                renamed += 1
            except OSError as e:
                print(c(f"  ✗ Erreur renommage {path.name} : {e}", RED))
                skipped += 1

    return renamed, skipped


# ── CLI ───────────────────────────────────────────────────────────────────────
def build_parser():
    p = argparse.ArgumentParser(
        prog="bulk_rename",
        description="Renommage en masse de fichiers avec patterns, préfixes et regex",
    )
    p.add_argument("--dir", "-d", default=".", metavar="DOSSIER",
                   help="Dossier source (défaut: répertoire courant)")
    p.add_argument("--filter", "-f", default="*", metavar="GLOB",
                   help="Filtre glob (ex: *.jpg, IMG_*.png, défaut: *)")
    p.add_argument("--pattern", metavar="PATTERN",
                   help="Pattern de renommage. Tokens: {n} (numéro), {name} (nom original), {ext} (extension). Ex: Photo_{n}.jpg")
    p.add_argument("--prefix", default="", help="Préfixe à ajouter au nom")
    p.add_argument("--suffix", default="", help="Suffixe à ajouter (avant l'extension)")
    p.add_argument("--lowercase", action="store_true", help="Convertir en minuscules")
    p.add_argument("--uppercase", action="store_true", help="Convertir en majuscules")
    p.add_argument("--replace-spaces", metavar="CHAR",
                   help="Remplacer les espaces par ce caractère (ex: _)")
    p.add_argument("--regex-find", metavar="REGEX", help="Expression régulière à chercher")
    p.add_argument("--regex-replace", metavar="TEXTE", default="",
                   help="Texte de remplacement pour --regex-find")
    p.add_argument("--start", type=int, default=1,
                   help="Numéro de départ pour {n} (défaut: 1)")
    p.add_argument("--pad", type=int, default=3,
                   help="Largeur zéro-padding pour {n} (défaut: 3 → 001)")
    p.add_argument("--recursive", "-r", action="store_true",
                   help="Traiter récursivement les sous-dossiers")
    p.add_argument("--dry-run", "-n", action="store_true",
                   help="Prévisualiser sans renommer (dry run)")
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

    files = collect_files(args.dir, args.filter, args.recursive)
    # Garder uniquement les fichiers (pas les dossiers)
    files = [f for f in files if f.is_file()]

    if not files:
        print(c(f"  Aucun fichier trouvé dans '{args.dir}' avec le filtre '{args.filter}'", YEL))
        sys.exit(0)

    mode = c("DRY RUN — aucun fichier ne sera modifié", YEL + BOLD) if args.dry_run else c("MODE RÉEL", GRN + BOLD)
    print(c(f"\n  {len(files)} fichier(s) trouvé(s) dans '{args.dir}' — {mode}\n", CYN))

    renamed, skipped = do_rename(
        files,
        pattern=args.pattern,
        prefix=args.prefix,
        suffix=args.suffix,
        lowercase=args.lowercase,
        uppercase=args.uppercase,
        replace_spaces=args.replace_spaces,
        regex_find=args.regex_find,
        regex_replace=args.regex_replace,
        start=args.start,
        pad=args.pad,
        dry_run=args.dry_run,
    )

    print(c(f"\n  Résultat : {renamed} renommé(s), {skipped} ignoré(s)\n", CYN + BOLD))


if __name__ == "__main__":
    main()
