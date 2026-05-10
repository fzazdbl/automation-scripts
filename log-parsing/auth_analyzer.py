#!/usr/bin/env python3
"""
auth_analyzer.py — Analyse des logs Windows Event Viewer exportés en XML
Auteur : Mohamed Chahid Echattioui (@fzazdbl)
"""

import argparse
import collections
import sys
import xml.etree.ElementTree as ET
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
  ███████╗██╗   ██╗███████╗███╗   ██╗████████╗    ██╗      ██████╗  ██████╗
  ██╔════╝██║   ██║██╔════╝████╗  ██║╚══██╔══╝    ██║     ██╔═══██╗██╔════╝
  █████╗  ██║   ██║█████╗  ██╔██╗ ██║   ██║       ██║     ██║   ██║██║  ███╗
  ██╔══╝  ╚██╗ ██╔╝██╔══╝  ██║╚██╗██║   ██║       ██║     ██║   ██║██║   ██║
  ███████╗ ╚████╔╝ ███████╗██║ ╚████║   ██║       ███████╗╚██████╔╝╚██████╔╝
  ╚══════╝  ╚═══╝  ╚══════╝╚═╝  ╚═══╝  ╚═╝       ╚══════╝ ╚═════╝  ╚═════╝
{R}{CYN}  Windows Event Log Analyzer  |  @fzazdbl{R}
""")


# ── Event IDs Windows Security ────────────────────────────────────────────────
EVENT_DESCRIPTIONS = {
    "4624": ("Connexion réussie", GRN),
    "4625": ("Échec de connexion", RED),
    "4634": ("Déconnexion", DIM),
    "4648": ("Connexion avec credentials explicites", YEL),
    "4656": ("Accès objet demandé", DIM),
    "4672": ("Privilèges spéciaux assignés", YEL),
    "4720": ("Compte utilisateur créé", CYN),
    "4722": ("Compte utilisateur activé", CYN),
    "4723": ("Tentative changement MDP", YEL),
    "4724": ("Tentative reset MDP", YEL),
    "4725": ("Compte utilisateur désactivé", YEL),
    "4726": ("Compte utilisateur supprimé", RED),
    "4728": ("Membre ajouté groupe sécurité global", CYN),
    "4732": ("Membre ajouté groupe sécurité local", CYN),
    "4740": ("Compte verrouillé", RED),
    "4756": ("Membre ajouté groupe universel", CYN),
    "4768": ("Ticket Kerberos TGT demandé", DIM),
    "4769": ("Ticket Kerberos de service demandé", DIM),
    "4771": ("Kerberos pre-auth échoué", RED),
    "4776": ("Validation credentials NTLM", YEL),
    "4798": ("Enum groupes locaux d'un compte", YEL),
    "4799": ("Enum membres groupe local sécurité", YEL),
}

LOGON_TYPES = {
    "2": "Interactif (console)",
    "3": "Réseau (partage/SMB)",
    "4": "Batch (tâche planifiée)",
    "5": "Service",
    "7": "Déverrouillage",
    "8": "Réseau texte clair",
    "9": "NewCredentials (runas /netonly)",
    "10": "RemoteInteractive (RDP/TS)",
    "11": "CachedInteractive",
}

# Namespace XML Windows Event Log
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


# ── Parsing ───────────────────────────────────────────────────────────────────
def get_text(elem, tag: str, ns: str = NS) -> str:
    found = elem.find(f"{{{ns}}}{tag}")
    return found.text.strip() if found is not None and found.text else ""


def get_data(event_data, name: str) -> str:
    for data in event_data:
        if data.get("Name") == name:
            return (data.text or "").strip()
    return ""


def parse_evtx_xml(path: str) -> list[dict]:
    events = []
    try:
        tree = ET.parse(path)
        root = tree.getroot()
    except ET.ParseError as e:
        print(c(f"  ✗ Erreur parsing XML : {e}", RED))
        sys.exit(1)
    except FileNotFoundError:
        print(c(f"  ✗ Fichier introuvable : {path}", RED))
        sys.exit(1)

    # Deux formats possibles : racine <Events> ou <Event> direct
    items = root.findall(f"{{{NS}}}Event") or root.findall("Event") or [root]
    if root.tag in (f"{{{NS}}}Event", "Event"):
        items = [root]

    for event in items:
        try:
            sys_elem = event.find(f"{{{NS}}}System") or event.find("System")
            if sys_elem is None:
                continue

            event_id_elem = sys_elem.find(f"{{{NS}}}EventID") or sys_elem.find("EventID")
            event_id = event_id_elem.text.strip() if event_id_elem is not None else "?"

            time_elem = sys_elem.find(f"{{{NS}}}TimeCreated") or sys_elem.find("TimeCreated")
            timestamp = time_elem.get("SystemTime", "?") if time_elem is not None else "?"

            computer_elem = sys_elem.find(f"{{{NS}}}Computer") or sys_elem.find("Computer")
            computer = computer_elem.text.strip() if computer_elem is not None and computer_elem.text else "?"

            evdata = event.find(f"{{{NS}}}EventData") or event.find("EventData")
            data_elems = evdata.findall(f"{{{NS}}}Data") if evdata is not None else []
            if not data_elems:
                data_elems = evdata.findall("Data") if evdata is not None else []

            subject_user = get_data(data_elems, "SubjectUserName") or get_data(data_elems, "TargetUserName")
            target_user = get_data(data_elems, "TargetUserName")
            workstation = get_data(data_elems, "WorkstationName")
            ip_addr = get_data(data_elems, "IpAddress")
            logon_type = get_data(data_elems, "LogonType")
            failure_reason = get_data(data_elems, "FailureReason")
            status = get_data(data_elems, "Status")
            substatus = get_data(data_elems, "SubStatus")

            events.append({
                "event_id": event_id,
                "timestamp": timestamp[:19].replace("T", " "),
                "computer": computer,
                "subject_user": subject_user,
                "target_user": target_user,
                "workstation": workstation,
                "ip": ip_addr,
                "logon_type": logon_type,
                "failure_reason": failure_reason,
                "status": status,
                "substatus": substatus,
            })
        except Exception:
            continue

    return events


# ── Analyse ───────────────────────────────────────────────────────────────────
def analyze(events: list[dict], threshold: int) -> dict:
    failed = [e for e in events if e["event_id"] == "4625"]
    success = [e for e in events if e["event_id"] == "4624"]
    locked = [e for e in events if e["event_id"] == "4740"]

    failed_by_ip = collections.Counter(e["ip"] for e in failed if e["ip"] and e["ip"] != "-")
    failed_by_user = collections.Counter(e["target_user"] for e in failed if e["target_user"])
    event_counts = collections.Counter(e["event_id"] for e in events)
    logon_type_counts = collections.Counter(e["logon_type"] for e in success if e["logon_type"])

    brute_ips = [(ip, cnt) for ip, cnt in failed_by_ip.most_common() if cnt >= threshold]

    return {
        "total": len(events),
        "failed": failed,
        "success": success,
        "locked": locked,
        "failed_by_ip": failed_by_ip,
        "failed_by_user": failed_by_user,
        "event_counts": event_counts,
        "logon_type_counts": logon_type_counts,
        "brute_ips": brute_ips,
        "threshold": threshold,
    }


# ── Affichage ──────────────────────────────────────────────────────────────────
def print_report(r: dict, show_all: bool) -> None:
    print(c(f"\n  ┌─ Résumé général ─────────────────────────────────────", DIM))
    print(f"  {'Événements total':<30}: {c(str(r['total']), BOLD)}")
    print(f"  {'Échecs connexion (4625)':<30}: {c(str(len(r['failed'])), RED + BOLD)}")
    print(f"  {'Connexions réussies (4624)':<30}: {c(str(len(r['success'])), GRN)}")
    print(f"  {'Comptes verrouillés (4740)':<30}: {c(str(len(r['locked'])), RED)}")
    print(f"  {'IPs brute-force (≥{})'.format(r['threshold']):<30}: {c(str(len(r['brute_ips'])), RED + BOLD)}")

    if r["event_counts"]:
        print(c(f"\n  ─── Répartition des événements ─────────────────────", DIM))
        for eid, cnt in r["event_counts"].most_common(15):
            desc, col = EVENT_DESCRIPTIONS.get(eid, ("Événement inconnu", DIM))
            print(f"  {c(eid, col):<20} {c(desc, DIM):<40} {c(str(cnt), BOLD)}")

    if r["brute_ips"]:
        print(c(f"\n  ─── Brute-Force détecté ────────────────────────────", RED))
        for ip, cnt in r["brute_ips"][:20]:
            print(f"  {c('⚠', RED)} {c(ip, RED + BOLD):<25} {c(str(cnt) + ' échecs', BOLD)}")

    if r["failed_by_user"]:
        print(c(f"\n  ─── Top comptes ciblés ─────────────────────────────", YEL))
        for user, cnt in r["failed_by_user"].most_common(15):
            print(f"  {c(user, YEL + BOLD):<30} {cnt} échec(s)")

    if r["logon_type_counts"]:
        print(c(f"\n  ─── Types de connexions réussies ────────────────────", GRN))
        for lt, cnt in r["logon_type_counts"].most_common():
            desc = LOGON_TYPES.get(lt, "Inconnu")
            print(f"  Type {c(lt, GRN + BOLD):<12} {c(desc, DIM):<35} {cnt}")

    if r["locked"]:
        print(c(f"\n  ─── Comptes verrouillés ─────────────────────────────", RED))
        for e in r["locked"][:20]:
            print(f"  {c('!', RED + BOLD)} {c(e['timestamp'], DIM):<22} compte: {c(e['target_user'], RED + BOLD)}")

    if show_all and r["failed"]:
        print(c(f"\n  ─── Détail échecs (50 premiers) ─────────────────────", RED))
        print(f"  {c('Timestamp', BLU):<22} {c('Utilisateur', BLU):<25} {c('IP', BLU):<18} {c('Type', BLU)}")
        for e in r["failed"][:50]:
            lt = LOGON_TYPES.get(e["logon_type"], e["logon_type"])
            print(
                f"  {c(e['timestamp'], DIM):<22}"
                f"  {c(e['target_user'], YEL):<25}"
                f"  {c(e['ip'], RED):<18}"
                f"  {c(lt, DIM)}"
            )

    print()


# ── CLI ───────────────────────────────────────────────────────────────────────
def build_parser():
    p = argparse.ArgumentParser(
        prog="auth_analyzer",
        description="Analyse des logs Windows Security exportés en XML (Event Viewer)",
    )
    p.add_argument("xmlfile", help="Fichier XML exporté depuis l'Observateur d'événements")
    p.add_argument("--threshold", "-t", type=int, default=5,
                   help="Seuil d'échecs pour signaler une IP brute-force (défaut: 5)")
    p.add_argument("--all", "-a", action="store_true", dest="show_all",
                   help="Afficher le détail des 50 premiers échecs")
    p.add_argument("--no-banner", action="store_true")
    return p


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.no_banner:
        banner()

    print(c(f"\n  Parsing : {args.xmlfile}\n", YEL))
    events = parse_evtx_xml(args.xmlfile)

    if not events:
        print(c("  Aucun événement trouvé dans ce fichier XML.", YEL))
        sys.exit(0)

    print(c(f"  {len(events)} événement(s) chargé(s)\n", CYN))
    r = analyze(events, args.threshold)
    print_report(r, args.show_all)


if __name__ == "__main__":
    main()
