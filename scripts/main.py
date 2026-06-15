import nmap                                 #für die Port-Scans 
import json                                 #für formatiertes Speichern
from datetime import datetime               #für Zeitstempel
import sys                                  #für Fehlerbehandlung
import traceback                            #für detaillierte Fehlerberichte
from pathlib import Path                    #für Dateipfade
import time                                 #für Wartezeiten    
import subprocess                            #für Git-Kommandos


def run_git(args, cwd, quiet=False):
    proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0 and not quiet:
        print(f"Git-Befehl fehlgeschlagen: {' '.join(args)}")
        if proc.stdout:
            print(proc.stdout)
        if proc.stderr:
            print(proc.stderr)
    return proc

# wartezeit(Sekunden) zwischen Scnas
waiting_time = 120

#Schleife für kontinuierliches Scannen
while True:

    scanner = nmap.PortScanner()

    network = "192.168.179.0/24"

    # versucht nmap -Pn -T4 --top-ports 100 auf dem angegebenen Netzwerk auszuführen
    try:
        scanner.scan(
            hosts=network,
            arguments="-Pn -T4 --top-ports 100"
        )

    except nmap.PortScannerError as e:
        print("Nmap-Fehler beim Ausführen von scanner.scan:", e)
        traceback.print_exc()
        print(f"Warte {waiting_time} Sekunden vor dem nächsten Versuch...")
        time.sleep(waiting_time)
        continue

    except Exception as e:
        print("Fehler beim Ausführen von scanner.scan:", e)
        traceback.print_exc()
        print(f"Warte {waiting_time} Sekunden vor dem nächsten Versuch...")
        time.sleep(waiting_time)
        continue

    # initialisierung der ergebnisse liste
    results = []

    # iteriere über alle gefundenen hosts und sammle relevante Informationen
    for host in scanner.all_hosts():

        #dict für hostinformationen erstellen
        host_data = {
            "ip": host,
            "hostname": scanner[host].hostname(),
            "state": scanner[host].state(),
            "ports": []
        }
        # iteriere über alle protokolle (z.B. tcp, udp) für den host
        for proto in scanner[host].all_protocols():

            # hole alle 
            ports = scanner[host][proto].keys()

            # iteriere über alle ports für das protokoll und sammle portinformationen
            for port in ports:
                host_data["ports"].append({
                    "port": port,
                    "protocol": proto,
                    "state": scanner[host][proto][port]["state"]
                })

        results.append(host_data)

    # Save into the repo folder scan_tool_logs/logs only
    project_root = Path(__file__).resolve().parents[1]
    repo_dir = project_root / "scan_tool_logs"
    logs_dir = repo_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    gitignore_path = repo_dir / ".gitignore"
    gitignore_content = "*\n!.gitignore\n!logs/\n!logs/**\n"
    if not gitignore_path.exists() or gitignore_path.read_text(encoding="utf-8") != gitignore_content:
        gitignore_path.write_text(gitignore_content, encoding="utf-8")

    # speichere die ergebnisse als formatiertes JSON mit Zeitstempel im Dateinamen
    data_str = json.dumps(results, indent=4, ensure_ascii=False)
    filename = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    out_path = logs_dir / filename
    out_path.write_text(data_str, encoding="utf-8")
    print(f"Scan gespeichert: {out_path}")

    # only keep the latest log file in scan_tool_logs/logs
    for existing_file in logs_dir.glob("*.json"):
        if existing_file != out_path:
            existing_file.unlink()
    print("Alte Logs entfernt, nur das neueste Log bleibt erhalten.")

    # push latest log to the remote repository
    repo_url = "https://github.com/kiwikrieger681/scan_tool_logs.git"
    git_branch = "main"

    try:
        if not (repo_dir / ".git").exists():
            init_proc = run_git(["git", "init"], cwd=repo_dir)
            if init_proc.returncode != 0:
                raise subprocess.CalledProcessError(init_proc.returncode, init_proc.args, output=init_proc.stdout, stderr=init_proc.stderr)

        branch_proc = run_git(["git", "branch", "-M", git_branch], cwd=repo_dir)
        if branch_proc.returncode != 0:
            raise subprocess.CalledProcessError(branch_proc.returncode, branch_proc.args, output=branch_proc.stdout, stderr=branch_proc.stderr)

        remote_proc = run_git(["git", "remote", "get-url", "origin"], cwd=repo_dir, quiet=True)
        if remote_proc.returncode != 0:
            print("Remote 'origin' existiert noch nicht, füge es hinzu...")
            add_proc = run_git(["git", "remote", "add", "origin", repo_url], cwd=repo_dir)
            if add_proc.returncode != 0:
                raise subprocess.CalledProcessError(add_proc.returncode, add_proc.args, output=add_proc.stdout, stderr=add_proc.stderr)
        elif remote_proc.stdout.strip() != repo_url:
            set_url_proc = run_git(["git", "remote", "set-url", "origin", repo_url], cwd=repo_dir)
            if set_url_proc.returncode != 0:
                raise subprocess.CalledProcessError(set_url_proc.returncode, set_url_proc.args, output=set_url_proc.stdout, stderr=set_url_proc.stderr)

        add_proc = run_git(["git", "add", "-A"], cwd=repo_dir)
        if add_proc.returncode != 0:
            raise subprocess.CalledProcessError(add_proc.returncode, add_proc.args, output=add_proc.stdout, stderr=add_proc.stderr)

        status_proc = run_git(["git", "status", "--porcelain"], cwd=repo_dir)
        if status_proc.returncode != 0:
            raise subprocess.CalledProcessError(status_proc.returncode, status_proc.args, output=status_proc.stdout, stderr=status_proc.stderr)

        if status_proc.stdout.strip():
            commit_proc = run_git(["git", "commit", "-m", f"Add latest scan {filename}"], cwd=repo_dir)
            if commit_proc.returncode != 0:
                raise subprocess.CalledProcessError(commit_proc.returncode, commit_proc.args, output=commit_proc.stdout, stderr=commit_proc.stderr)
        else:
            print("Keine neuen Änderungen zum Committen.")

        fetch_proc = run_git(["git", "fetch", "origin"], cwd=repo_dir)
        if fetch_proc.returncode != 0:
            print("Remote-Fetch fehlgeschlagen, überspringe Push. Versuche später erneut.")
            continue

        ls_remote = run_git(["git", "ls-remote", "--heads", "origin", git_branch], cwd=repo_dir)
        if ls_remote.returncode != 0:
            print("Remote-Branch-Abfrage fehlgeschlagen, überspringe Pull/Push.")
            continue

        if ls_remote.stdout.strip():
            pull_proc = run_git(["git", "pull", "--rebase", "origin", git_branch], cwd=repo_dir)
            if pull_proc.returncode != 0:
                print("Remote-Pull fehlgeschlagen, überspringe Push.")
                continue

        push_proc = run_git(["git", "push", "-u", "origin", git_branch], cwd=repo_dir)
        if push_proc.returncode != 0:
            print("Git-Push fehlgeschlagen, versuche es später erneut.")
            continue

        print("Neuestes Log ins Remote-Repo gepusht.")
    except subprocess.CalledProcessError as e:
        print("Git-Operation endgültig fehlgeschlagen:", e)
        if e.stdout:
            print(e.stdout)
        if e.stderr:
            print(e.stderr)
    except FileNotFoundError:
        print("Git wurde nicht gefunden. Bitte installiere Git oder stelle sicher, dass es im PATH ist.")

    # abgeschlossen nachicht + warten
    print("Scan abgeschlossen")
    print(f"Warte {waiting_time} Sekunden bis zum nächsten Scan...")
    time.sleep(waiting_time)
    
