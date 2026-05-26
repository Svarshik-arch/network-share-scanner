import os
import sys
import subprocess
import threading
import platform
import schedule
import time
import logging
import inquirer
import shutil
from typing import List, Dict, Optional


def check_dependencies():
    required_packages = ['inquirer', 'schedule']
    missing_packages = [pkg for pkg in required_packages if not package_installed(pkg)]
    if missing_packages:
        print(f"Installation des dépendances requises : {', '.join(missing_packages)}...")
        subprocess.run([sys.executable, '-m', 'pip', 'install', *missing_packages])


def package_installed(package):
    try:
        __import__(package)
        return True
    except ImportError:
        return False


def _find_mount_point() -> str:
    """Returns a safe default mount directory based on the OS."""
    os_type = platform.system().lower()
    if os_type == "darwin":
        base = "/Volumes"
    elif os_type == "linux":
        base = "/mnt"
    else:
        base = "/tmp/network_drives"
    os.makedirs(base, exist_ok=True)
    return base


def _get_credentials() -> Optional[Dict[str, str]]:
    """Asks for SMB credentials if needed. Returns dict or None for guest."""
    questions = [
        inquirer.Text("username", message="Nom d'utilisateur SMB (laisser vide pour invité)"),
        inquirer.Password("password", message="Mot de passe SMB (laisser vide si pas de mot de passe)"),
    ]
    answers = inquirer.prompt(questions)
    if answers and answers["username"]:
        return {"username": answers["username"], "password": answers.get("password", "")}
    return None


class NetworkDiskScanner:
    def __init__(self, background_scan: bool = False, credentials: Optional[Dict[str, str]] = None):
        self.logger = logging.getLogger(__name__)
        logging.basicConfig(level=logging.INFO)
        self.stop_event = threading.Event()
        self.discovered_drives = []
        self.check_thread = None
        self.credentials = credentials
        self.os_type = platform.system().lower()
        if background_scan:
            self.check_thread = threading.Thread(target=self._background_scan, daemon=True)
            self.check_thread.start()

    def _background_scan(self):
        schedule.every(10).minutes.do(self.scan_network_drives)
        while not self.stop_event.is_set():
            schedule.run_pending()
            time.sleep(60)

    # ─── Scanning ────────────────────────────────────────────────

    def scan_network_drives(self) -> List[Dict]:
        """Scans the network for SMB shares using the appropriate tool for the OS."""
        if self.os_type == "darwin":
            return self._scan_macos()
        elif self.os_type == "linux":
            return self._scan_linux()
        else:
            self.logger.error("Système d'exploitation non supporté pour le scan réseau.")
            return []

    def _scan_macos(self) -> List[Dict]:
        """Uses smbutil on macOS to discover SMB shares."""
        if not shutil.which("smbutil"):
            self.logger.error("'smbutil' n'est pas installé. Impossible de scanner le réseau.")
            return []
        try:
            result = subprocess.run(["smbutil", "view", "-g", "//"], capture_output=True, text=True)
            if result.returncode == 0:
                self.discovered_drives = self._parse_smb_shares_macos(result.stdout)
                return self.discovered_drives
            else:
                self.logger.error("Erreur lors de la recherche de disques réseau avec smbutil")
        except Exception as e:
            self.logger.error(f"Erreur de scan: {e}")
        return []

    def _parse_smb_shares_macos(self, scan_output: str) -> List[Dict]:
        """Parses the output of smbutil view."""
        smb_shares = []
        lines = scan_output.strip().split('\n')
        for line in lines:
            try:
                if 'smb' in line.lower():
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    smb_shares.append({
                        'protocol': 'smb',
                        'server': parts[0],
                        'share': parts[1],
                    })
            except Exception as e:
                self.logger.error(f"Erreur lors du parsing SMB : {e}")
        return smb_shares

    def _scan_linux(self) -> List[Dict]:
        """Uses smbclient on Linux to discover SMB shares in the local network."""
        if not shutil.which("smbclient"):
            self.logger.error("'smbclient' n'est pas installé. Installez-le avec : sudo apt install smbclient")
            return []
        try:
            # Try to scan the local broadcast range for SMB servers
            # First, find the local IP range
            ip_result = subprocess.run(
                ["ip", "-4", "addr", "show", "scope", "global"],
                capture_output=True, text=True
            )
            if ip_result.returncode != 0:
                # Fallback: try hostname -I
                ip_result = subprocess.run(
                    ["hostname", "-I"], capture_output=True, text=True
                )
                if ip_result.returncode != 0:
                    self.logger.error("Impossible de déterminer l'adresse IP locale.")
                    return []

            # Extract subnet from the first IP found
            import re
            ip_match = re.search(r'inet (\d+\.\d+\.\d+)\.', ip_result.stdout)
            if not ip_match:
                self.logger.error("Format d'adresse IP non reconnu.")
                return []
            subnet = ip_match.group(1)

            discovered = []
            self.logger.info(f"Scan du sous-réseau {subnet}.0/24...")

            # Scan common SMB hosts (.1 to .254)
            for i in range(1, 255):
                ip = f"{subnet}.{i}"
                try:
                    result = subprocess.run(
                        ["smbclient", "-L", ip, "-N", "--option=client min protocol=NT1"],
                        capture_output=True, text=True, timeout=5
                    )
                    if result.returncode == 0 or "session setup failed" not in result.stderr.lower():
                        # Parse share names from smbclient output
                        for line in result.stdout.split('\n'):
                            if 'Disk' in line or line.strip().startswith('\t'):
                                parts = line.strip().split()
                                if parts and parts[0].endswith('$') is False and parts[0] not in ('', 'Sharename'):
                                    share_name = parts[0].strip()
                                    if share_name and not share_name.startswith('-') and not share_name.startswith('\\'):
                                        discovered.append({
                                            'protocol': 'smb',
                                            'server': ip,
                                            'share': share_name,
                                        })
                except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
                    continue

            self.discovered_drives = discovered
            return discovered

        except Exception as e:
            self.logger.error(f"Erreur lors du scan Linux : {e}")
            return []

    # ─── Mounting ────────────────────────────────────────────────

    def mount_drive(self, drive: Dict) -> bool:
        mount_point = os.path.join(_find_mount_point(), drive['share'].replace(' ', '_').replace('/', '_'))
        drive['mount_point'] = mount_point

        # Create mount point directory if it doesn't exist
        if not os.path.exists(mount_point):
            try:
                os.makedirs(mount_point, exist_ok=True)
            except OSError as e:
                self.logger.error(f"Impossible de créer le point de montage {mount_point}: {e}")
                return False

        if self.os_type == "darwin":
            return self._mount_macos(drive)
        elif self.os_type == "linux":
            return self._mount_linux(drive)
        else:
            self.logger.error("OS non supporté pour le montage réseau.")
            return False

    def _mount_macos(self, drive: Dict) -> bool:
        # Build the SMB URL — ensure there's a '/' between server and share
        smb_url = f"//{drive['server']}/{drive['share']}"
        mount_cmd = ["mount_smbfs", smb_url, drive['mount_point']]

        result = subprocess.run(mount_cmd, capture_output=True, text=True)
        if result.returncode == 0:
            self.logger.info(f"Disque {drive['share']} monté avec succès sur {drive['mount_point']}")
            return True
        else:
            self.logger.error(f"Échec du montage de {drive['share']}: {result.stderr}")
            return False

    def _mount_linux(self, drive: Dict) -> bool:
        smb_url = f"//{drive['server']}/{drive['share']}"

        if self.credentials:
            mount_opts = f"username={self.credentials['username']},password={self.credentials['password']}"
        else:
            mount_opts = "guest,uid=1000,gid=1000"

        mount_cmd = ["mount", "-t", "cifs", smb_url, drive['mount_point'], "-o", mount_opts]

        self.logger.info(f"Tentative de montage : {smb_url} -> {drive['mount_point']}")
        result = subprocess.run(mount_cmd, capture_output=True, text=True)
        if result.returncode == 0:
            self.logger.info(f"Disque {drive['share']} monté avec succès sur {drive['mount_point']}")
            return True
        else:
            self.logger.error(f"Échec du montage de {drive['share']}: {result.stderr}")
            return False

    # ─── Interactive ─────────────────────────────────────────────

    def interactive_mount(self):
        if not self.discovered_drives:
            self.scan_network_drives()
        if not self.discovered_drives:
            print("Aucun disque réseau détecté.")
            return

        choices = [f"{d['share']} ({d['server']})" for d in self.discovered_drives]
        choices.append("⟳ Re-scanner le réseau")

        question = [inquirer.List("drive", message="Sélectionnez un disque à monter", choices=choices)]
        answer = inquirer.prompt(question)
        if answer:
            if answer['drive'] == "⟳ Re-scanner le réseau":
                self.discovered_drives = []
                self.interactive_mount()
                return
            selected_drive = next(
                d for d in self.discovered_drives
                if f"{d['share']} ({d['server']})" == answer['drive']
            )
            self.mount_drive(selected_drive)

    def stop(self):
        self.stop_event.set()
        if self.check_thread and self.check_thread.is_alive():
            self.check_thread.join(timeout=5)


def main():
    check_dependencies()
    import argparse
    parser = argparse.ArgumentParser(description="Outil de scan et montage des disques réseau")
    parser.add_argument("--scan", action="store_true", help="Scanne les disques réseau disponibles")
    parser.add_argument("--mount", metavar="NOM", help="Monte un disque réseau par son nom")
    parser.add_argument("--username", metavar="USER", help="Nom d'utilisateur SMB (Linux)")
    parser.add_argument("--password", metavar="PASS", help="Mot de passe SMB (Linux)")
    args = parser.parse_args()

    credentials = None
    if args.username:
        credentials = {"username": args.username, "password": args.password or ""}

    scanner = NetworkDiskScanner(background_scan=False, credentials=credentials)

    try:
        if args.scan:
            drives = scanner.scan_network_drives()
            print("Disques réseau trouvés :")
            for d in drives:
                print(f"  - {d['share']} sur {d['server']}")
            return

        if args.mount:
            scanner.scan_network_drives()
            drive = next((d for d in scanner.discovered_drives if d['share'] == args.mount), None)
            if drive:
                if not credentials and scanner.os_type == "linux":
                    print("Connexion sans mot de passe (guest). Si cela échoue, utilisez --username et --password.")
                success = scanner.mount_drive(drive)
                print("Montage réussi !" if success else "Échec du montage.")
            else:
                print("Disque non trouvé.")
            return

        # Interactive mode with background scanning
        if scanner.os_type == "linux" and not credentials:
            print("ℹ Pour monter un disque Linux, vous pouvez spécifier --username et --password.")
            credentials = _get_credentials()
            if credentials is None:
                print("Tentative de connexion en invité...")

        scanner = NetworkDiskScanner(background_scan=True, credentials=credentials)
        scanner.interactive_mount()
    finally:
        scanner.stop()


if __name__ == "__main__":
    main()
