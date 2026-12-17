import os
import re
import sys
import csv
import json
import base64
import shutil
import tempfile
import datetime
import xmltodict
import subprocess
import importlib.resources
import requests

if sys.version_info < (3, 13):
    raise RuntimeError(
        f"Python 3.13 or greater is required "
        f"(running {sys.version_info.major}.{sys.version_info.minor})"
    )
from pathlib import Path
from collections import defaultdict
from time import sleep
import xml.etree.ElementTree as ET
from itertools import groupby, count
import numpy as np
import jinja2
from PIL import Image
import imagehash
from sklearn.cluster import DBSCAN
from .voodoo import Voodoo
from .mail_api import MailAPI


class PinCushionScan:
    """
    Orchestrates masscan/nmap port scanning, screenshot capture, SSL auditing,
    and OSINT lookups.
    """

    def __init__(self, **kwargs):
        """Initialize scan configuration, binary paths, and output directory."""
        _ts = datetime.datetime.now()
        _ts_str = _ts.strftime("%Y-%m-%d_%H-%M-%S-") + f"{_ts.microsecond // 1000:03d}"
        self.interface_name = "eth0"
        self.base_dir = os.path.join(os.path.expanduser("~/exercism_reports"), _ts_str)
        if os.environ.get("BASEDIR"):
            self.base_dir = os.environ.get("BASEDIR")
        elif kwargs.get("BASEDIR"):
            self.base_dir = kwargs.get("BASEDIR")
        self.masscan_bin = (
            os.environ.get("MASSCANBIN") or kwargs.get("MASSCANBIN") or shutil.which("masscan")
        )
        self.nmap_bin = (
            os.environ.get("NMAPBIN") or kwargs.get("NMAPBIN") or shutil.which("nmap")
        )
        if not self.masscan_bin:
            raise RuntimeError("masscan not found. Install with: apt install masscan")
        if not self.nmap_bin:
            raise RuntimeError("nmap not found. Install with: apt install nmap")
        self.voodoo_obj = Voodoo(**kwargs)
        if not os.path.isdir(self.base_dir):
            os.makedirs(self.base_dir, exist_ok=True)
        # NOTE: anything below 4 will cause nmap to disable parallelism and run one host at a time,
        # which is not what we want. 4 is a good balance of speed and reliability for large scans.
        self.nmap_timing_num = 4
        self.dns_server = "1.1.1.1"
        self.eyewitness_bin = (
            os.environ.get("EYEWITNESSBIN") or kwargs.get("EYEWITNESSBIN")
            or shutil.which("eyewitness") or shutil.which("EyeWitness")
        )
        if not self.eyewitness_bin:
            raise RuntimeError("eyewitness not found. Install with: apt install eyewitness")
        self.proxy_ip = os.environ.get("PROXY_IP", kwargs.get("PROXY_IP", "127.0.0.1"))
        self.proxy_port = os.environ.get("PROXY_PORT", kwargs.get("PROXY_PORT", "9050"))
        self.ffmpeg_bin = (
            os.environ.get("FFMPEGBIN") or kwargs.get("FFMPEGBIN") or shutil.which("ffmpeg")
        )
        self.sslscan_bin = (
            os.environ.get("SSLSCANBIN") or kwargs.get("SSLSCANBIN") or shutil.which("sslscan")
        )
        self.recon_bin = (
            os.environ.get("RECONBIN") or kwargs.get("RECONBIN") or shutil.which("recon-ng")
        )
        if not self.ffmpeg_bin:
            raise RuntimeError("ffmpeg not found. Install with: apt install ffmpeg")
        if not self.sslscan_bin:
            raise RuntimeError("sslscan not found. Install with: apt install sslscan")
        if not self.recon_bin:
            raise RuntimeError("recon-ng not found. Install with: pip install recon-ng")
        self.dehashed_email = os.environ.get("DEHASHED_EMAIL", kwargs.get("DEHASHED_EMAIL", ""))
        self.dehashed_api_key = os.environ.get(
            "DEHASHED_API_KEY", kwargs.get("DEHASHED_API_KEY", "")
        )
        self.substrings = ['apache/', 'nginx/', 'ubuntu', 'debian', 'password']
        self.regex_pattern = r"([0-9]{1,2}\.){1,3}.?"
        self.exclude_substrings = ['tls/', 'awselb/', 'server: gws']

    @staticmethod
    def set_config(assignments, show=False):
        """Read/write API keys and credentials to ~/.config/exercism.json and /etc/environment."""
        # Resolve the real user's home even when invoked under sudo
        sudo_user = os.environ.get("SUDO_USER")
        home_dir = os.path.expanduser(f"~{sudo_user}") if sudo_user else os.path.expanduser("~")
        config_dir = os.path.join(home_dir, ".config")
        config_path = os.path.join(config_dir, "exercism.json")

        if show:
            if os.path.exists(config_path):
                with open(config_path, encoding="utf-8") as f:
                    current = json.load(f)
                print(json.dumps(current, indent=4))
            else:
                print(f"No config found at {config_path}")
            return

        # Parse KEY=VALUE pairs
        updates = {}
        for item in assignments:
            if "=" not in item:
                raise ValueError(f"Invalid format '{item}': expected KEY=VALUE")
            key, _, value = item.partition("=")
            updates[key.strip()] = value.strip()

        if not updates:
            raise ValueError("No KEY=VALUE pairs provided.")

        # Write ~/.config/exercism.json
        os.makedirs(config_dir, exist_ok=True)
        existing = {}
        if os.path.exists(config_path):
            with open(config_path, encoding="utf-8") as f:
                existing = json.load(f)
        existing.update(updates)
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(existing, f, indent=4)
        print(f"Written to {config_path}")

        # Write /etc/environment (requires root)
        if os.geteuid() != 0:
            print("Root required for /etc/environment — re-running with sudo...")
            result = subprocess.run(["sudo"] + sys.argv, check=False)
            sys.exit(result.returncode)

        env_path = "/etc/environment"
        env_dict = {}
        header_lines = []
        if os.path.exists(env_path):
            with open(env_path, encoding="utf-8") as f:
                for line in f:
                    line = line.rstrip()
                    if "=" in line and not line.startswith("#"):
                        k, _, v = line.partition("=")
                        env_dict[k.strip()] = v.strip().strip('"')
                    else:
                        header_lines.append(line)
        env_dict.update(updates)
        with open(env_path, "w", encoding="utf-8") as f:
            for line in header_lines:
                f.write(line + "\n")
            for k, v in env_dict.items():
                f.write(f'{k}="{v}"\n')
        print(f"Written to {env_path}")

    @staticmethod
    def install_system_deps():
        """Install system dependencies and configure tor. On Linux, elevates via sudo if not root."""
        is_macos = sys.platform == "darwin"

        if not is_macos and os.geteuid() != 0:
            print("Root required — re-running with sudo...")
            result = subprocess.run(["sudo"] + sys.argv, check=False)
            sys.exit(result.returncode)

        if is_macos:
            brew_packages = [
                "curl", "python@3.13", "git", "make", "gcc",
                "ffmpeg", "sslscan", "nmap", "masscan",
                "openssl", "nss", "cmake", "expat", "zlib", "ncurses",
                "bzip2", "xz", "sqlite", "libffi", "tcl-tk",
                "gdbm", "readline", "pkg-config", "gobject-introspection",
                "mariadb", "mariadb-connector-c",
                "cairo", "glib", "gtk+3", "nano",
            ]
            print("Installing system packages via brew...")
            result = subprocess.run(["brew", "install"] + brew_packages, check=False)
            if result.returncode != 0:
                raise RuntimeError(f"brew install failed with exit code {result.returncode}")
        else:
            distro_id = ""
            try:
                with open("/etc/os-release", encoding="utf-8") as _f:
                    for _line in _f:
                        _k, _, _v = _line.strip().partition("=")
                        if _k == "ID":
                            distro_id = _v.strip('"').lower()
                            break
            except OSError:
                pass

            apt_packages = [
                "curl", "xvfb", "python3", "python3-dev", "python3-venv", "git", "make", "gcc",
                "tor", "ffmpeg", "sslscan", "nmap", "masscan",
                "libssl-dev", "g++", "libnss3", "libnss3-dev", "libnss3-tools",
                "build-essential", "cmake", "libexpat1-dev", "zlib1g-dev", "libncurses-dev",
                "libbz2-dev", "liblzma-dev", "libsqlite3-dev", "libffi-dev", "tcl-dev",
                "linux-headers-generic", "libgdbm-dev", "libreadline-dev", "tk", "tk-dev",
                "libgdbm-compat-dev", "libbluetooth-dev", "python3-pkgconfig",
                "libgirepository1.0-dev", "mariadb-server", "libmariadb-dev", "iptables",
                "libcairo2-dev", "libglib2.0-dev", "gir1.2-gtk-3.0", "pkg-config", "nano",
            ]
            if distro_id == "kali":
                apt_packages += ["eyewitness", "libgirepository-2.0-dev"]

            print("Installing system packages via apt...")
            result = subprocess.run(["apt", "install", "-y"] + apt_packages, check=False)
            if result.returncode != 0:
                raise RuntimeError(f"apt install failed with exit code {result.returncode}")

            print("Deploying torrc...")
            torrc_src = importlib.resources.files("needlecraft.config").joinpath("torrc")
            with importlib.resources.as_file(torrc_src) as torrc_path:
                subprocess.run(["cp", "-f", str(torrc_path), "/etc/tor/torrc"], check=True)
            print("Tor is not started automatically. Start it with: systemctl start tor")

            print("Applying iptables rules...")
            try:
                subprocess.run(
                    ["iptables", "-A", "INPUT", "-p", "tcp", "--dport", "61000", "-j", "DROP"],
                    check=True,
                )
            except (subprocess.CalledProcessError, OSError) as exc:
                print(f"Failed to apply iptables rules, skipping: {exc}")

        PinCushionScan._install_setuid_launchers()

        print("Done.")

    @staticmethod
    def _install_setuid_launchers(dest_dir="/usr/local/bin"):
        """Install setuid-root launchers for the console scripts into a system path.

        The ``exercism`` and ``salvare`` entry points are Python wrapper scripts,
        and both Linux and macOS ignore the setuid bit on interpreted scripts for
        security reasons. To make the commands run as root regardless of the
        invoking user, we compile a tiny C launcher per command that drops to a
        full root uid/gid and then execs the real venv script. The compiled
        launcher is installed root-owned with mode 4755 (setuid root).
        """
        commands = ("exercism", "salvare")
        # Use sys.executable directly, NOT its realpath: in a venv, bin/python is
        # a symlink to the system interpreter (e.g. /usr/bin/python3.14), so
        # realpath would resolve away from the venv's bin/ — where the console
        # scripts actually live — and into the system bin/ where they don't.
        bin_dir = os.path.dirname(sys.executable)

        compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if compiler is None:
            print("No C compiler (cc/gcc/clang) found; skipping setuid launcher install.")
            return

        os.makedirs(dest_dir, exist_ok=True)

        for name in commands:
            target = os.path.join(bin_dir, name)
            if not os.path.exists(target):
                print(f"Console script not found, skipping: {target}")
                continue

            # The launcher's only job: become root, then exec the real script.
            # The target path is baked in as a C string literal.
            c_source = (
                "#include <unistd.h>\n"
                "#include <stdio.h>\n"
                "int main(int argc, char **argv) {\n"
                "    if (setgid(0) != 0 || setuid(0) != 0) {\n"
                '        perror("failed to elevate to root");\n'
                "        return 1;\n"
                "    }\n"
                f'    argv[0] = "{target}";\n'
                f'    execv("{target}", argv);\n'
                '    perror("exec failed");\n'
                "    return 1;\n"
                "}\n"
            )

            dest = os.path.join(dest_dir, name)
            with tempfile.TemporaryDirectory() as tmp:
                src_path = os.path.join(tmp, f"{name}.c")
                with open(src_path, "w", encoding="utf-8") as _f:
                    _f.write(c_source)
                print(f"Compiling setuid launcher for {name} -> {dest}")
                result = subprocess.run(
                    [compiler, "-O2", "-o", dest, src_path], check=False)
                if result.returncode != 0:
                    raise RuntimeError(
                        f"Failed to compile setuid launcher for {name} "
                        f"(exit code {result.returncode})")

            os.chown(dest, 0, 0)
            os.chmod(dest, 0o4755)
            print(f"Installed setuid-root launcher: {dest}")

    @staticmethod
    def uninstall_system_deps():
        """Remove the setuid-root launchers. On Linux, elevates via sudo if not root."""
        is_macos = sys.platform == "darwin"

        if not is_macos and os.geteuid() != 0:
            print("Root required — re-running with sudo...")
            result = subprocess.run(["sudo"] + sys.argv, check=False)
            sys.exit(result.returncode)

        PinCushionScan._remove_setuid_launchers()
        print("Done.")

    @staticmethod
    def _remove_setuid_launchers(dest_dir="/usr/local/bin"):
        """Remove the setuid-root launchers installed into a system path."""
        commands = ("exercism", "salvare")
        for name in commands:
            dest = os.path.join(dest_dir, name)
            try:
                os.remove(dest)
                print(f"Removed setuid-root launcher: {dest}")
            except FileNotFoundError:
                print(f"Launcher not present, skipping: {dest}")
            except OSError as exc:
                print(f"Failed to remove {dest}: {exc}")

    def top_100_tcp_massscan(self, ip_list_filename):
        """masscan of the top 100 TCP ports"""
        output_filename = os.path.join(
            self.base_dir, f"masscan_top100tcp_{datetime.datetime.now().isoformat()}.json")
        top_100_tcp_ports = (
            "7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,"
            "139,143,144,179,199,389,427,443,444,445,465,513,514,515,543,544,"
            "548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1030,"
            "1110,1433,1720,1723,1755,1900,2000,2001,2049,2121,2717,3000,3128,"
            "3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,"
            "5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,"
            "8888,9100,9999,10000,32768,49152,49153,49154,49155,49156")
        cmd_list = [
            self.masscan_bin,
            "--max-rate", "10000000",
            "--open",
            "--banners",
            "--ports", top_100_tcp_ports,
            "--source-port", "61000",
            "-e", self.interface_name,
            "-Pn",
            "--wait", "60",
            "-oJ", output_filename,
            "-iL", ip_list_filename,
            "--rate", "100000",
        ]
        completed_process_obj = subprocess.run(cmd_list, check=False)
        if completed_process_obj.returncode == 0:
            return output_filename
        return ''

    def initial_massscan(self, ip_list_filename):
        """masscan of stuff"""
        output_filename = os.path.join(
            self.base_dir, f"masscan_{datetime.datetime.now().isoformat()}.json")
        output_pcap_filename = os.path.join(
            self.base_dir, f"masscan_{datetime.datetime.now().isoformat()}.pcap")
        cmd_list = [
            self.masscan_bin,
            "--max-rate",
            "10000000",
            "--open",
            "--banners",
            "--ports",
            "0-65535",
            "--source-port",
            "61000",
            "-e",
            self.interface_name,
            "-Pn",
            "--wait",
            "60",
            "-oJ",
            output_filename,
            "-iL",
            ip_list_filename,
            "--rate",
            "100000",
            "--pcap",
            output_pcap_filename,
            "--tcp-mss",
        ]
        completed_process_obj = subprocess.run(cmd_list, check=False)
        if completed_process_obj.returncode == 0:
            return output_filename
        return ''

    def consolidate_port_range(self, port_list):
        """Consolidate a list of port numbers into a compact range string."""
        def as_range(iterable):
            """Format a consecutive integer iterable as a range string."""
            l = list(iterable)
            if len(l) > 1:
                return '{0}-{1}'.format(l[0], l[-1])
            else:
                return '{0}'.format(l[0])

        unique_port_list = list(set(port_list))
        return ','.join(
            as_range(g) for _,
            g in groupby(
                unique_port_list,
                key=lambda n,
                c=count(): int(n) -
                next(c)))

    @staticmethod
    def load_masscan_json(filename):
        """Load a masscan JSON output file; return an ip -> ports list mapping."""
        with open(filename, "r", encoding="utf-8") as f:
            data = json.load(f)
        combined = defaultdict(list)
        for entry in data:
            combined[entry.get("ip")].extend(entry.get("ports", []))
        return combined

    def nmap_banner_cmd_from_masscan(self, masscan_json_filename):
        """
        Builds per-port nmap commands for TCP ports masscan did not fingerprint.
        Groups IPs by port so each nmap invocation targets only the IPs that
        need that specific port probed. Returns a list of (cmd_str, output_filename).
        """
        if os.path.getsize(masscan_json_filename) == 0:
            return []
        combined_dict = self.load_masscan_json(masscan_json_filename)
        has_banner = {
            (ip, port.get("port"))
            for ip, ports in combined_dict.items()
            for port in ports
            if (port.get("service") or {}).get("banner", "").strip()
        }
        port_to_ips = {}
        for ip_addr, ports in combined_dict.items():
            for port in ports:
                port_num = port.get('port')
                if (ip_addr, port_num) not in has_banner:
                    port_to_ips.setdefault(port_num, set()).add(ip_addr)
        if not port_to_ips:
            return []
        cmd_list = []
        for port_num, ip_set in port_to_ips.items():
            ts = datetime.datetime.now().isoformat()
            ip_filename = os.path.join(self.base_dir, f"nmap_iplist_{port_num}_{ts}.txt")
            nmap_output_filename = os.path.join(self.base_dir, f"nmap_{port_num}_{ts}.xml")
            with open(ip_filename, "w", encoding="utf-8") as f:
                for ip_str in sorted(ip_set):
                    f.write(f"{ip_str}\n")
            ssh_script = " --script=ssh-auth-methods" if port_num == 22 else ""
            cmd_list.append((
                f"{self.nmap_bin} -e {self.interface_name} -n --version-intensity 3 "
                f"--host-timeout 30s --max-retries 1 --min-hostgroup 64 --min-parallelism 64 "
                f"--max-parallelism 256 --min-rate 300 -Pn -T{self.nmap_timing_num} "
                f"--dns-servers {self.dns_server}{ssh_script} -p{port_num} "
                f"-oX {nmap_output_filename} -iL {ip_filename}",
                nmap_output_filename
            ))
        return cmd_list

    def nmap_ssh_auth_followup_cmd(self, masscan_json_filename):
        """
        Builds an nmap ssh-auth-methods command for port-22 IPs whose masscan banner
        contains 'openssh'. These IPs are skipped by nmap_banner_cmd_from_masscan because
        masscan already captured a banner, but we still want ssh-auth-methods script output.
        Returns a list of (cmd_str, output_filename), empty if no qualifying IPs found.
        """
        if os.path.getsize(masscan_json_filename) == 0:
            return []
        combined_dict = self.load_masscan_json(masscan_json_filename)
        ip_set = {
            ip_addr
            for ip_addr, ports in combined_dict.items()
            for port in ports
            if port.get('port') == 22
            and 'openssh' in (port.get('service') or {}).get('banner', '').lower()
        }
        if not ip_set:
            return []
        ts = datetime.datetime.now().isoformat()
        ip_filename = os.path.join(self.base_dir, f"nmap_ssh_followup_iplist_{ts}.txt")
        nmap_output_filename = os.path.join(self.base_dir, f"nmap_ssh_followup_{ts}.xml")
        with open(ip_filename, "w", encoding="utf-8") as f:
            for ip_str in sorted(ip_set):
                f.write(f"{ip_str}\n")
        return [(
            f"{self.nmap_bin} -e {self.interface_name} -n --version-intensity 3 "
            f"--host-timeout 30s --max-retries 1 --min-hostgroup 64 --min-parallelism 64 "
            f"--max-parallelism 256 --min-rate 300 -Pn -T{self.nmap_timing_num} "
            f"--dns-servers {self.dns_server} --script=ssh-auth-methods -p22 "
            f"-oX {nmap_output_filename} -iL {ip_filename}",
            nmap_output_filename
        )]

    def parse_masscan_tcp_json(self, masscan_json_filename, pdns_lookup=False):
        """Returns (port_data_list, http_port_list) for TCP ports masscan fingerprinted."""
        port_data_list, http_port_list = [], []
        if not masscan_json_filename or not os.path.isfile(masscan_json_filename):
            return port_data_list, http_port_list
        if os.path.getsize(masscan_json_filename) == 0:
            return port_data_list, http_port_list
        combined_dict = self.load_masscan_json(masscan_json_filename)
        tls_names = {'https', 'ssl', 'tls', 'TLS', 'X509', 'x509'}
        web_names = tls_names | {'http', 'blackice-icecap'}
        for ip_addr, ports in combined_dict.items():
            for port in ports:
                service = port.get('service') or {}
                banner = service.get('banner', '').strip()
                if not banner:
                    continue
                port_number = port.get('port')
                proto = port.get('proto', 'tcp')
                status = port.get('status', 'open')
                service_name = service.get('name', '')
                banner_clean = banner.replace('\n', ' ').strip()
                if not port_number:
                    continue
                port_data_list.append(f"{ip_addr}:{status}:{proto}:{port_number}:{banner_clean}")
                is_tls = (
                    service_name in tls_names
                    or 'tls/' in banner.lower()
                    or banner[:3] == 'MII'
                )
                if service_name in web_names or banner.startswith('HTTP/') or is_tls:
                    scheme = 'https' if is_tls else 'http'
                    http_port_list.append(f"{scheme}://{ip_addr}:{port_number}/")
                    if pdns_lookup:
                        http_port_list.extend(self.expand_pdns_urls(ip_addr, scheme, port_number))
        return port_data_list, http_port_list

    def run_nmap_command(self, cmd_str, output_filename):
        """run name command"""
        cmd_list = cmd_str.split()
        completed_process_obj = subprocess.run(cmd_list, check=False)
        if completed_process_obj.returncode == 0:
            return output_filename
        return ''

    def scan_top_100_udp_ports(self, ip_list_filename):
        """UDP scan of the top 100 UDP ports using masscan"""
        output_filename = os.path.join(
            self.base_dir, f"masscan_udp_{datetime.datetime.now().isoformat()}.json")
        top_100_udp_ports = [
            "7", "9", "17", "19", "49", "53", "67", "68", "69", "80", "88", "111", "120", "123",
            "135", "136", "137", "138", "139", "158", "161", "162", "177", "427", "443", "445",
            "497", "500", "514", "515", "518", "520", "593", "623", "626", "631", "996", "997",
            "998", "999", "1022", "1023", "1025", "1026", "1027", "1028", "1029", "1030",
            "1433", "1434", "1645", "1646", "1701", "1718", "1719", "1812", "1813", "1900",
            "2000", "2048", "2049", "2222", "2223", "3283", "3456", "3703", "4444", "4500",
            "5000", "5060", "5353", "5632", "6329", "7938", "9200", "10000", "17185", "20031",
            "23945", "26000", "27015", "32768", "32769", "32815", "33281", "33354", "34555",
            "35500", "37444", "39213", "41524", "49193", "49194", "49200", "50040", "50300",
            "52736", "54281", "65024",
        ]
        udp_port_str = ",".join(f"U:{p}" for p in top_100_udp_ports)
        cmd_list = [
            self.masscan_bin,
            "--max-rate", "10000",
            "--open",
            "--banners",
            "--ports", udp_port_str,
            "-e", self.interface_name,
            "--wait", "10",
            "-oJ", output_filename,
            "-iL", ip_list_filename,
        ]
        completed_process_obj = subprocess.run(cmd_list, check=False)
        if completed_process_obj.returncode == 0:
            return output_filename
        return ''

    def parse_masscan_udp_json(self, masscan_json_filename):
        """Returns port_data_list for UDP ports masscan successfully fingerprinted (has banner)."""
        port_data_list = []
        if not masscan_json_filename or not os.path.isfile(masscan_json_filename):
            return port_data_list
        if os.path.getsize(masscan_json_filename) == 0:
            return port_data_list
        combined_dict = self.load_masscan_json(masscan_json_filename)
        for ip_addr, ports in combined_dict.items():
            for port in ports:
                service = port.get('service') or {}
                banner = service.get('banner', '').strip()
                if not banner:
                    continue
                port_number = port.get('port')
                proto = port.get('proto', 'udp')
                status = port.get('status', 'open')
                banner_clean = banner.replace('\n', ' ').strip()
                if ip_addr and port_number:
                    port_data_list.append(
                        f"{ip_addr}:{status}:{proto}:{port_number}:{banner_clean}")
        return port_data_list

    def nmap_udp_banner_cmd_from_masscan(self, masscan_udp_json_filename):
        """
        Builds per-port nmap UDP commands for ports masscan did not fingerprint.
        Groups IPs by port so each nmap invocation targets only the IPs that
        need that specific port probed. Returns a list of (cmd_str, output_filename).
        """
        if not masscan_udp_json_filename or not os.path.isfile(masscan_udp_json_filename):
            return []
        if os.path.getsize(masscan_udp_json_filename) == 0:
            return []
        combined_dict = self.load_masscan_json(masscan_udp_json_filename)
        has_banner = {
            (ip, port.get("port"))
            for ip, ports in combined_dict.items()
            for port in ports
            if (port.get("service") or {}).get("banner", "").strip()
        }
        port_to_ips = {}
        for ip_addr, ports in combined_dict.items():
            for port in ports:
                port_num = port.get('port')
                if (ip_addr, port_num) not in has_banner:
                    port_to_ips.setdefault(port_num, set()).add(ip_addr)
        if not port_to_ips:
            return []
        cmd_list = []
        for port_num, ip_set in port_to_ips.items():
            ts = datetime.datetime.now().isoformat()
            ip_filename = os.path.join(self.base_dir, f"nmap_udp_iplist_{port_num}_{ts}.txt")
            nmap_output_filename = os.path.join(self.base_dir, f"nmap_udp_{port_num}_{ts}.xml")
            with open(ip_filename, "w", encoding="utf-8") as f:
                for ip_str in sorted(ip_set):
                    f.write(f"{ip_str}\n")
            cmd_list.append((
                f"{self.nmap_bin} -e {self.interface_name} -n -sU --version-intensity 3 "
                f"--host-timeout 30s --max-retries 1 --min-hostgroup 64 --min-parallelism 64 "
                f"--max-parallelism 256 --min-rate 300 -Pn "
                f"-T{self.nmap_timing_num} --dns-servers {self.dns_server} --script=banner "
                f"-p{port_num} -oX {nmap_output_filename} -iL {ip_filename}",
                nmap_output_filename
            ))
        return cmd_list

    def get_flagged_patterns(self, banner):
        """Return list of all patterns that match banner."""
        if not banner:
            return []
        banner_lower = banner.lower().replace("http/1.1", "")
        matched = [sub for sub in self.substrings if sub in banner_lower]
        try:
            if (re.search(self.regex_pattern, banner_lower)
                    and ("dns" in banner_lower or "bind" in banner_lower)
                    and not any(sub in banner_lower for sub in self.exclude_substrings)):
                matched.append('dns-version')
        except re.error:
            pass
        return matched

    @staticmethod
    def get_banner_from_scripts(script):
        """Extract the banner text from an nmap script element (dict or list)."""
        if isinstance(script, dict):
            return script.get('@output', '') if script.get('@id') == 'banner' else ''
        if isinstance(script, list):
            return next((s.get('@output', '') for s in script if s.get('@id') == 'banner'), '')
        return ''

    @staticmethod
    def get_ssh_auth_output(script):
        """Extract ssh-auth-methods script output from an nmap script element (dict or list)."""
        if isinstance(script, dict):
            return script.get('@output', '') if script.get('@id') == 'ssh-auth-methods' else ''
        if isinstance(script, list):
            return next(
                (s.get('@output', '') for s in script if s.get('@id') == 'ssh-auth-methods'), ''
            )
        return ''

    def expand_pdns_urls(self, ip_addr, scheme, port_number):
        """Return additional scheme://name:port/ URLs from passive DNS for ip_addr, capped at 30."""
        records = self.voodoo_obj.get_pdns_list(ip_addr)
        if not records:
            return []
        return [f"{scheme}://{name}:{port_number}/" for name in records[:30]]

    def parse_nmap_port_entry(self, port, ip_addr, pdns_lookup):
        """Parse one nmap port dict; return (status_str_or_None, http_urls)."""
        state = port.get('state') or {}
        status = state.get('@state') if isinstance(state, dict) else None
        port_number = port.get('@portid') if status in ('open', 'closed') else None
        port_protocol = port.get('@protocol') if status in ('open', 'closed') else None

        script_elem = port.get('script')
        banner = self.get_banner_from_scripts(script_elem)
        ssh_auth = self.get_ssh_auth_output(script_elem)
        combined_banner = ' | '.join(filter(None, [banner, ssh_auth]))
        service = port.get('service') or {}
        name = service.get('@name', '')
        product = service.get('@product', '')
        extra_info = service.get('@extrainfo', '')
        service_name = f"{name} {product} {extra_info}".replace(":", " ")

        http_urls = []
        if name in ('http', 'https', 'blackice-icecap') and port_number and port_protocol:
            is_tls = name == 'https' or service.get('@tunnel') == 'ssl'
            scheme = 'https' if is_tls else 'http'
            http_urls.append(f"{scheme}://{ip_addr}:{port_number}/")
            if pdns_lookup:
                http_urls.extend(self.expand_pdns_urls(ip_addr, scheme, port_number))

        if combined_banner and port_number:
            clean_banner = combined_banner.replace(chr(10), ' ').strip()
            status_str = f"{status}:{port_protocol}:{port_number}:{clean_banner}"
        elif port_number and service_name.strip():
            status_str = f"{status}:{port_protocol}:{port_number}:{service_name}"
        elif port_number:
            status_str = f"{status}:{port_protocol}:{port_number}:"
        else:
            status_str = None
        return status_str, http_urls

    def parse_nmap_host(self, host, pdns_lookup):
        """Parse one nmap host element; return (port_data_list, http_port_list)."""
        if (host.get('status') or {}).get('@state') != 'up':
            return [], []
        ip_addrs = host.get('address', [])
        if isinstance(ip_addrs, dict):
            ip_addrs = [ip_addrs]
        port_data, http_urls = [], []
        for addr in ip_addrs:
            if addr.get('@addrtype') == 'mac':
                continue
            ip_addr = addr.get('@addr')
            ports = (host.get('ports') or {}).get('port')
            if not ports:
                continue
            if isinstance(ports, dict):
                ports = [ports]
            for port in ports:
                if not isinstance(port, dict):
                    continue
                status_str, urls = self.parse_nmap_port_entry(port, ip_addr, pdns_lookup)
                if status_str:
                    port_data.append(f"{ip_addr}:{status_str}")
                http_urls.extend(urls)
        return port_data, http_urls

    def parse_nmap_xml(self, nmap_results_xml_filename, pdns_lookup=False):
        """
        this parses nmap xml and gives a list
        of open ports with banners and a list of
        urls to screenshot that come back as HTTP/HTTPs
        """
        with open(nmap_results_xml_filename, 'r', encoding="utf-8") as f:
            json_data = xmltodict.parse(f.read().strip())
        host_list = json_data.get('nmaprun', {}).get('host')
        if not host_list:
            return [], []
        if isinstance(host_list, dict):
            host_list = [host_list]
        port_data_list, http_port_list = [], []
        for host in host_list:
            pd, hp = self.parse_nmap_host(host, pdns_lookup)
            port_data_list.extend(pd)
            http_port_list.extend(hp)
        return port_data_list, http_port_list

    def run_tcp_nmap_scans(self, masscan_file, pdns_lookup, skip_nmap):
        """Run nmap on TCP ports masscan did not fingerprint; return (port_list, http_list)."""
        port_list, http_list = [], []
        if skip_nmap:
            return port_list, http_list
        all_cmds = (
            self.nmap_banner_cmd_from_masscan(masscan_file)
            + self.nmap_ssh_auth_followup_cmd(masscan_file)
        )
        for nmap_cmd, nmap_output in all_cmds:
            xml_file = self.run_nmap_command(nmap_cmd, nmap_output)
            if xml_file:
                tcp_ports, tcp_http = self.parse_nmap_xml(xml_file, pdns_lookup)
                port_list.extend(tcp_ports)
                http_list.extend(tcp_http)
        return port_list, http_list

    def run_udp_scans(self, cidr_list, pdns_lookup, skip_nmap):
        """Run masscan + optional nmap UDP scans; return combined port data list."""
        masscan_udp_file = self.scan_top_100_udp_ports(cidr_list)
        if not masscan_udp_file:
            raise RuntimeError("masscan UDP scan failed.")
        port_list = self.parse_masscan_udp_json(masscan_udp_file)
        if skip_nmap:
            return port_list
        for nmap_cmd, nmap_output in self.nmap_udp_banner_cmd_from_masscan(masscan_udp_file):
            xml_file = self.run_nmap_command(nmap_cmd, nmap_output)
            if xml_file:
                udp_ports, _ = self.parse_nmap_xml(xml_file, pdns_lookup)
                port_list.extend(udp_ports)
        return port_list

    def seance(
            self,
            cidr_list,
            udp_scan=False,
            pdns_lookup=False,
            top_tcp=False,
            skip_nmap=False):
        """to do the full scan to find all open ports, we do this."""
        if not os.path.isfile(cidr_list):
            raise FileNotFoundError(f"{cidr_list} file doesn't exist.")
        if top_tcp:
            masscan_file = self.top_100_tcp_massscan(cidr_list)
        else:
            masscan_file = self.initial_massscan(cidr_list)
        if not masscan_file or not os.path.isfile(masscan_file):
            raise RuntimeError(f"{masscan_file} masscan output file doesn't exist.")
        return_port_list, return_http_list = self.parse_masscan_tcp_json(masscan_file, pdns_lookup)
        tcp_ports, tcp_http = self.run_tcp_nmap_scans(masscan_file, pdns_lookup, skip_nmap)
        return_port_list.extend(tcp_ports)
        return_http_list.extend(tcp_http)
        if udp_scan:
            return_port_list.extend(self.run_udp_scans(cidr_list, pdns_lookup, skip_nmap))
        return list(set(return_port_list)), list(set(return_http_list))

    def save_report(
            self,
            cidr_list,
            udp_scan=False,
            pdns_lookup=False,
            top_tcp=False,
            skip_nmap=False):
        """Run a full scan and save port and URL results to CSV files."""
        return_port_list, return_http_list = self.seance(
            cidr_list, udp_scan, pdns_lookup, top_tcp, skip_nmap)
        csv_columns = [
            "ip_addr",
            "status",
            "protocol",
            "port",
            "service-banner",
            "flagged",
            "flagged_patterns",
        ]
        attack_surface_output_ports_filename = os.path.join(
            self.base_dir,
            f"attack_surface_ports_{datetime.datetime.now().isoformat()}.csv")
        attack_surface_output_url_filename = os.path.join(
            self.base_dir,
            f"attack_surface_urls_{datetime.datetime.now().isoformat()}.csv")
        if return_port_list:
            with open(
                attack_surface_output_ports_filename, 'w', newline='\n', encoding="utf-8"
            ) as csvfile:
                csv_writer = csv.writer(csvfile)
                csv_writer.writerow(csv_columns)
                for port_row in return_port_list:
                    parts = port_row.split(":", 4)
                    banner = parts[4] if len(parts) > 4 else ""
                    patterns = self.get_flagged_patterns(banner)
                    csv_writer.writerow(parts + ['yes' if patterns else 'no', ';'.join(patterns)])
        if return_http_list:
            with open(
                attack_surface_output_url_filename, 'w', newline='\n', encoding="utf-8"
            ) as urlfile:
                for url in return_http_list:
                    urlfile.write(f"{url}\n")
        if return_port_list and return_http_list:
            return (
                attack_surface_output_ports_filename,
                attack_surface_output_url_filename,
                return_port_list,
                return_http_list
            )
        elif return_port_list:
            return (
                attack_surface_output_ports_filename,
                None,
                return_port_list,
                return_http_list
            )
        return (
            None,
            None,
            return_port_list,
            return_http_list
        )

    def run_rtsp_brute_force(self, ip_list):
        """Brute force RTSP URLs on port 554 for a list of IPs using nmap."""
        nmap_output_filename = os.path.join(
            self.base_dir, f"nmap_rtsp_{datetime.datetime.now().isoformat()}.xml")
        nmap_input_filename = os.path.join(
            self.base_dir, f"rtsp_nmap_ip_list_{datetime.datetime.now().isoformat()}.txt")
        with open(nmap_input_filename, 'w', encoding="utf-8") as f:
            f.write("\n".join(ip_list))
        nmap_cmd_str = (
            f"{self.nmap_bin} -e {self.interface_name} -p554 --script=rtsp-url-brute"
            f" -T5 -oX {nmap_output_filename} -iL {nmap_input_filename}"
        )
        nmap_rtsp_xml_file = self.run_nmap_command(
            nmap_cmd_str, nmap_output_filename)
        return nmap_rtsp_xml_file

    def parse_nmap_output_for_rtsp_urls(self, nmap_xml_output):
        """Parse nmap XML output and return a list of discovered RTSP URLs."""
        root = ET.parse(nmap_xml_output).getroot()
        output_list = []
        for table in root.findall(".//host/ports/port/script/table[@key='discovered']"):
            output_list.extend(elm.text for elm in table if elm.text)
        return output_list

    def get_screenshot(self, http_url):
        """Screenshot a single URL via EyeWitness; returns path to the PNG or None."""
        return self.run_screenshot_list([http_url]) or None

    def run_screenshot_list(self, url_list):
        """Screenshot a list of URLs via EyeWitness; returns list of PNG paths."""
        if not url_list:
            return []

        onion_urls = [u for u in url_list if ".onion" in u.lower()]
        clear_urls = [u for u in url_list if ".onion" not in u.lower()]

        if onion_urls:
            result = subprocess.run(
                ["systemctl", "is-active", "tor"], capture_output=True, text=True, check=False
            )
            if result.stdout.strip() != "active":
                raise RuntimeError(
                    "Tor service is not running. Start it with: systemctl start tor"
                )

        png_paths = []
        if clear_urls:
            png_paths.extend(self.run_eyewitness_batch(clear_urls, use_proxy=False))
        if onion_urls:
            png_paths.extend(self.run_eyewitness_batch(onion_urls, use_proxy=True))
        return png_paths

    def run_eyewitness_batch(self, urls, use_proxy=False):
        """Run EyeWitness on a batch of URLs, cluster results, and return PNG paths."""
        out_dir = os.path.join(
            self.base_dir,
            f"eyewitness_{datetime.datetime.now().strftime('%H%M%S%f')}"
        )
        url_file = out_dir + "_urls.txt"
        with open(url_file, "w", encoding="utf-8") as fh:
            fh.write("\n".join(urls) + "\n")
        cmd = [
            self.eyewitness_bin,
            "--web",
            "-f", url_file,
            "--no-prompt",
            "-d", out_dir,
            "--threads", "5",
            "--max-retries", "3",
            "--timeout", "10",
            "--delay", "10",
            "--results", "1000",
            "--user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/"
        ]
        if use_proxy:
            cmd += [
                "--proxy-ip", self.proxy_ip,
                "--proxy-port", self.proxy_port,
                "--proxy-type", "socks5",
            ]
        env = os.environ.copy()
        venv = env.pop("VIRTUAL_ENV", None)
        if venv:
            env["PATH"] = os.pathsep.join(
                p for p in env["PATH"].split(os.pathsep)
                if not p.startswith(venv)
            )
        subprocess.run(cmd, check=False, env=env)
        os.remove(url_file)
        screens_dir = os.path.join(out_dir, "screens")
        if not os.path.isdir(screens_dir):
            return []
        png_files = [
            os.path.join(screens_dir, f)
            for f in os.listdir(screens_dir)
            if f.lower().endswith(".png")
        ]
        self.cluster_screenshots(out_dir, screens_dir)
        return png_files

    @staticmethod
    def load_hashes(screens_dir: Path, hash_size: int = 16):
        """Load perceptual hashes for all images in screens_dir; return (names, vectors)."""
        exts = {".png", ".jpg", ".jpeg", ".webp"}
        files = sorted(f for f in screens_dir.iterdir() if f.suffix.lower() in exts)
        names, vectors = [], []
        for f in files:
            try:
                img = Image.open(f).convert("RGB")
                h = imagehash.phash(img, hash_size=hash_size)
                names.append(f.name)
                vectors.append(h.hash.flatten().astype(np.float32))
            except Exception as e:
                print(f"  skipping {f.name}: {e}", file=sys.stderr)
        return names, np.array(vectors)

    @staticmethod
    def hamming_distance_matrix(vectors: np.ndarray) -> np.ndarray:
        """Compute pairwise XOR-based Hamming distance matrix from hash vectors."""
        n = len(vectors)
        dist = np.zeros((n, n), dtype=np.float32)
        for i in range(n):
            dist[i] = (vectors[i] != vectors).sum(axis=1)
        return dist

    @staticmethod
    def load_requests_csv(csv_path: Path) -> dict:
        """Parse EyeWitness Requests.csv; return mapping of filename -> list of scanned URLs."""
        screenshot_to_domains = defaultdict(list)
        with csv_path.open(newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                screenshot = row.get("Screenshot Path", "").strip()
                domain = row.get("Domain", "").strip()
                protocol = row.get("Protocol", "").strip()
                port = row.get("Port", "").strip()
                if screenshot and domain:
                    url = f"{protocol}://{domain}:{port}/" if protocol and port else domain
                    screenshot_to_domains[Path(screenshot).name].append(url)
        return dict(screenshot_to_domains)

    @staticmethod
    def write_cluster_html_report(
        output_path: Path,
        screens_dir: Path,
        clusters: dict,
        eps: int,
        screenshot_to_domains: dict = None,
    ) -> None:
        """Render and write the DBSCAN cluster HTML report to output_path via Jinja2 template."""
        generated = datetime.datetime.now().strftime("%Y/%m/%d at %H:%M:%S")
        n_unique = sum(len(v) for v in clusters.values())
        total_hosts = (
            sum(
                len(screenshot_to_domains.get(name, [name]))
                for members in clusters.values()
                for name in members
            )
            if screenshot_to_domains else n_unique
        )
        sorted_labels = sorted(clusters, key=lambda lbl: -len(clusters[lbl]))
        report_dir = output_path.resolve().parent
        screens_abs = screens_dir.resolve()

        cluster_data = []
        for rank, label in enumerate(sorted_labels, 1):
            members = clusters[label]
            all_hosts = []
            for name in members:
                if screenshot_to_domains:
                    all_hosts.extend(screenshot_to_domains.get(name, [name]))
                else:
                    all_hosts.append(name)
            thumbs = [
                {
                    "img_path": str(Path(os.path.relpath(screens_abs / name, report_dir))),
                    "name": name,
                    "hosts": screenshot_to_domains.get(name, []) if screenshot_to_domains else [],
                }
                for name in members
            ]
            cluster_data.append({
                "rank": rank,
                "label": label,
                "host_count": len(all_hosts),
                "thumbs": thumbs,
            })

        template_src = (
            importlib.resources.files("needlecraft.templates")
            .joinpath("cluster_report.html")
            .read_text(encoding="utf-8")
        )
        html = jinja2.Template(template_src).render(
            generated=generated,
            total_hosts=total_hosts,
            n_unique=n_unique,
            n_clusters=len(clusters),
            eps=eps,
            clusters=cluster_data,
        )
        output_path.write_text(html, encoding="utf-8")

    def cluster_screenshots(self, out_dir, screens_dir, eps=15, hash_size=16):
        """Run perceptual-hash DBSCAN clustering on a screens/ dir and write cluster_report.html."""
        screens_path = Path(screens_dir)
        requests_csv = Path(out_dir) / "Requests.csv"

        try:
            screenshot_to_domains = None
            if requests_csv.is_file():
                screenshot_to_domains = self.load_requests_csv(requests_csv)

            names, vectors = self.load_hashes(screens_path, hash_size=hash_size)
            if not names:
                return

            if len(names) > 1:
                dist_matrix = self.hamming_distance_matrix(vectors)
                labels = DBSCAN(
                    eps=eps, min_samples=1, metric="precomputed"
                ).fit_predict(dist_matrix)
            else:
                labels = [0]

            clusters = defaultdict(list)
            for name, label in zip(names, labels):
                clusters[label].append(name)

            report_path = Path(out_dir) / "cluster_report.html"
            self.write_cluster_html_report(
                report_path, screens_path, clusters, eps, screenshot_to_domains
            )
            print(f"[cluster] Report written to {report_path}")
        except Exception as e:
            print(f"[cluster] Skipped: {e}", file=sys.stderr)

    def get_rtsp_tcp_screenshot(self, rtsp_url):
        """Capture a frame from an RTSP stream over TCP using ffmpeg; returns output file path."""
        output_filepath = os.path.join(self.base_dir, f"{rtsp_url.replace('/', '_')}.jpg")
        cmd_list = (
            f"{self.ffmpeg_bin} -y -i {rtsp_url} -f mpegts -frames:v 2 {output_filepath}"
        ).split()
        completed_process_obj = subprocess.run(cmd_list, check=False)
        if completed_process_obj.returncode == 0:
            return output_filepath
        return ''

    def get_rtsp_udp_screenshot(self, rtsp_url):
        """Capture a frame from an RTSP stream over UDP using ffmpeg; returns output file path."""
        output_filepath = os.path.join(self.base_dir, f"{rtsp_url.replace('/', '_')}.jpg")
        cmd_list = (
            f"{self.ffmpeg_bin} -y -i {rtsp_url} -frames:v 2 {output_filepath}"
        ).split()
        completed_process_obj = subprocess.run(cmd_list, check=False)
        if completed_process_obj.returncode == 0:
            return output_filepath
        return ''

    def run_sslscan(self, domain):
        """Run sslscan against a domain and save results to an XML file; returns the file path."""
        filename = re.sub('[^A-Za-z0-9]+', '_', domain)
        random_filename = os.path.join(self.base_dir, f"{filename}.xml")
        cmd_list = f"{self.sslscan_bin} --xml={random_filename} {domain}".split()
        completed_process_obj = subprocess.run(cmd_list, check=False)
        if completed_process_obj.returncode == 0:
            return random_filename
        return ''

    def convert_xml_to_json(self, input_file):
        """Parse an XML file and return its content as a dictionary."""
        try:
            with open(input_file, 'r', encoding="utf-8") as f:
                xml_data = f.read().strip()
                return xmltodict.parse(xml_data)
        except Exception as e:
            print(e)
            return {}

    def get_sslscan_results(self, domain):
        """Run sslscan on a domain and return parsed results as a dictionary."""
        return_filename = self.run_sslscan(domain)
        if return_filename:
            return self.convert_xml_to_json(return_filename)
        return {}

    def audit_scan_results(self, domain):
        """Retrieve and parse sslscan results for a domain; returns (bad_ciphers, cert_problems)."""
        results = self.get_sslscan_results(domain)
        if results:
            return self.parse_sslscan_xml(domain, results)
        return [], []

    def parse_sslscan_xml(self, domain, results):
        """Extract weak ciphers and certificate issues from sslscan XML results."""
        cert_problems_list = []
        cert_problems_dict = {}
        bad_ciphers_list = []
        if results:
            ssl_test_results = results.get('document', {}).get('ssltest', {})
            if ssl_test_results:
                cipher_list = ssl_test_results.get('cipher')
                if cipher_list:
                    bad_ciphers_list = [
                        d for d in cipher_list
                        if (isinstance(d, dict) and
                            d.get('@strength') not in ("strong", "acceptable"))
                        or d.get("@sslversion") not in ("TLSv1.2", "TLSv1.3")
                    ]
                    if bad_ciphers_list:
                        bad_ciphers_list = [
                            f"{domain}:{d.get('@sslversion')}:{d.get('@cipher')}"
                            for d in bad_ciphers_list
                        ]
                cert_dict = ssl_test_results.get('certificates')
                if cert_dict:
                    cert_dict = cert_dict.get('certificate')
                    algo = cert_dict.get('signature-algorithm')
                    if algo != "sha256WithRSAEncryption" and algo != "ecdsa-with-SHA384":
                        cert_problems_dict.update({'signature-algorithm': algo})
                    self_signed = cert_dict.get('self-signed')
                    if self_signed == 'true':
                        cert_problems_dict.update({'self-signed': self_signed})
                    expired = cert_dict.get('expired')
                    if expired == 'true':
                        cert_problems_dict.update({'expired': expired})
                    # TODO: later tackle the issue with CA issues not being trusted
        if cert_problems_dict:
            for k, v in cert_problems_dict.items():
                cert_problems_list.append(f"{domain}:{k}:{v}")
        return bad_ciphers_list, cert_problems_list

    def run_sslscan_list(self, domain_list):
        """Run sslscan audit on a list of domains and save cipher/cert findings to CSV files."""
        cert_problems_list = []
        bad_ciphers_list = []
        for domain in domain_list:
            cipher_list, cert_list = self.audit_scan_results(domain)
            if cipher_list:
                bad_ciphers_list.extend(cipher_list)
            if cert_list:
                cert_problems_list.extend(cert_list)
        attack_surface_output_certs_filename = os.path.join(
            self.base_dir,
            f"attack_surface_certs_{datetime.datetime.now().isoformat()}.csv")
        attack_surface_output_ciphers_filename = os.path.join(
            self.base_dir,
            f"attack_surface_ciphers_{datetime.datetime.now().isoformat()}.csv")
        if cert_problems_list:
            with open(
                attack_surface_output_certs_filename, 'w', newline='\n', encoding="utf-8"
            ) as csvfile:
                csv_writer = csv.writer(csvfile)
                csv_writer.writerow(["domain", "cert_property", "value"])
                for cert_row in cert_problems_list:
                    csv_writer.writerow(cert_row.split(":"))
        if bad_ciphers_list:
            with open(
                attack_surface_output_ciphers_filename, 'w', newline='\n', encoding="utf-8"
            ) as urlfile:
                csv_writer = csv.writer(urlfile)
                csv_writer.writerow(["domain", "protocol", "cipher"])
                for cipher_row in bad_ciphers_list:
                    csv_writer.writerow(cipher_row.split(":"))
        return (
            bad_ciphers_list,
            cert_problems_list,
            attack_surface_output_ciphers_filename,
            attack_surface_output_certs_filename,
        )

    def internetdb_report_table(self, output):
        """Format InternetDB lookup results as an ASCII table string."""
        table_data = ""
        if output:
            for idb_dict in output:
                for k, v in idb_dict.items():
                    if isinstance(v, list):
                        tmp_values_list = list(map(str, v))
                        table_data += "{}: {}\n".format(k, "\n       ".join(tmp_values_list))
                    else:
                        table_data += "{}: {}\n".format(k, v)
                    if k == "vulns":
                        table_data += "\n"
        return self.voodoo_obj.generate_ascii_table("InternetDB", table_data)

    def mass_internetdb_lookup(self, ip_list):
        """Query InternetDB for each IP in the list and save results to JSON; returns results."""
        return_list = []
        internetdb_filename = None
        internetdb_table = ""
        ip_list = self.voodoo_obj.expand_cidr_list(ip_list)
        for ip_addr in ip_list:
            results_dict = self.voodoo_obj.get_internetdb_result(ip_addr)
            if results_dict:
                return_list.append(results_dict)
            sleep(1)
        if return_list:
            internetdb_filename = os.path.join(
                self.base_dir, f"internetdb_{datetime.datetime.now().isoformat()}.json")
            with open(internetdb_filename, "w", encoding="utf-8") as f:
                f.write(json.dumps(return_list))
            internetdb_table = self.internetdb_report_table(return_list)
        return return_list, internetdb_filename, internetdb_table

    def run_recon(self, domain):
        """Run recon-ng WHOIS PoC module for a domain and save output to JSON; returns file path."""
        output_recon_json_filename = os.path.join(self.base_dir, f"{domain}.json")
        recon_resource_filename = os.path.join(self.base_dir, f"{domain}.rc")
        with open(recon_resource_filename, "w", encoding="utf-8") as f:
            f.write(f"""workspaces remove {domain}
workspaces create {domain}
workspaces load {domain}
marketplace install reporting/json
marketplace install recon/domains-contacts/whois_pocs
modules load recon/domains-contacts/whois_pocs
options set SOURCE {domain}
run
modules load reporting/json
options set FILENAME {output_recon_json_filename}
run
exit
            """)
        exit_code = subprocess.check_call(
            f"{self.recon_bin} -r {recon_resource_filename}",
            shell=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT
        )
        if exit_code == 0:
            return output_recon_json_filename
        return

    def whois_poc_report_table(self, output):
        """Format recon-ng WHOIS PoC contacts into a plain-text table string."""
        table_data = ""
        if output:
            contacts = output.get("contacts")
            if contacts:
                for recon_dict in contacts:
                    for k, v in recon_dict.items():
                        if k == "module":
                            table_data += "\n"
                            continue
                        if v:
                            table_data += "{}: {}\n".format(k, v)
        return table_data

    def whois_poc_lookup(self, domain_name):
        """Run recon-ng WHOIS PoC lookup for a domain and return results, file path, and table."""
        return_list = []
        whois_poc_filename = None
        whois_poc_table = ""
        recon_filename = self.run_recon(domain_name)
        if recon_filename:
            with open(recon_filename, "r", encoding="utf-8") as f:
                return_list = json.load(f)
            whois_poc_table = self.whois_poc_report_table(return_list)
            whois_poc_filename = recon_filename
        return return_list, whois_poc_filename, whois_poc_table

    def zip_folder(self, input_folder_path):
        """Compress a folder into a zip archive and return the archive path."""
        output_filename = input_folder_path.rstrip('/')
        return self.voodoo_obj.zip_dir(input_folder_path, output_filename)

    def print_search_report(self, search_term, short):
        """Generate and return an ASCII results table for a search term."""
        return self.voodoo_obj.ascii_results_table(search_term, short)

    def build_json_report(self, *, open_ports_list, http_url_list, tls_ciphers,
                          cert_issues, screenshot_files, internetdb_results):
        """Build a JSON scan report, write it to disk, and return the filename."""
        report = {}
        if open_ports_list:
            ports_dict = {}
            for row in open_ports_list:
                parts = row.split(":", 4)
                if len(parts) < 4:
                    continue
                ip, proto, port = parts[0], parts[2], parts[3]
                banner = parts[4].strip() if len(parts) > 4 else ""
                port_key = f"{proto}/{port}"
                ports_dict.setdefault(ip, {}).setdefault(port_key, [])
                if banner:
                    ports_dict[ip][port_key].append(banner)
            report["Ports Found"] = ports_dict
        if http_url_list:
            report["URLs Found"] = http_url_list
        if tls_ciphers:
            report["SSL/TLS/Cipher Issues"] = tls_ciphers
        if cert_issues:
            report["Certificate Issues"] = cert_issues
        if screenshot_files:
            screenshots = []
            for path in screenshot_files:
                with open(path, "rb") as fh:
                    enc = base64.b64encode(fh.read()).decode()
                screenshots.append({os.path.basename(path): f"data:image/png;base64, {enc}"})
            report["Site Screenshots"] = screenshots
        if internetdb_results:
            report["InternetDB Results"] = internetdb_results
        if not report:
            return None
        filename = os.path.join(
            self.base_dir, f"json_report_{datetime.datetime.now().isoformat()}.json"
        )
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=4, ensure_ascii=True)
        return filename

    def format_scan_tables(self, open_ports_list, http_url_list, tls_ciphers,
                           cert_issues, internetdb_table):
        """Build and return ASCII summary tables from scan results."""
        results = ""
        if open_ports_list:
            results += self.voodoo_obj.generate_ascii_table("Ports", "\n".join(open_ports_list))
        if http_url_list:
            results += self.voodoo_obj.generate_ascii_table("URLs", "\n".join(http_url_list))
        if tls_ciphers:
            results += self.voodoo_obj.generate_ascii_table(
                "SSL/TLS Cipher Issues", "\n".join(tls_ciphers))
        if cert_issues:
            results += self.voodoo_obj.generate_ascii_table(
                "Certificate Issues", "\n".join(cert_issues))
        if internetdb_table:
            results += self.voodoo_obj.generate_ascii_table("InternetDB", internetdb_table)
        return results

    def print_scan_report(
            self,
            cidr_list,
            udp,
            pdns,
            tls,
            json_output,
            urls,
            internetdb,
            top_tcp=False,
            skip_nmap=False):
        """Run a full scan, capture screenshots, audit TLS, and return formatted ASCII results."""
        filepath_list = []
        (
            attack_surface_ports_filename,
            attack_surface_url_filename,
            open_ports_list,
            http_url_list
        ) = self.save_report(cidr_list, udp, pdns, top_tcp, skip_nmap)
        screenshots_file_list, tls_cipher_results_list, certs_results_list = [], [], []
        if urls and http_url_list:
            screenshots_file_list = self.run_screenshot_list(http_url_list)
            if tls:
                tls_cipher_results_list, certs_results_list, _, _ = self.run_sslscan_list(
                    [u for u in http_url_list if u.startswith('https://')])
        internetdb_table = None
        internetdb_results = []
        if internetdb:
            with open(cidr_list, "r", encoding="utf-8") as f:
                ip_list = f.read().splitlines()
            internetdb_results, internetdb_filename, internetdb_table = self.mass_internetdb_lookup(
                ip_list)
            if internetdb_filename:
                filepath_list.append(internetdb_filename)
        if attack_surface_ports_filename:
            filepath_list.append(attack_surface_ports_filename)
        if attack_surface_url_filename:
            filepath_list.append(attack_surface_url_filename)
        filepath_list.extend(screenshots_file_list)
        results = self.voodoo_obj.generate_ascii_table("File Paths", "\n".join(filepath_list))
        results += self.format_scan_tables(
            open_ports_list, http_url_list, tls_cipher_results_list,
            certs_results_list, internetdb_table)
        zipped_results = self.zip_folder(self.base_dir)
        if json_output:
            self.build_json_report(
                open_ports_list=open_ports_list,
                http_url_list=http_url_list,
                tls_ciphers=tls_cipher_results_list,
                cert_issues=certs_results_list,
                screenshot_files=screenshots_file_list,
                internetdb_results=internetdb_results,
            )
        return results, zipped_results

    def screenshot_urls(self, urls_filename):
        """Read URLs from a file, prepend http/https schemes, and return screenshot PNG paths."""
        with open(urls_filename, "r", encoding="utf-8") as f:
            http_url_list = f.read().splitlines()
        urls_with_http = []
        for url in http_url_list:
            urls_with_http.append(f"http://{url}/")
            urls_with_http.append(f"https://{url}/")
        if not urls_with_http:
            return []
        return self.run_screenshot_list(urls_with_http)

    def print_sslscan_report(self, domains_filename):
        """Run sslscan on domains from a file; return an ASCII table of findings."""
        with open(domains_filename, "r", encoding="utf-8") as f:
            http_url_list = f.read().splitlines()
        tls_cipher_results_list, certs_results_list, _, _ = self.run_sslscan_list(http_url_list)
        results = self.voodoo_obj.generate_ascii_table(
            "Bad Ciphers", "\n".join(tls_cipher_results_list))
        results += self.voodoo_obj.generate_ascii_table(
            "Bad Certs", "\n".join(certs_results_list))
        return results

    def spongebob(self, text_here):
        """Return the input text converted to spongemock mixed-case style."""
        return self.voodoo_obj.spongemocktext(text_here)

    def screencap_onion_site(self, onion_url):
        """Screenshot a .onion site via Tor proxy; returns the PNG path or None."""
        return self.get_screenshot(onion_url)

    def generate_openssh_config(self, ansible_ini, openssh_config, inigroups):
        """Generate an OpenSSH config file from an Ansible inventory for the specified groups."""
        if not inigroups:
            inigroups = [
                "work",
                "cloudblade",
                "cloudlab",
                "homelab",
                "homelab_other",
                "homelab-ts",
            ]
        else:
            inigroups = [g.strip() for g in inigroups.split(",")]
        return self.voodoo_obj.default_openssh_config(ansible_ini, inigroups, openssh_config)

    def mass_dnslookup(self, dns_filename):
        """Perform bulk DNS and ASN lookups from a file of hostnames; returns results."""
        return self.voodoo_obj.get_dns_asn(dns_filename)

    def mass_internetdblookup(self, idb_filename):
        """Read CIDRs from a file and run InternetDB lookups."""
        with open(idb_filename, "r", encoding="utf-8") as f:
            cidr_list = f.read().splitlines()
        internetdb_results, internetdb_filename, internetdb_table = self.mass_internetdb_lookup(
            cidr_list)
        internetdb_table = self.voodoo_obj.generate_ascii_table("InternetDB", internetdb_table)
        internetdb_table += self.voodoo_obj.generate_ascii_table(
            "InternetDB File", f"\n{internetdb_filename}\n")
        return internetdb_results, internetdb_filename, internetdb_table

    def dehashed_lookup(self, query, size=100, page=1):
        """Query the Dehashed API for leaked credentials matching a query; returns results."""
        if not self.dehashed_email or not self.dehashed_api_key:
            raise ValueError("DEHASHED_EMAIL and DEHASHED_API_KEY must be set.")
        results_list = []
        dehashed_filename = None
        dehashed_table = ""
        current_page = page
        while True:
            try:
                response = requests.get(
                    "https://api.dehashed.com/search",
                    auth=(self.dehashed_email, self.dehashed_api_key),
                    headers={"Accept": "application/json"},
                    params={"query": query, "size": size, "page": current_page},
                    timeout=30
                )
                response.raise_for_status()
                data = response.json()
            except Exception as e:
                print(f"Dehashed API error (page {current_page}): {e}")
                break
            entries = data.get("entries") or []
            results_list.extend(entries)
            total = data.get("total", 0)
            if not entries or len(results_list) >= total:
                break
            current_page += 1
            sleep(1)
        if results_list:
            dehashed_filename = os.path.join(
                self.base_dir,
                f"dehashed_{datetime.datetime.now().isoformat()}.json"
            )
            with open(dehashed_filename, "w", encoding="utf-8") as f:
                json.dump(results_list, f, indent=4, ensure_ascii=True)
            table_data = ""
            display_fields = ["email", "username", "password", "hashed_password",
                               "name", "ip_address", "phone", "address", "database_name"]
            for entry in results_list:
                for field in display_fields:
                    value = entry.get(field, "")
                    if value:
                        table_data += f"{field}: {value}\n"
                table_data += "\n"
            dehashed_table = self.voodoo_obj.generate_ascii_table(
                f"Dehashed: {query}", table_data.strip()
            )
        return results_list, dehashed_filename, dehashed_table

    def recon_whois_domain(self, domain_name):
        """Run WHOIS PoC recon on a domain and return results, file path, and ASCII table."""
        whois_poc_results, whois_poc_filename, whois_poc_table = self.whois_poc_lookup(domain_name)
        whois_poc_table = self.voodoo_obj.generate_ascii_table(
            "Recon WHOIS PoC", f"\n{whois_poc_table}\n")
        whois_poc_table += self.voodoo_obj.generate_ascii_table(
            "Recon WHOIS PoC File", f"\n{whois_poc_filename}\n")
        return whois_poc_results, whois_poc_filename, whois_poc_table

    def email_results(self, email_to, email_body, email_attachments):
        """Send scan results via email using configured Gmail credentials."""
        MAIL_USERNAME = os.environ.get('GMAIL_EMAIL')
        MAIL_PASSWORD = os.environ.get('GMAIL_APP_PASSWORD')
        mail_obj = MailAPI(
            mail_username=MAIL_USERNAME,
            mail_password=MAIL_PASSWORD
        )
        return mail_obj.send_mail(
            f"Exercism Results: {datetime.datetime.now().isoformat()}",
            email_body.replace("\n", "<br>"),
            MAIL_USERNAME,
            email_to.split(","),
            [],
            [],
            attachments=[email_attachments]
        )

    def pull_maxmind_asns(self, filename=None, keywords_list=[], exclude_words_list=[]):
        """Download MaxMind ASN data and filter by keywords; returns file list and ASN list."""
        all_files, asns_list = self.voodoo_obj.run_maxmind_download(
            filename=filename,
            keywords_list=keywords_list,
            exclude_words_list=exclude_words_list
        )
        return all_files, asns_list

    def pdns_pull(self, ip_list_filename, save_filename=None):
        """Perform passive DNS lookups for IPs from a file and optionally save results."""
        with open(ip_list_filename, "r", encoding="utf-8") as f:
            ip_list = f.read().splitlines()
        record_list = self.voodoo_obj.mass_pdns_lookup(ip_list)
        if save_filename:
            _ = self.voodoo_obj.write_json_to_file(record_list, save_filename)
        return record_list, save_filename
