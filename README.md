# Needlecraft

## Installation

### 1. Clone the repository
```bash
git clone https://github.com/H4CK-7H3-P14N37/needlecraft.git
cd needlecraft
```

### 2. Install the Python package
```bash
pip install .
```

### 3. Install system dependencies
Installs apt packages, deploys `torrc`, and applies iptables rules. Requires root.
```bash
exercism install-deps
```

## Configuration

Set API keys and credentials. Written to `~/.config/exercism.json` and `/etc/environment`.
```bash
exercism config SHODANKEY=your_key HIBPKEY=your_key SECURITYTRAILSKEY=your_key
exercism config GOOGLEKEY=your_key GOOGLECX=your_cx
exercism config MAXMINDKEY=your_key
exercism config DEHASHED_EMAIL=you@example.com DEHASHED_API_KEY=your_key
exercism config GMAIL_EMAIL=you@example.com GMAIL_APP_PASSWORD=your_password
```

Show current config:
```bash
exercism config --show
```

See `env.example` for the full list of supported keys.

## Usage

### Port scan
```bash
exercism scan ips_list.txt
exercism scan ips_list.txt -u -l -p -t
exercism scan ips_list.txt -T          # top 100 TCP ports only
exercism scan ips_list.txt -N          # skip nmap, masscan results only
exercism scan ips_list.txt -e you@example.com  # email results when done
```

### Search (IP, domain, email, CVE)
```bash
exercism search 1.1.1.1
exercism search example.com
exercism search CVE-2024-1234
exercism search user@example.com
exercism search 1.1.1.1 -s   # short output
```

### SSL scan
```bash
exercism sslscan urls.txt
```

### Screenshots
```bash
exercism screenshot urls.txt
```

### Passive DNS
```bash
exercism pdns ips.txt
exercism pdns ips.txt -o output.txt
```

### InternetDB lookup
```bash
exercism internetdb ips.txt
```

### Dehashed credential search
```bash
exercism dehashed example.com
exercism dehashed user@example.com -s 500
```

### Recon (WHOIS / subdomain enumeration)
```bash
exercism recon example.com
```

### MaxMind ASN lookup
```bash
exercism maxmind -k "Company Name"
exercism maxmind -k "Company Name" -s output.json
```

### Mass DNS lookup
```bash
exercism dns domains.txt
```

### Tor site screenshot
```bash
exercism tor http://example.onion
```

### Ansible → OpenSSH config
```bash
exercism ansible inventory.ini ~/.ssh/config
exercism ansible inventory.ini ~/.ssh/config -g group1,group2
```

### Generate attack surface report
```bash
salvare genreport \
  reports/attack_surface_ports.csv \
  reports/attack_surface_ciphers.csv \
  reports/attack_surface_certs.csv \
  reports/screenshots/ \
  "Company Name" \
  scope.txt
```

## Development install

For making changes without reinstalling:
```bash
pip install -e .
```
