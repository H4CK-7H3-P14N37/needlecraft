#!/usr/bin/env python3
import argparse
from .api_classes.pincushion import PinCushionScan


def main():
    """Parse CLI arguments and dispatch to the appropriate NeedleCraft subcommand."""
    # top-level parser
    parser = argparse.ArgumentParser(prog='Needle Craft')
    subparsers = parser.add_subparsers(help='sub-command help')

    # search subcommands
    parser_search = subparsers.add_parser('search', help='search help')
    parser_search.add_argument(
        'search_term',
        help='input an IP, email address, or CVE to retrieve data on.',
    )
    parser_search.add_argument(
        '-s', '--short', action='store_true',
        help='short version of output for ASN, PDNS, InternetDB',
    )

    # scanning subcommands
    parser_scan = subparsers.add_parser('scan', help='scan help')
    parser_scan.add_argument('cidr_list', help='List of IP Addresses or CIDRs')
    parser_scan.add_argument('-u', '--udp', action='store_true', help='enable udp scanning')
    parser_scan.add_argument('-l', '--urls', action='store_true', help='screenshot urls')
    parser_scan.add_argument('-p', '--pdns', action='store_true', help='enable pdns lookup')
    parser_scan.add_argument('-t', '--tls', action='store_true', help='enable tls scanning')
    parser_scan.add_argument('-j', '--json', action='store_true', help='enable json output')
    parser_scan.add_argument(
        '-idb', '--internetdb', action='store_true', help='internetdb results output',
    )
    parser_scan.add_argument(
        '-T', '--top-tcp', action='store_true',
        help='scan only the top 100 TCP ports instead of all 65535',
    )
    parser_scan.add_argument(
        '-N', '--skip-nmap', action='store_true',
        help='skip nmap follow-up banner scans, use masscan results only',
    )
    parser_scan.add_argument('-e', '--email', required=False, help='email results output')

    # spongebob subcommands
    parser_meme = subparsers.add_parser('meme', help='meme help')
    parser_meme.add_argument('meme_text', help='meme text')

    # screencap tor site
    parser_screencap = subparsers.add_parser('tor', help='tor help')
    parser_screencap.add_argument('tor_url', help='tor url')

    # convert ansible ini to openssh config
    parser_ansible = subparsers.add_parser('ansible', help='ansible parser help')
    parser_ansible.add_argument('ansible_ini', help='ansible ini file')
    parser_ansible.add_argument('openssh_config', help='openssh config output file')
    parser_ansible.add_argument(
        '-g', '--groups', help="Groups separated by comma to generate", required=False,
    )

    # mass dns lookup
    parser_dnslookup = subparsers.add_parser('dns', help='dnslookup help')
    parser_dnslookup.add_argument('dns_file', help='dns file')

    # screenshot urls
    parser_screenshot = subparsers.add_parser('screenshot', help='screenshot help')
    parser_screenshot.add_argument('screenshot_urls', help='screenshot urls file')

    # sslscan
    parser_sslscan = subparsers.add_parser('sslscan', help='sslscan help')
    parser_sslscan.add_argument('sslscan_list', help='sslscan file')

    # internetdb
    parser_internetdb = subparsers.add_parser('internetdb', help='internetdb help')
    parser_internetdb.add_argument('internetdb_list', help='internetdb file')

    # recon
    parser_recon = subparsers.add_parser('recon', help='recon help')
    parser_recon.add_argument('recon_domain', help='recon domain')

    # maxmind
    parser_maxmind = subparsers.add_parser('maxmind', help='maxmind help')
    parser_maxmind.add_argument('-k', '--keywords', nargs='+', help='List of keywords')
    parser_maxmind.add_argument(
        '-e', '--exclude', nargs='+', type=int,
        help='List of words to exclude', required=False,
    )
    parser_maxmind.add_argument('-s', '--savefile', required=False, help='filename to save output')

    # passive dns
    parser_pdns = subparsers.add_parser('pdns', help='pdns help')
    parser_pdns.add_argument('pdns_list', help='IP/CIDRs to lookup file')
    parser_pdns.add_argument('-o', '--output', required=False, help='filename to save output')

    # dehashed
    parser_dehashed = subparsers.add_parser('dehashed', help='dehashed help')
    parser_dehashed.add_argument(
        'dehashed_query', help='search query (email, domain, username, IP, etc.)',
    )
    parser_dehashed.add_argument(
        '-s', '--size', type=int, default=100,
        help='results per page (default 100, max 10000)',
    )

    # install system dependencies
    parser_installdeps = subparsers.add_parser(
        'install-deps', help='install system dependencies via apt and configure tor',
    )
    parser_installdeps.set_defaults(_install_deps=True)

    # uninstall setuid-root launchers
    parser_uninstalldeps = subparsers.add_parser(
        'uninstall-deps', help='remove the setuid-root launchers from /usr/local/bin',
    )
    parser_uninstalldeps.set_defaults(_uninstall_deps=True)

    # configure API keys / credentials
    parser_config = subparsers.add_parser('config', help='set API keys and credentials')
    parser_config.add_argument(
        'assignments', nargs='*', metavar='KEY=VALUE',
        help=(
            'one or more KEY=VALUE pairs (GMAIL_APP_PASSWORD, GMAIL_EMAIL, HIBPKEY, SHODANKEY,'
            ' SECURITYTRAILSKEY, GOOGLECX, GOOGLEKEY, MAXMINDKEY, DEHASHED_EMAIL,'
            ' DEHASHED_API_KEY)'
        ),
    )
    parser_config.add_argument('-s', '--show', action='store_true', help='show current config')

    args = parser.parse_args()
    args_dict = args.__dict__

    if args_dict.get('_install_deps'):
        PinCushionScan.install_system_deps()

    elif args_dict.get('_uninstall_deps'):
        PinCushionScan.uninstall_system_deps()

    elif 'assignments' in args_dict:
        PinCushionScan.set_config(args.assignments, show=args.show)

    elif (
        args_dict.get('search_term') == "help"
        or args_dict.get('cidr_list') == "help"
        or not args_dict
    ):
        parser.print_help()

    elif 'search_term' in args_dict:
        pc = PinCushionScan()
        print(pc.print_search_report(args.search_term, args.short))

    elif 'cidr_list' in args_dict:
        pc = PinCushionScan()
        text_report, zip_file_path = pc.print_scan_report(
            args.cidr_list, args.udp, args.pdns, args.tls,
            args.json, args.urls, args.internetdb, args.top_tcp, args.skip_nmap
        )
        print(f"Compressed Results: {zip_file_path}")
        if args.email:
            pc.email_results(args.email, text_report, zip_file_path)

    elif 'sslscan_list' in args_dict:
        pc = PinCushionScan()
        print(pc.print_sslscan_report(args.sslscan_list))

    elif 'meme_text' in args_dict:
        pc = PinCushionScan()
        print(pc.spongebob(args.meme_text))

    elif 'tor_url' in args_dict:
        pc = PinCushionScan()
        print(pc.screencap_onion_site(args.tor_url))

    elif 'ansible_ini' in args_dict:
        pc = PinCushionScan()
        print(pc.generate_openssh_config(args.ansible_ini, args.openssh_config, args.groups))

    elif 'dns_file' in args_dict:
        pc = PinCushionScan()
        print(pc.mass_dnslookup(args.dns_file))

    elif 'screenshot_urls' in args_dict:
        pc = PinCushionScan()
        print(pc.screenshot_urls(args.screenshot_urls))

    elif 'internetdb_list' in args_dict:
        pc = PinCushionScan()
        _, _, internetdb_table = pc.mass_internetdblookup(args.internetdb_list)
        print(internetdb_table)

    elif 'recon_domain' in args_dict:
        pc = PinCushionScan()
        _, _, whois_poc_table = pc.recon_whois_domain(args.recon_domain)
        print(whois_poc_table)

    elif 'keywords' in args_dict:
        pc = PinCushionScan()
        all_files, asns_list = pc.pull_maxmind_asns(
            filename=args.savefile,
            keywords_list=args.keywords,
            exclude_words_list=args.exclude
        )
        print("\n".join(asns_list))

    elif 'pdns_list' in args_dict:
        pc = PinCushionScan()
        pdns_list, filename = pc.pdns_pull(args.pdns_list, args.output)
        if not filename:
            print(f"Passive DNS:\n\n{'\n'.join(pdns_list)}")

    elif 'dehashed_query' in args_dict:
        pc = PinCushionScan()
        _, dehashed_filename, dehashed_table = pc.dehashed_lookup(
            args.dehashed_query, size=args.size
        )
        print(dehashed_table)
        if dehashed_filename:
            print(f"Saved: {dehashed_filename}")


if __name__ == "__main__":
    main()
