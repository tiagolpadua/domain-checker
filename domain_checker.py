#!/usr/bin/env python3
"""
Domain Availability Checker

Reads domain names from an input file and checks availability
for popular TLD extensions using whois queries.
"""

import socket
import sys
import time
from typing import List, Dict, Tuple
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading


class DomainChecker:
    """Checks domain availability for multiple TLDs."""
    
    # Popular TLD extensions to check
    POPULAR_TLDS = [
        'com', 'net', 'org', 'info', 'biz', 'co', 'io', 'ai', 'app',
        'dev', 'tech', 'online', 'site', 'website', 'store', 'blog'
    ]
    
    # WHOIS servers for different TLDs
    WHOIS_SERVERS = {
        'com': 'whois.verisign-grs.com',
        'net': 'whois.verisign-grs.com',
        'org': 'whois.pir.org',
        'info': 'whois.afilias.net',
        'biz': 'whois.neulevel.biz',
        'co': 'whois.nic.co',
        'io': 'whois.nic.io',
        'ai': 'whois.nic.ai',
        'app': 'whois.nic.google',
        'dev': 'whois.nic.google',
        'tech': 'whois.nic.tech',
        'online': 'whois.nic.online',
        'site': 'whois.nic.site',
        'website': 'whois.nic.website',
        'store': 'whois.nic.store',
        'blog': 'whois.nic.blog'
    }
    
    def __init__(self, delay: float = 1.0, max_workers: int = 10):
        """Initialize checker with delay and thread pool size."""
        self.delay = delay
        self.max_workers = max_workers
        self._progress_lock = threading.Lock()
        self._completed_checks = 0
    
    def read_names_from_file(self, filename: str) -> List[str]:
        """Read domain names from input file."""
        try:
            with open(filename, 'r', encoding='utf-8') as file:
                names = [line.strip() for line in file if line.strip()]
                return [name.lower() for name in names if name]
        except FileNotFoundError:
            print(f"Error: File '{filename}' not found.")
            sys.exit(1)
        except Exception as e:
            print(f"Error reading file: {e}")
            sys.exit(1)
    
    def query_whois(self, domain: str, server: str) -> str:
        """Query WHOIS server for domain information."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((server, 43))
            sock.send(f"{domain}\r\n".encode())
            
            response = b""
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                response += data
            
            sock.close()
            return response.decode('utf-8', errors='ignore').lower()
        
        except (socket.timeout, socket.error, ConnectionRefusedError):
            return ""
    
    def is_domain_available(self, domain: str) -> bool:
        """Check if domain is available based on WHOIS response."""
        tld = domain.split('.')[-1]
        server = self.WHOIS_SERVERS.get(tld)
        
        if not server:
            return False
        
        response = self.query_whois(domain, server)
        if not response:
            return False
        
        # Common indicators that domain is not available
        unavailable_indicators = [
            'creation date',
            'created on',
            'registered on',
            'domain status: ok',
            'registrar:',
            'name server',
            'nameserver'
        ]
        
        # Check if any unavailable indicators are present
        for indicator in unavailable_indicators:
            if indicator in response:
                return False
        
        # Common indicators that domain is available
        available_indicators = [
            'no match',
            'not found',
            'no entries found',
            'no data found',
            'available for registration',
            'status: available'
        ]
        
        # Check if any available indicators are present
        for indicator in available_indicators:
            if indicator in response:
                return True
        
        # If unclear, assume not available
        return False
    
    def _check_single_domain(self, name: str, tld: str, total_checks: int) -> Tuple[str, str, bool]:
        """Check a single domain availability (thread-safe)."""
        domain = f"{name}.{tld}"
        
        try:
            is_available = self.is_domain_available(domain)
            
            # Thread-safe progress update
            with self._progress_lock:
                self._completed_checks += 1
                current = self._completed_checks
            
            status = "AVAILABLE" if is_available else "TAKEN"
            print(f"[{current}/{total_checks}] {domain}: {status}")
            
            return name, tld, is_available
            
        except Exception as e:
            with self._progress_lock:
                self._completed_checks += 1
                current = self._completed_checks
            
            print(f"[{current}/{total_checks}] {domain}: ERROR - {e}")
            return name, tld, False
    
    def check_domains(self, names: List[str], tlds: List[str] = None) -> Dict[str, Dict[str, bool]]:
        """Check availability for all name-TLD combinations using threading."""
        if tlds is None:
            tlds = self.POPULAR_TLDS
        
        # Initialize results structure
        results = {name: {} for name in names}
        total_checks = len(names) * len(tlds)
        self._completed_checks = 0
        
        print(f"Checking {total_checks} domain combinations using {self.max_workers} threads...")
        print("=" * 60)
        
        # Create list of all domain combinations to check
        tasks = [(name, tld) for name in names for tld in tlds]
        
        # Use ThreadPoolExecutor for concurrent checking
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all tasks
            future_to_task = {
                executor.submit(self._check_single_domain, name, tld, total_checks): (name, tld)
                for name, tld in tasks
            }
            
            # Collect results as they complete
            for future in as_completed(future_to_task):
                name, tld, is_available = future.result()
                results[name][tld] = is_available
                
                # Rate limiting between batches
                if self.delay > 0:
                    time.sleep(self.delay / self.max_workers)
        
        return results
    
    def print_results(self, results: Dict[str, Dict[str, bool]]):
        """Print formatted results."""
        print("\n" + "=" * 60)
        print("DOMAIN AVAILABILITY RESULTS")
        print("=" * 60)
        
        for name, tld_results in results.items():
            print(f"\n🔍 {name.upper()}")
            print("-" * 30)
            
            available = []
            taken = []
            
            for tld, is_available in tld_results.items():
                domain = f"{name}.{tld}"
                if is_available:
                    available.append(domain)
                else:
                    taken.append(domain)
            
            if available:
                print("✅ AVAILABLE:")
                for domain in available:
                    print(f"   • {domain}")
            
            if taken:
                print("❌ TAKEN:")
                for domain in taken:
                    print(f"   • {domain}")
            
            if not available and not taken:
                print("⚠️  No results (connection issues)")
        
        # Summary
        total_available = sum(
            sum(1 for is_avail in tld_results.values() if is_avail)
            for tld_results in results.values()
        )
        total_checked = sum(len(tld_results) for tld_results in results.values())
        
        print(f"\n📊 SUMMARY:")
        print(f"   Total domains checked: {total_checked}")
        print(f"   Available domains: {total_available}")
        print(f"   Taken domains: {total_checked - total_available}")


def main():
    """Main function with command line interface."""
    parser = argparse.ArgumentParser(
        description="Check domain availability for popular TLD extensions"
    )
    parser.add_argument(
        "input_file",
        help="File containing domain names (one per line)"
    )
    parser.add_argument(
        "--tlds",
        nargs="+",
        help="Specific TLDs to check (default: popular TLDs)"
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.1,
        help="Delay between requests in seconds (default: 0.1)"
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=10,
        help="Number of concurrent threads (default: 10)"
    )
    
    args = parser.parse_args()
    
    # Create checker instance
    checker = DomainChecker(delay=args.delay, max_workers=args.threads)
    
    # Read names from file
    print(f"Reading names from: {args.input_file}")
    names = checker.read_names_from_file(args.input_file)
    
    if not names:
        print("No valid names found in input file.")
        sys.exit(1)
    
    print(f"Found {len(names)} names: {', '.join(names)}")
    
    # Use specified TLDs or default popular ones
    tlds = args.tlds if args.tlds else checker.POPULAR_TLDS
    print(f"Checking TLDs: {', '.join(tlds)}")
    
    # Check domains
    results = checker.check_domains(names, tlds)
    
    # Print results
    checker.print_results(results)


if __name__ == "__main__":
    main()