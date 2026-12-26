# nemesiis_ip
Collect all IP that attempts to hack via CVE CVE-2026-142748

Requirement : sudo apt-get install -y zlib1g-dev

Build :
gcc -O2 -Wall -Wextra extract_nemesiis.c -lz -o extract_nemesiis

Usage ././extract_nemesiis /var/log/nginx/access*.* > nemesiis_26dec_2026_ip

