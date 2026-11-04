# HoneyBash — Run Commands

Run everything from the project root with the virtual environment active
(`.venv\Scripts\activate` on Windows, `source .venv/bin/activate` on Linux/macOS) after `pip install -e .`.

Default ports below 1024 may need administrator/root. The commands here use high ports so they run
anywhere. Default decoy login: `test` / `test`. Press `Enter` in the terminal to stop the manager.

---

## Run ALL protocols (main command)

High ports, no admin needed:

```bash
python -m honeybash --setup ssh:2222,telnet:2323,ftp:2121,http:8080,https:8443,httpproxy:8081,mysql:3306,postgres:5433,redis:6379,smtp:2525,smb:4450,rdp:3390,dns:5354,dhcp:6767 --options interactive,capture_commands
```

Default ports (run as administrator/root):

```bash
python -m honeybash --setup all
```

Other manager commands:

```bash
python -m honeybash --list      # list services
python -m honeybash --kill      # stop running honeypots
```

> **Warning:** if a port is already in use, the manager **terminates the process holding it** to free
> it. Pick ports nothing else uses (check with `netstat -an | findstr :<port>`). For example a real
> PostgreSQL on 5432 or Windows mDNS on UDP 5353 would be killed, so the commands here use 5433 and 5354.

> Every service needs its own `:port` in the first command. A service without one reuses the port
> given to the previous service.

---

## Run one protocol

Two equivalent ways. Replace the port as needed.

**A. Through the manager**

```bash
python -m honeybash --setup <service>:<port>
```

**B. Directly (one process, logs to the terminal)**

```bash
python -m honeybash.honeypots.<service>_server --custom --ip 0.0.0.0 --port <port>
```

| Protocol | Default port | Manager command | Direct command |
|---|---|---|---|
| SSH | 22 | `python -m honeybash --setup ssh:2222` | `python -m honeybash.honeypots.ssh_server --custom --port 2222 --options interactive,capture_commands` |
| SSH + LLM shell | 22 | `python -m honeybash --setup ssh:2222 --options interactive,capture_commands,llm` | `python -m honeybash.honeypots.ssh_server --custom --port 2222 --options interactive,capture_commands,llm` |
| Telnet | 23 | `python -m honeybash --setup telnet:2323` | `python -m honeybash.honeypots.telnet_server --custom --port 2323` |
| FTP | 21 | `python -m honeybash --setup ftp:2121 --options capture_commands` | `python -m honeybash.honeypots.ftp_server --custom --port 2121 --options capture_commands` |
| HTTP | 80 | `python -m honeybash --setup http:8080` | `python -m honeybash.honeypots.http_server --custom --port 8080` |
| HTTPS | 443 | `python -m honeybash --setup https:8443` | `python -m honeybash.honeypots.https_server --custom --port 8443` |
| HTTP proxy | 8080 | `python -m honeybash --setup httpproxy:8081` | `python -m honeybash.honeypots.http_proxy_server --custom --port 8081` |
| MySQL | 3306 | `python -m honeybash --setup mysql:3306` | `python -m honeybash.honeypots.mysql_server --custom --port 3306` |
| PostgreSQL | 5432 | `python -m honeybash --setup postgres:5433` | `python -m honeybash.honeypots.postgres_server --custom --port 5433` |
| Redis | 6379 | `python -m honeybash --setup redis:6379` | `python -m honeybash.honeypots.redis_server --custom --port 6379` |
| SMTP | 25 | `python -m honeybash --setup smtp:2525` | `python -m honeybash.honeypots.smtp_server --custom --port 2525` |
| SMB | 445 | `python -m honeybash --setup smb:4450` | `python -m honeybash.honeypots.smb_server --custom --port 4450` |
| RDP | 3389 | `python -m honeybash --setup rdp:3390` | `python -m honeybash.honeypots.rdp_server --custom --port 3390` |
| DNS | 53 (UDP+TCP) | `python -m honeybash --setup dns:5354` | `python -m honeybash.honeypots.dns_server --custom --port 5354` |
| DHCP | 67 (UDP) | `python -m honeybash --setup dhcp:6767` | `python -m honeybash.honeypots.dhcp_server --custom --port 6767` |

Extra per-service flags (direct commands):

```bash
# custom decoy login
python -m honeybash.honeypots.ssh_server --custom --port 2222 --username admin --password admin123

# SMB shares as name:path
python -m honeybash.honeypots.smb_server --custom --port 4450 --folders docs:C:/decoy

# DHCP lease settings
python -m honeybash.honeypots.dhcp_server --custom --port 6767 --dhcp_ip 192.168.1.1 --dhcp_ip_lease 192.168.1.50 --subnet_mask 255.255.255.0 --router 192.168.1.1 --dns_server 8.8.8.8
```

---

## Test each service from another terminal

```bash
ssh test@127.0.0.1 -p 2222              # password: test
telnet 127.0.0.1 2323
ftp 127.0.0.1 2121
curl http://127.0.0.1:8080
curl -k https://127.0.0.1:8443
curl -x http://127.0.0.1:8081 http://example.com
mysql -h 127.0.0.1 -P 3306 -u test -ptest
psql -h 127.0.0.1 -p 5433 -U test
redis-cli -p 6379 AUTH test test
```

---

## LLM shell (SSH only)

Needs [Ollama](https://ollama.com) running with a model pulled (`ollama pull llama3.1:8b`).

```bash
# optional settings
set HONEYBASH_LLM_MODEL=llama3.1:8b          # PowerShell: $env:HONEYBASH_LLM_MODEL="llama3.1:8b"
set HONEYBASH_LLM_TIMEOUT=300                # seconds per reply

python -m honeybash --setup ssh:2222 --options interactive,capture_commands,llm
```

`llm` only works together with `interactive`. On a CPU-only machine each LLM reply takes 30–80 s.

---

## Use a config file (logging to file / SQLite)

```bash
python -m honeybash --setup ssh:2222,http:8080 --config config.json
python -m honeybash --chameleon --config config.json     # starts everything listed in the config
```

See `docs/DOCUMENTATION.md` for the config format.

---

## Notes and troubleshooting

* Services bind to `0.0.0.0` by default, so they are reachable from your network. For local-only use
  add `--ip 127.0.0.1`.
* **SMB says "requires impacket, which is not available":** impacket's install can be interrupted on
  Windows (antivirus blocks its example script `Scripts\atexec.py`), leaving the package without
  `__init__.py`. Check with `python -c "import impacket; print(impacket.__file__)"` (it prints `None`
  when broken). Fix by downloading the wheel and unpacking only the library:
  ```bash
  pip download impacket --no-deps -d wheel
  python -c "import zipfile,glob; z=zipfile.ZipFile(glob.glob('wheel/impacket-*.whl')[0]); z.extractall('.venv/Lib/site-packages', [n for n in z.namelist() if n.startswith('impacket')])"
  ```
* If a service shows `status: error`, check that its port is free and that you have the needed
  privileges.
